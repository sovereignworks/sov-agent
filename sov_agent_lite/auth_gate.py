"""Read-only pre-call auth freshness gate for throwaway-HOME --ro-bind vendor lanes.

Never copies, modifies, logs, or returns any credential, token, email, or secret field.
"""

from __future__ import annotations

import base64
import collections
import fcntl
import json
import math
import re
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import claude_auth

# Codex CLI (rust-v0.177.1 proactive_refresh_reason): tokens with JWT exp refresh at exp - 5m;
# the 8-day TOKEN_REFRESH_INTERVAL fallback applies only to tokens without an exp claim.
CODEX_REFRESH_MAX_AGE_S = 7.95 * 86400.0
CODEX_RENEW_READY_AGE_S = 8.0 * 86400.0 + 120.0
CODEX_MAX_CALL_S = 3600.0
CODEX_EXP_STOP_BEFORE_S = CODEX_MAX_CALL_S + 600.0  # stop new calls at exp - (max_call + 10m)
CODEX_EXP_RENEW_BEFORE_S = 240.0  # host-side renewer runs from exp - 4m onward
DEFAULT_EXPIRY_MARGIN_S, CLAUDE_EXPIRY_SAFETY_MARGIN_S = claude_auth.DEFAULT_EXPIRY_MARGIN_S, claude_auth.CLAUDE_EXPIRY_SAFETY_MARGIN_S
CLAUDE_LOGIN_LIFETIME_S, CLAUDE_REFUSAL_LOG_INTERVAL_S = claude_auth.CLAUDE_LOGIN_LIFETIME_S, claude_auth.CLAUDE_REFUSAL_LOG_INTERVAL_S
validate_claude_expiry_margin_s = claude_auth.validate_claude_expiry_margin_s
MAX_QUEUE_WAIT_S = 600.0
DEFAULT_RENEW_LOCK_DIR = Path("/var/lib/sovworks/agent")


class LoginBusyError(RuntimeError):
    """Raised when a login or lane is at capacity and queue_wait_s is exhausted."""

    def __init__(self, login: str, running: int, limit: int, waiting: int = 0) -> None:
        self.login = login.split(":", 1)[1] if login.startswith("login:") else login
        self.running = int(running)
        self.limit = int(limit)
        self.waiting = int(waiting)
        super().__init__(f"login_busy:{self.login}:{self.running}/{self.limit}:waiting={self.waiting}")

    def to_payload(self) -> dict[str, object]:
        if self.login == "memory":
            msg = f"low memory: {self.running} MB free (need {self.limit} MB)"
        else:
            msg = f"busy {self.running} of {self.limit}"
        if self.waiting:
            msg = f"{msg} ({self.waiting} waiting)"
        return {
            "ok": False,
            "error": "login_busy",
            "login": self.login,
            "running": self.running,
            "limit": self.limit,
            "waiting": self.waiting,
            "message": msg,
        }


def validate_queue_wait_s(value: object) -> float:
    """Validate optional per-login FIFO wait limit (seconds)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0.0 <= value <= MAX_QUEUE_WAIT_S:
        raise ValueError("invalid_timeout")
    return float(value)


class LoginWaitQueue:
    """Per-login FIFO waiter registry guarded by the caller's condition lock."""

    def __init__(self) -> None:
        self._queues: dict[str, collections.deque[object]] = {}

    def enqueue(self, login_key: str) -> object:
        ticket = object()
        self._queues.setdefault(login_key, collections.deque()).append(ticket)
        return ticket

    def is_head(self, login_key: str, ticket: object) -> bool:
        q = self._queues.get(login_key)
        return bool(q) and q[0] is ticket

    def can_acquire(self, login_key: str, ticket: object | None) -> bool:
        q = self._queues.get(login_key)
        return not q or (ticket is not None and q[0] is ticket)

    def remove(self, login_key: str, ticket: object) -> int:
        q = self._queues.get(login_key)
        if not q:
            return 0
        try:
            q.remove(ticket)
        except ValueError:
            pass
        if not q:
            self._queues.pop(login_key, None)
            return 0
        return len(q)

    def waiting(self, login_key: str) -> int:
        return len(self._queues.get(login_key, ()))

_ISO_FRAC_RE = re.compile(r"(\.\d{6})\d+")


def _parse_iso_epoch(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _ISO_FRAC_RE.sub(r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def _epoch_ms_or_s(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    num = float(value)
    if num <= 0:
        return None
    return num / 1000.0 if num > 1e12 else num


def _jwt_exp_epoch(token: Any) -> float | None:
    if not isinstance(token, str) or token.count(".") != 2:
        return None
    seg = token.split(".")[1]
    seg += "=" * (-len(seg) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(seg))
    except (ValueError, TypeError):
        return None
    if not isinstance(claims, dict):
        return None
    return _epoch_ms_or_s(claims.get("exp"))


def login_scope_key(client: str) -> str:
    """Map every model/lane sharing one host login file to a single hold/lock key."""
    name = str(client or "").strip().lower()
    if name in ("grok", "grok-build"):
        return "login:grok"
    return f"login:{name}"


@contextmanager
def hold_login_admission_shared(client: str, lock_dir: Path | None):
    """Hold LOCK_SH across readiness check + running-row INSERT so renewal LOCK_EX cannot race."""
    if lock_dir is None:
        yield True
        return
    name = str(client or "").strip().lower()
    if name in ("grok", "grok-build"):
        name = "grok"
    lock_path = lock_dir / f"{name}_oauth_renew.lock"
    lock_dir.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def is_login_renew_locked(client: str, lock_dir: Path | None) -> bool:
    """Return True when the host-side renewer currently holds this login's flock."""
    if lock_dir is None:
        return False
    name = str(client or "").strip().lower()
    if name in ("grok", "grok-build"):
        name = "grok"
    lock_path = lock_dir / f"{name}_oauth_renew.lock"
    if not lock_path.is_file():
        return False
    try:
        with lock_path.open("r", encoding="utf-8") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            return False
    except OSError:
        return False


def auth_file_path(client: str, host_home: Path) -> Path | None:
    name = str(client or "").strip().lower()
    mapping = {
        "codex": host_home / ".codex" / "auth.json",
        "grok": host_home / ".grok" / "auth.json",
        "grok-build": host_home / ".grok" / "auth.json",
        "claude": host_home / ".claude" / ".credentials.json",
        "cursor": host_home / "cursor-lane-home" / ".config" / "cursor" / "auth.json",
        "muse": host_home / ".config" / "muse" / "auth.json",
        "agy": host_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token",
    }
    return mapping.get(name)


def auth_file_mtime(client: str, host_home: Path) -> float | None:
    path = auth_file_path(client, host_home)
    if path is None or path.is_symlink() or not path.is_file():
        return None
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def _check_codex(data: dict[str, Any], now: float, margin_s: float) -> tuple[bool, str]:
    if isinstance(data.get("OPENAI_API_KEY"), str) and data["OPENAI_API_KEY"].strip():
        return False, "codex_api_key_forbidden_on_subscription_lane"
    tokens = data.get("tokens")
    if not isinstance(tokens, dict):
        return False, "codex_missing_tokens"
    exp = _jwt_exp_epoch(tokens.get("access_token"))
    if exp is not None:
        if exp <= now + margin_s:
            return False, "codex_access_expired"
        if now >= exp - CODEX_EXP_STOP_BEFORE_S:
            back_at = datetime.fromtimestamp(exp - CODEX_EXP_RENEW_BEFORE_S, tz=UTC).isoformat().replace("+00:00", "Z")
            return False, f"codex_refresh_due:back_at={back_at}"
        return True, "ok"
    # Fallback only when access_token has no exp claim (matches codex-cli 0.177.1).
    last_refresh = _parse_iso_epoch(data.get("last_refresh"))
    if last_refresh is None:
        return False, "codex_missing_last_refresh"
    if now - last_refresh >= CODEX_REFRESH_MAX_AGE_S:
        back_at = datetime.fromtimestamp(last_refresh + CODEX_RENEW_READY_AGE_S, tz=UTC).isoformat().replace("+00:00", "Z")
        return False, f"codex_refresh_due:back_at={back_at}"
    return False, "codex_missing_access_exp"


def _check_grok(data: dict[str, Any], now: float, margin_s: float) -> tuple[bool, str]:
    expiries = [
        _parse_iso_epoch(v.get("expires_at"))
        for v in data.values()
        if isinstance(v, dict) and "expires_at" in v
    ]
    if not expiries or any(e is None for e in expiries):
        return False, "grok_missing_expires_at"
    if any(e is not None and e <= now + margin_s for e in expiries):
        return False, "grok_expired"
    return True, "ok"


def _check_claude(data: dict[str, Any], now: float, margin_s: float, *, call_deadline_s: float = 0.0, safety_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S) -> tuple[bool, str]:
    return claude_auth.check_claude_oauth(data, now, margin_s, epoch_fn=_epoch_ms_or_s, call_deadline_s=call_deadline_s, safety_margin_s=safety_margin_s)


def _check_cursor(data: dict[str, Any], now: float, margin_s: float) -> tuple[bool, str]:
    exp = _jwt_exp_epoch(data.get("accessToken"))
    if exp is None:
        return False, "cursor_missing_access_exp"
    if exp <= now + margin_s:
        return False, "cursor_access_expired"
    rexp = _jwt_exp_epoch(data.get("refreshToken"))
    if rexp is not None and rexp <= now:
        return False, "cursor_refresh_expired"
    return True, "ok"


def check_lane_auth_ready(
    client: str,
    *,
    host_home: Path,
    now: float | None = None,
    refresh_margin_s: float = DEFAULT_EXPIRY_MARGIN_S,
    call_deadline_s: float = 0.0,
    claude_expiry_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S,
) -> tuple[bool, str]:
    """Return (ready, reason_code) without modifying files or exposing secrets."""
    import time

    name = str(client or "").strip().lower()
    if name == "local":
        return True, "local_http"
    path = auth_file_path(name, host_home)
    if path is None:
        return True, "untracked_client"
    if path.is_symlink():
        return False, "auth_symlink_forbidden"
    if not path.is_file():
        return False, "auth_missing"
    try:
        size = path.stat().st_size
    except OSError:
        return False, "auth_unreadable"
    if size <= 0:
        return False, "auth_empty"
    if name == "agy":
        return True, "opaque_no_expiry"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, "auth_unreadable"
    if not isinstance(data, dict):
        return False, "auth_invalid_shape"
    ts = time.time() if now is None else float(now)
    if name == "codex":
        return _check_codex(data, ts, refresh_margin_s)
    if name in ("grok", "grok-build"):
        return _check_grok(data, ts, refresh_margin_s)
    if name == "claude":
        return _check_claude(data, ts, max(refresh_margin_s, float(call_deadline_s) + float(claude_expiry_margin_s)), call_deadline_s=call_deadline_s, safety_margin_s=claude_expiry_margin_s)
    if name == "cursor":
        return _check_cursor(data, ts, refresh_margin_s)
    if name == "muse":
        return (True, "static_no_expiry") if isinstance(data.get("providers"), dict) else (False, "muse_invalid_shape")
    return True, "untracked_client"


def client_capacity_auth_state(
    client: str,
    *,
    host_home: Path | None,
    lock_dir: Path | None,
    auth_holds: dict[str, float],
    now: float,
    refresh_margin_s: float = DEFAULT_EXPIRY_MARGIN_S,
    claude_expiry_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S,
) -> dict[str, object]:
    """Return non-secret auth readiness metadata for /v1/capacity once per client."""
    if is_login_renew_locked(client, lock_dir):
        return {"auth_ready": False, "auth_reason": "login_renew_in_progress"}
    if login_scope_key(client) in auth_holds:
        return {"auth_ready": False, "auth_reason": "auth_failure_hold"}
    if host_home is None:
        return {"auth_ready": True}
    ok, reason = check_lane_auth_ready(client, host_home=host_home, now=now, refresh_margin_s=refresh_margin_s, claude_expiry_margin_s=claude_expiry_margin_s)
    extra = claude_auth.claude_capacity_extras(auth_file_path("claude", host_home), now, epoch_fn=_epoch_ms_or_s, ok=ok, claude_expiry_margin_s=claude_expiry_margin_s) if str(client or "").strip().lower() == "claude" else {}
    if ok:
        return {"auth_ready": True, **extra}
    out: dict[str, object] = {"auth_ready": False, "auth_reason": reason, **extra}
    if "back_at=" in reason:
        out["auth_back_at"] = reason.split("back_at=", 1)[1].strip()
    return out


def read_mem_available_mb(meminfo_path: Path = Path("/proc/meminfo")) -> int | None:
    """Read Linux MemAvailable in MiB, returning None on error or missing field."""
    try:
        for line in meminfo_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1]) // 1024
                return None
    except OSError:
        return None
    return None


class MemoryGate:
    """Free-memory admission guard with short per-call startup reserves."""

    def __init__(
        self,
        min_free_mb: int | None,
        *,
        reserve_mb: int = 512,
        reserve_s: float = 15.0,
        mem_reader=read_mem_available_mb,
    ) -> None:
        if min_free_mb is not None and (type(min_free_mb) is not int or min_free_mb < 1):
            raise ValueError("invalid_min_free_mb")
        if type(reserve_mb) is not int or reserve_mb < 0:
            raise ValueError("invalid_startup_reserve_mb")
        if isinstance(reserve_s, bool) or not isinstance(reserve_s, (int, float)) or not math.isfinite(reserve_s) or not 0.0 <= reserve_s <= 300.0:
            raise ValueError("invalid_startup_reserve_s")
        self.min_free_mb = min_free_mb
        self.reserve_mb_per_call = reserve_mb
        self.reserve_s = float(reserve_s)
        self._mem_reader = mem_reader
        self._reserves: dict[str, float] = {}

    def _prune(self, now_mono: float) -> None:
        for cid in [k for k, exp in self._reserves.items() if exp <= now_mono]:
            self._reserves.pop(cid, None)

    def effective_free_mb(self, now_mono: float) -> int | None:
        self._prune(now_mono)
        avail = self._mem_reader()
        if avail is None:
            return None
        return int(avail) - len(self._reserves) * self.reserve_mb_per_call

    def check(self, now_mono: float) -> tuple[bool, int, int]:
        if self.min_free_mb is None:
            return True, 0, 0
        eff = self.effective_free_mb(now_mono)
        incoming = self.reserve_mb_per_call if (self.reserve_mb_per_call > 0 and self.reserve_s > 0.0) else 0
        need = self.min_free_mb + incoming
        if eff is None:
            return False, 0, need
        return eff >= need, max(eff, 0), need

    def reserve(self, call_id: str, now_mono: float) -> None:
        if self.min_free_mb is not None and self.reserve_mb_per_call > 0 and self.reserve_s > 0.0:
            self._prune(now_mono)
            self._reserves[call_id] = now_mono + self.reserve_s

    def release(self, call_id: str) -> None:
        self._reserves.pop(call_id, None)


def normalize_max_total_workers(raw: object) -> int | None:
    """Validate optional machine-wide concurrent run cap across all logins."""
    if raw is None:
        return None
    if type(raw) is not int or raw < 1:
        raise ValueError("invalid_max_total_workers")
    return raw


def total_running_count(conn) -> int:
    """Count all active runs across every login and lane."""
    return int(conn.execute("SELECT count(*) AS n FROM runs WHERE state IN ('running', 'cancelling')").fetchone()["n"])


def normalize_login_workers(login_workers: dict[str, int] | None) -> dict[str, int]:
    """Normalize per-login concurrency caps, preserving Codex default 1 when absent."""
    out: dict[str, int] = {"login:codex": 1}
    if login_workers is None:
        return out
    if not isinstance(login_workers, dict):
        raise ValueError("invalid_login_workers")  # noqa: TRY004
    for k, v in login_workers.items():
        if not isinstance(k, str) or not k.strip() or type(v) is not int or v < 1:
            raise ValueError("invalid_login_workers")
        key = k.strip().lower()
        out[key if key.startswith("login:") else login_scope_key(key)] = v
    return out


def wait_for_login_slot(cond, queue: LoginWaitQueue, choose_fn, *, queue_wait_s: float, clock):
    """Acquire a lane respecting per-login FIFO order; check expiry before granting after wake."""
    ticket: object | None = None
    wait_login: str | None = None
    deadline: float | None = None
    last_busy: LoginBusyError | None = None
    try:
        while True:
            if deadline is not None and clock() >= deadline:
                assert wait_login is not None and ticket is not None and last_busy is not None
                waiting = queue.remove(wait_login, ticket)
                ticket = None
                cond.notify_all()
                raise LoginBusyError(last_busy.login, last_busy.running, last_busy.limit, waiting) from None
            try:
                return choose_fn(ticket)
            except LoginBusyError as busy:
                last_busy = busy
                if queue_wait_s <= 0.0:
                    raise
                if ticket is None:
                    wait_login = login_scope_key(busy.login)
                    deadline = clock() + queue_wait_s
                    ticket = queue.enqueue(wait_login)
                assert wait_login is not None and deadline is not None
                remaining = deadline - clock()
                if remaining <= 0.0:
                    waiting = queue.remove(wait_login, ticket)
                    ticket = None
                    cond.notify_all()
                    raise LoginBusyError(busy.login, busy.running, busy.limit, waiting) from None
                cond.wait(timeout=min(remaining, 1.0) if wait_login == "login:memory" else remaining)
                while True:
                    remaining = deadline - clock()
                    if remaining <= 0.0:
                        waiting = queue.remove(wait_login, ticket)
                        ticket = None
                        cond.notify_all()
                        raise LoginBusyError(busy.login, busy.running, busy.limit, waiting) from None
                    if queue.is_head(wait_login, ticket):
                        break
                    cond.wait(timeout=min(remaining, 1.0) if wait_login == "login:memory" else remaining)
    finally:
        if ticket is not None and wait_login is not None:
            queue.remove(wait_login, ticket)
            cond.notify_all()


def login_scope_running_count(conn, login_key: str) -> int:
    """Count active runs sharing a vendor login scope."""
    prefixes = ("grok/", "grok-build/") if login_key == "login:grok" else (f"{login_key.split(':', 1)[1]}/",)
    clauses = " OR ".join("lane_key LIKE ?" for _ in prefixes)
    return int(
        conn.execute(
            f"SELECT count(*) AS n FROM runs WHERE state IN ('running', 'cancelling') AND ({clauses})",
            [f"{p}%" for p in prefixes],
        ).fetchone()["n"]
    )


def check_login_admission(
    client: str,
    *,
    conn,
    host_home: Path | None,
    lock_dir: Path | None,
    refresh_margin_s: float,
    call_deadline_s: float = 0.0,
    claude_expiry_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S,
    backoffs: dict[str, float] | None = None,
    clear_hold_fn=None,
) -> tuple[bool, str | None]:
    """Refresh stale auth holds and verify login lock + credential readiness."""
    if host_home is None:
        return True, None
    login_key = login_scope_key(client)
    cur_mtime = auth_file_mtime(client, host_home)
    if clear_hold_fn is not None and clear_hold_fn(conn, login_key, cur_mtime) and backoffs is not None:
        backoffs.pop(login_key, None)
    if lock_dir is not None and is_login_renew_locked(client, lock_dir):
        return False, "login_renewal_in_progress"
    ready, reason = check_lane_auth_ready(
        client, host_home=host_home, refresh_margin_s=refresh_margin_s,
        call_deadline_s=call_deadline_s, claude_expiry_margin_s=claude_expiry_margin_s,
    )
    return (True, None) if ready else (False, reason)


def build_client_auth_map(
    clients: set[str],
    *,
    host_home: Path | None,
    lock_dir: Path | None,
    auth_holds: dict[str, float],
    now: float,
    refresh_margin_s: float = DEFAULT_EXPIRY_MARGIN_S,
    claude_expiry_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S,
) -> dict[str, dict[str, object]]:
    """Build per-client non-secret auth readiness map for capacity snapshots."""
    return {
        c: client_capacity_auth_state(
            c, host_home=host_home, lock_dir=lock_dir, auth_holds=auth_holds, now=now,
            refresh_margin_s=refresh_margin_s, claude_expiry_margin_s=claude_expiry_margin_s,
        )
        for c in clients
    }
