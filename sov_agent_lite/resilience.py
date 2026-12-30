"""Stale in_doubt run settlement, daily per-lane call counts, and reactive quota/ban backoffs."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

_BAN_RE = re.compile(
    r"(account\s+suspended|account\s+banned|access\s+revoked|policy\s+violation.*disabled|terms\s+of\s+service.*suspended)",
    re.IGNORECASE,
)
_QUOTA_RE = re.compile(
    r"(\b429\b|rate[\s_-]*limit|quota[\s_-]*exceeded|too\s+many\s+requests|usage\s+limit|credit\s+balance|exhausted\s+your\s+capacity|hit\s+your\s+limit)",
    re.IGNORECASE,
)
_LOCAL_UNAVAIL_RE = re.compile(r"\b(local_http_error|http_502|http_503)\b", re.IGNORECASE)
_AUTH_FAIL_RE = re.compile(
    r"(not\s+signed\s+in|not\s+logged\s+in|please\s+log\s+in|run\s+/login|"
    r"authentication\s+required|authentication\s+failed|refresh_token_invalidated|"
    r"oauth\s+token\s+revoked|token\s+expired|session\s+expired|unauthorized|http[\s_]+401)",
    re.IGNORECASE,
)
DEFAULT_STALE_GRACE_S = 300.0
DEFAULT_RECOVERY_SWEEP_INTERVAL_S = 60.0
MAX_RECOVERY_SWEEP_INTERVAL_S = 60.0
# limit: keep idle orphan reaping and stale in_doubt settlement <=60s apart without a second DB writer | says: "invalid_recovery_sweep_interval_s"
RECOVERY_SWEEP_INTERVAL_SPEC = {
    "name": "recovery_sweep_interval_s",
    "unit": "seconds",
    "min": ">0",
    "max": MAX_RECOVERY_SWEEP_INTERVAL_S,
    "default": DEFAULT_RECOVERY_SWEEP_INTERVAL_S,
    "reason": "Keep idle orphan reaping and stale in_doubt settlement at most 60s apart without a second DB writer",
}
QUOTA_BACKOFF_S = 600.0
BAN_BACKOFF_S = 3600.0
LOCAL_UNAVAIL_BACKOFF_S = 60.0
AUTH_FAILURE_STREAK_LIMIT = 3
AUTH_HOLD_BACKOFF_S = 86400.0


class DailyCapExceeded(RuntimeError):
    """Raised when a caller reaches its configured UTC daily_call_cap."""


def _utc_midnight(ts: float) -> float:
    return datetime.fromtimestamp(ts, tz=UTC).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def ensure_resilience_tables(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS service_backoffs (service TEXT PRIMARY KEY, backoff_until REAL NOT NULL, updated_at REAL NOT NULL)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS auth_failure_holds ("
        "lane_key TEXT PRIMARY KEY, streak INTEGER NOT NULL, last_auth_mtime REAL, "
        "held_until REAL NOT NULL, reason TEXT NOT NULL, updated_at REAL NOT NULL)"
    )


def is_ban_failure(error: str, answer: str = "") -> bool:
    """Return True when error/answer matches account-suspension or revocation markers."""
    return bool(_BAN_RE.search(f"{error}\n{answer[:500]}"))


def is_auth_failure(error: str, answer: str = "") -> bool:
    """Return True when error/answer matches known signed-out or revoked-login markers."""
    return bool(_AUTH_FAIL_RE.search(f"{error}\n{answer[:500]}"))


def record_ban_hold(
    conn: sqlite3.Connection,
    login_key: str,
    *,
    auth_mtime: float | None,
    now: float | None = None,
    hold_s: float = BAN_BACKOFF_S,
) -> float:
    """Hold every lane on a login immediately when a ban/suspension/revocation occurs."""
    ts = time.time() if now is None else float(now)
    until = record_lane_backoff(conn, login_key, hold_s, now=ts)
    conn.execute(
        "INSERT OR REPLACE INTO auth_failure_holds (lane_key, streak, last_auth_mtime, held_until, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (login_key, AUTH_FAILURE_STREAK_LIMIT, auth_mtime, until, "account_ban_or_revoked", ts),
    )
    return until


def record_auth_outcome(
    conn: sqlite3.Connection,
    lane_key: str,
    *,
    ok: bool,
    auth_error: bool,
    auth_mtime: float | None,
    now: float | None = None,
    streak_limit: int = AUTH_FAILURE_STREAK_LIMIT,
    hold_s: float = AUTH_HOLD_BACKOFF_S,
) -> bool:
    """Track consecutive auth failures per lane; hold lane once streak_limit is reached."""
    ts = time.time() if now is None else float(now)
    if ok:
        conn.execute("DELETE FROM auth_failure_holds WHERE lane_key=?", (lane_key,))
        return False
    if not auth_error:
        return False
    row = conn.execute("SELECT streak, last_auth_mtime FROM auth_failure_holds WHERE lane_key=?", (lane_key,)).fetchone()
    prev_streak = 0
    if row is not None:
        prev_mtime = row[1]
        if auth_mtime is not None and prev_mtime is not None and auth_mtime > float(prev_mtime) + 0.001:
            prev_streak = 0
        else:
            prev_streak = int(row[0])
    streak = prev_streak + 1
    held_until = ts + max(1.0, float(hold_s)) if streak >= streak_limit else 0.0
    reason = "consecutive_auth_failures" if held_until > 0 else "auth_failure_streak"
    conn.execute(
        "INSERT OR REPLACE INTO auth_failure_holds (lane_key, streak, last_auth_mtime, held_until, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (lane_key, streak, auth_mtime, held_until, reason, ts),
    )
    if held_until > 0:
        record_lane_backoff(conn, lane_key, hold_s, now=ts)
        return True
    return False


def clear_auth_hold_if_renewed(conn: sqlite3.Connection, lane_key: str, current_mtime: float | None) -> bool:
    """Clear an ordinary auth hold once its host auth file mtime advances. Never clears a ban hold."""
    if current_mtime is None:
        return False
    row = conn.execute("SELECT last_auth_mtime, held_until, reason FROM auth_failure_holds WHERE lane_key=?", (lane_key,)).fetchone()
    if row is None or row[0] is None:
        return False
    if str(row[2] or "") == "account_ban_or_revoked":
        return False
    if current_mtime > float(row[0]) + 0.001:
        conn.execute("DELETE FROM auth_failure_holds WHERE lane_key=?", (lane_key,))
        if float(row[1] or 0.0) > 0:
            conn.execute("DELETE FROM service_backoffs WHERE service=?", (lane_key,))
        return True
    return False


def active_auth_holds(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, dict[str, float | int | str]]:
    ts = time.time() if now is None else float(now)
    rows = conn.execute(
        "SELECT lane_key, streak, last_auth_mtime, held_until, reason FROM auth_failure_holds WHERE held_until > ?",
        (ts,),
    ).fetchall()
    return {
        str(r[0]): {"streak": int(r[1]), "last_auth_mtime": r[2], "held_until": float(r[3]), "reason": str(r[4])}
        for r in rows
    }


def classify_quota_backoff_s(error: str, answer: str = "") -> float | None:
    """Return reactive pause duration (seconds) on real quota/ban/local-unavail errors, or None. Never probes."""
    blob = f"{error}\n{answer[:500]}"
    if _BAN_RE.search(blob):
        return BAN_BACKOFF_S
    if _QUOTA_RE.search(blob):
        return QUOTA_BACKOFF_S
    return LOCAL_UNAVAIL_BACKOFF_S if _LOCAL_UNAVAIL_RE.search(error or "") else None


def record_lane_backoff(conn: sqlite3.Connection, lane_key: str, duration_s: float, *, now: float | None = None) -> float:
    ts = time.time() if now is None else float(now)
    until = ts + max(1.0, float(duration_s))
    conn.execute("INSERT OR REPLACE INTO service_backoffs (service, backoff_until, updated_at) VALUES (?, ?, ?)", (lane_key, until, ts))
    return until


def active_lane_backoffs(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, float]:
    ts = time.time() if now is None else float(now)
    return {str(r[0]): float(r[1]) for r in conn.execute("SELECT service, backoff_until FROM service_backoffs WHERE backoff_until > ?", (ts,)).fetchall()}


def daily_lane_counts(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, int]:
    midnight = _utc_midnight(time.time() if now is None else float(now))
    return {str(r[0]): int(r[1]) for r in conn.execute("SELECT lane_key, COUNT(*) FROM runs WHERE created_at >= ? GROUP BY lane_key", (midnight,)).fetchall()}


def daily_caller_counts(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, int]:
    midnight = _utc_midnight(time.time() if now is None else float(now))
    return {str(r[0]): int(r[1]) for r in conn.execute("SELECT caller, COUNT(*) FROM runs WHERE created_at >= ? GROUP BY caller", (midnight,)).fetchall()}


def enforce_caller_daily_cap(conn: sqlite3.Connection, caller: str, policy: dict | None, *, now: float | None = None) -> None:
    if not isinstance(policy, dict) or "daily_call_cap" not in policy:
        return
    cap = policy.get("daily_call_cap")
    if type(cap) is not int or cap < 0:
        raise ValueError("invalid_daily_call_cap")
    midnight = _utc_midnight(time.time() if now is None else float(now))
    used = int(conn.execute("SELECT COUNT(*) FROM runs WHERE caller=? AND created_at >= ?", (caller, midnight)).fetchone()[0])
    if used >= cap:
        raise DailyCapExceeded("daily_call_cap_exceeded")


def caller_usage_snapshot(caller_policies: dict, daily_callers: dict[str, int]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for caller, pol in caller_policies.items():
        if isinstance(pol, dict) and type(pol.get("daily_call_cap")) is int:
            out[str(caller)] = {"calls_today": daily_callers.get(str(caller), 0), "daily_call_cap": int(pol["daily_call_cap"])}
    return out


def reap_expired_running(conn: sqlite3.Connection, *, now: float | None = None, on_kill=None, force_all: bool = False) -> int:
    ts = time.time() if now is None else float(now)
    if force_all:
        rows = conn.execute("SELECT id, child_pgid, child_start_ticks FROM runs WHERE state IN ('running', 'cancelling')").fetchall()
        err = "startup_orphan_reaped"
    else:
        rows = conn.execute("SELECT id, child_pgid, child_start_ticks FROM runs WHERE state IN ('running', 'cancelling') AND lease_until < ?", (ts,)).fetchall()
        err = "orphan_lease_expired"
    reaped = 0
    for row in rows:
        if on_kill is not None and row[1]:
            on_kill(row[1], row[2])
        if force_all:
            cur = conn.execute(
                "UPDATE runs SET state='in_doubt', error=?, updated_at=?, finished_at=? "
                "WHERE id=? AND state IN ('running', 'cancelling')",
                (err, ts, ts, str(row[0])),
            )
        else:
            cur = conn.execute(
                "UPDATE runs SET state='in_doubt', error=?, updated_at=?, finished_at=? "
                "WHERE id=? AND state IN ('running', 'cancelling') AND lease_until < ?",
                (err, ts, ts, str(row[0]), ts),
            )
        reaped += max(0, cur.rowcount)
    return reaped


def sweep_and_collect_metrics(
    conn: sqlite3.Connection, last_sweep_at: float, *, now: float | None = None, on_kill=None
) -> tuple[float, dict[str, int], dict[str, float], dict[str, int]]:
    ts = time.time() if now is None else float(now)
    if ts - last_sweep_at >= 60.0:
        reap_expired_running(conn, now=ts, on_kill=on_kill)
        sweep_stale_in_doubt(conn, now=ts)
        last_sweep_at = ts
    return last_sweep_at, daily_lane_counts(conn, now=ts), active_lane_backoffs(conn, now=ts), daily_caller_counts(conn, now=ts)


def sweep_stale_in_doubt(
    conn: sqlite3.Connection, *, now: float | None = None, grace_s: float = DEFAULT_STALE_GRACE_S
) -> int:
    """Preserve trace and settle in_doubt runs whose updated_at is older than grace_s."""
    ts = time.time() if now is None else float(now)
    cutoff = ts - max(0.0, float(grace_s))
    rows = conn.execute(
        "SELECT id, error, trace_path FROM runs WHERE state='in_doubt' AND updated_at < ?", (cutoff,)
    ).fetchall()
    settled = 0
    for run_id, prev_err, trace_path in rows:
        reason = f"{prev_err.strip()}|settled_stale_in_doubt" if (prev_err and prev_err.strip()) else "settled_stale_in_doubt"
        cur = conn.execute(
            "UPDATE runs SET state='failed', error=?, updated_at=?, finished_at=COALESCE(finished_at, ?) "
            "WHERE id=? AND state='in_doubt' AND updated_at < ?",
            (reason, ts, ts, str(run_id), cutoff),
        )
        if cur.rowcount != 1:
            continue
        settled += 1
        if trace_path and Path(str(trace_path)).is_file():
            try:
                with Path(str(trace_path)).open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "settled_stale_in_doubt", "run_id": str(run_id), "reason": reason, "ts": ts}) + "\n")
            except OSError:
                pass
    return settled


def validate_recovery_sweep_interval_s(value: object) -> float:
    """Validate periodic recovery sweep interval in (0, 60.0] seconds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid_recovery_sweep_interval_s")  # noqa: TRY004
    interval = float(value)
    if not math.isfinite(interval) or interval <= 0.0 or interval > MAX_RECOVERY_SWEEP_INTERVAL_S:
        raise ValueError("invalid_recovery_sweep_interval_s")
    return interval


def _default_sweep_log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


class RecoverySweeper:
    """Single gateway-owned periodic recovery sweep calling RouterStore.reap_orphans() without force_all."""

    def __init__(self, sweep_fn, *, interval_s: float = DEFAULT_RECOVERY_SWEEP_INTERVAL_S, log_fn=None, redact_fn=None) -> None:
        self.interval_s = validate_recovery_sweep_interval_s(interval_s)
        self._sweep_fn = sweep_fn
        self._log_fn = log_fn or _default_sweep_log
        self._redact_fn = redact_fn or (lambda s: s)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.sweeps = 0
        self.errors = 0
        self.settled_total = 0
        self.last_ok_at: float | None = None

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="sov-agent-recovery-sweep", daemon=True)
            self._thread.start()
        self._log_fn(f"[sov-agent] recovery_sweep_started interval_s={self.interval_s}")

    def stop(self, timeout_s: float = 5.0) -> bool:
        with self._lock:
            thread = self._thread
            self._stop.set()
        if thread is None:
            return True
        thread.join(timeout=max(0.0, float(timeout_s)))
        stopped = not thread.is_alive()
        with self._lock:
            sweeps, settled, errors = self.sweeps, self.settled_total, self.errors
        if stopped:
            self._log_fn(f"[sov-agent] recovery_sweep_stopped sweeps={sweeps} settled={settled} errors={errors}")
        else:
            self._log_fn(f"[sov-agent] recovery_sweep_stop_timeout timeout_s={timeout_s} sweeps={sweeps} errors={errors}")
        return stopped

    def _run(self) -> None:
        next_at = time.monotonic() + self.interval_s
        while True:
            wait_s = max(0.0, next_at - time.monotonic())
            if self._stop.wait(wait_s):
                return
            tick_start = time.monotonic()
            next_at = tick_start + self.interval_s
            try:
                count = int(self._sweep_fn() or 0)
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self.errors += 1
                    err_n = self.errors
                err = self._redact_fn(f"{type(exc).__name__}: {exc}")
                self._log_fn(f"[sov-agent] recovery_sweep_error count={err_n} interval_s={self.interval_s} err={err}")
                if next_at <= time.monotonic() and self._stop.wait(min(self.interval_s, 1.0)):
                    return
                continue
            with self._lock:
                self.sweeps += 1
                self.last_ok_at = time.time()
                if count > 0:
                    self.settled_total += count
                total = self.settled_total
            if count > 0:
                self._log_fn(f"[sov-agent] recovery_sweep_settled count={count} total={total} interval_s={self.interval_s}")


def record_run_outcome(
    conn: sqlite3.Connection,
    *,
    lane_key: str,
    login_key: str,
    state: str,
    err_redacted: str,
    ans_text: str,
    auth_mtime: float | None,
    now: float,
) -> None:
    """Record post-run ban hold, quota backoff, and auth failure/recovery outcomes."""
    if state != "done" and is_ban_failure(err_redacted, ans_text):
        record_ban_hold(conn, login_key, auth_mtime=auth_mtime, now=now)
        return
    if state != "done" and (backoff_s := classify_quota_backoff_s(err_redacted, ans_text)):
        record_lane_backoff(conn, lane_key, backoff_s, now=now)
    record_auth_outcome(
        conn,
        login_key,
        ok=(state == "done"),
        auth_error=(state != "done" and is_auth_failure(err_redacted, ans_text)),
        auth_mtime=auth_mtime,
        now=now,
    )


def enforce_caller_admission(
    conn: sqlite3.Connection,
    *,
    caller: str,
    policy: dict | None,
    idempotency_key: str | None,
    req_hash: str,
    now: float,
) -> sqlite3.Row | None:
    """Check idempotency replay/conflict and UTC daily_call_cap; return existing row on replay."""
    if idempotency_key:
        existing = conn.execute("SELECT * FROM runs WHERE caller=? AND idempotency_key=?", (caller, idempotency_key)).fetchone()
        if existing is not None:
            if existing["request_hash"] != req_hash:
                raise RuntimeError("idempotency_conflict")
            return existing
    enforce_caller_daily_cap(conn, caller, policy, now=now)
    return None


def finalize_run_row(
    conn: sqlite3.Connection,
    *,
    call_id: str,
    lane_key: str,
    login_key: str,
    result: dict,
    redact_fn,
    auth_mtime: float | None,
    now: float,
) -> None:
    """Persist final run outcome (or complete a pending cancellation) once worker has exited."""
    cur = conn.execute("SELECT state FROM runs WHERE id=?", (call_id,)).fetchone()
    if cur is None:
        return
    if cur["state"] == "cancelling":
        conn.execute("UPDATE runs SET state='cancelled', error='cancelled', updated_at=?, finished_at=? WHERE id=?", (now, now, call_id))
        return
    if cur["state"] != "running":
        return

    def _s_int(val: object) -> int:
        return min(val, (1 << 63) - 1) if type(val) is int and val >= 0 else 0

    state = str(result.get("state") or ("done" if result.get("ok") else "failed"))
    err_redacted, ans_text = redact_fn(str(result.get("error") or "")), redact_fn(str(result.get("answer") or ""))
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "UPDATE runs SET state=?, answer=?, error=?, session_id=?, input_tokens=?, output_tokens=?, cache_read_tokens=?, cache_creation_tokens=?, tool_calls=?, tool_errors=?, trace_path=COALESCE(?, trace_path), updated_at=?, finished_at=? WHERE id=?",
            (
                state, ans_text, err_redacted, result.get("session_id"),
                _s_int(result.get("input_tokens")), _s_int(result.get("output_tokens")), _s_int(result.get("cache_read_tokens")), _s_int(result.get("cache_creation_tokens")),
                _s_int(result.get("tool_calls")), _s_int(result.get("tool_errors")), result.get("trace_path"), now, now, call_id,
            ),
        )
        record_run_outcome(
            conn, lane_key=lane_key, login_key=login_key, state=state,
            err_redacted=err_redacted, ans_text=ans_text, auth_mtime=auth_mtime, now=now,
        )
        if "workspace_patch" in result:
            conn.execute(
                "INSERT OR REPLACE INTO run_workspace_artifacts (run_id, base_sha, changed_files_json, patch, patch_sha256) VALUES (?, ?, ?, ?, ?)",
                (call_id, result.get("workspace_base_sha"), json.dumps(result.get("changed_files") or []), str(result.get("workspace_patch") or ""), result.get("workspace_patch_sha256")),
            )
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
