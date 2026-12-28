"""Claude OAuth expiry margin, lifetime refusal, log rate-limiting, and capacity metadata helpers."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

DEFAULT_EXPIRY_MARGIN_S = 60.0
MIN_CLAUDE_EXPIRY_MARGIN_S = 900.0
CLAUDE_EXPIRY_SAFETY_MARGIN_S = 900.0
CLAUDE_LOGIN_LIFETIME_S = float(os.environ.get("CLAUDE_LOGIN_LIFETIME_S", str(8 * 3600)))
CLAUDE_REFUSAL_LOG_INTERVAL_S = float(os.environ.get("CLAUDE_REFUSAL_LOG_INTERVAL_S", "60"))
if not (CLAUDE_LOGIN_LIFETIME_S > MIN_CLAUDE_EXPIRY_MARGIN_S):
    raise ValueError(f"claude_login_lifetime_below_floor:{CLAUDE_LOGIN_LIFETIME_S}<={MIN_CLAUDE_EXPIRY_MARGIN_S}")
if not (CLAUDE_REFUSAL_LOG_INTERVAL_S > 0.0):
    raise ValueError(f"invalid_claude_refusal_log_interval:{CLAUDE_REFUSAL_LOG_INTERVAL_S}")

_refusal_log_lock = threading.Lock()
_refusal_log_state: dict[str, object] = {"reason": "", "at": 0.0}


def validate_claude_expiry_margin_s(value: object) -> float:
    """Reject missing/invalid margins or any value below the 900s safety floor."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid_claude_expiry_margin_s")  # noqa: TRY004
    val = float(value)
    if not (0.0 <= val < float("inf")):
        raise ValueError("invalid_claude_expiry_margin_s")
    if val < MIN_CLAUDE_EXPIRY_MARGIN_S:
        raise ValueError(f"claude_expiry_margin_below_floor:{val}<{int(MIN_CLAUDE_EXPIRY_MARGIN_S)}")
    return val


def log_claude_refusal(reason_kind: str, rem: int, need: int, now: float) -> None:
    """Rate-limit refusal logs to once per state change or CLAUDE_REFUSAL_LOG_INTERVAL_S."""
    with _refusal_log_lock:
        last_reason = str(_refusal_log_state.get("reason") or "")
        last_at = float(_refusal_log_state.get("at") or 0.0)  # type: ignore[arg-type]
        if reason_kind == last_reason and (now - last_at) < CLAUDE_REFUSAL_LOG_INTERVAL_S:
            return
        _refusal_log_state["reason"] = reason_kind
        _refusal_log_state["at"] = now
    print(f"auth_gate: refusing claude call reason={reason_kind} remaining_s={rem} need_s={need}", flush=True)


def check_claude_oauth(data: dict[str, Any], now: float, margin_s: float, *, epoch_fn, call_deadline_s: float = 0.0, safety_margin_s: float = CLAUDE_EXPIRY_SAFETY_MARGIN_S) -> tuple[bool, str]:
    """Validate Claude OAuth expiry against deadline + safety margin and login lifetime."""
    oa = data.get("claudeAiOauth")
    if not isinstance(oa, dict):
        return False, "claude_missing_oauth"
    exp = epoch_fn(oa.get("expiresAt"))
    if exp is None:
        return False, "claude_missing_expires_at"
    rem, need = int(max(exp - now, 0)), int(margin_s)
    if call_deadline_s > 0 and (float(call_deadline_s) + float(safety_margin_s)) >= CLAUDE_LOGIN_LIFETIME_S:
        log_claude_refusal("deadline_exceeds_login_lifetime", rem, need, now)
        return False, f"deadline_exceeds_login_lifetime:deadline_s={int(call_deadline_s)}:need_s={need}:lifetime_s={int(CLAUDE_LOGIN_LIFETIME_S)}"
    if exp <= now + DEFAULT_EXPIRY_MARGIN_S:
        return False, "claude_access_expired"
    if exp <= now + margin_s:
        log_claude_refusal("claude_expiry_too_close", rem, need, now)
        return False, f"claude_expiry_too_close:remaining_s={rem}:need_s={need}"
    rexp = epoch_fn(oa.get("refreshTokenExpiresAt"))
    if rexp is not None and rexp <= now:
        return False, "claude_refresh_expired"
    with _refusal_log_lock:
        _refusal_log_state["reason"] = ""
    return True, "ok"


def claude_capacity_extras(path: Path | None, now: float, *, epoch_fn, ok: bool, claude_expiry_margin_s: float) -> dict[str, object]:
    """Return non-secret Claude expiry and max admissible deadline for /v1/capacity."""
    if path is None or path.is_symlink() or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    oa = data.get("claudeAiOauth") if isinstance(data, dict) else None
    exp = epoch_fn(oa.get("expiresAt")) if isinstance(oa, dict) else None
    if exp is None:
        return {}
    rem = int(max(exp - now, 0))
    return {"auth_expires_in_s": rem, "auth_max_deadline_s": max(0, int(rem - claude_expiry_margin_s)) if ok else 0}
