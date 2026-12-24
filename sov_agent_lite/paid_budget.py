"""Fail-closed paid-lane spend guard, named-task grants, provider pinning, and ledger.

Enforces architecture decision da845f7d:
- Named tasks only (no wildcard / all-tasks switch).
- Each grant binds caller, task_id, expiry, cumulative task budget, permitted data classes,
  approved hosting providers, and exact models.
- Never enables auto-fallback or permits household/finance inputs on paid hosts.
- Preserves global hard ceilings ($0.50/call, $5.00/day, $20.00/total).
"""

from __future__ import annotations

import json
import math
import os
import sqlite3
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_MAX_CALL_USD = 0.50
DEFAULT_MAX_DAY_USD = 5.00
DEFAULT_MAX_TOTAL_USD = 20.00
DEFAULT_PAID_GRANT_PATH = "/etc/sovworks/openrouter_grant.json"
DEFAULT_OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
BLOCKED_CALLERS = frozenset({"hq-director", "story-coach", "finance", "household"})
PERMITTED_DATA_CLASSES = frozenset({"code", "book", "synthetic_test", "public_docs", "external_ok"})
FORBIDDEN_DATA_CLASSES = frozenset({"household", "finance", "pii", "credentials", "secrets"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_GRANT_BYTES = 65_536
_UNBILLED_ERROR_PREFIXES = (
    "http_400",
    "http_401",
    "http_402",
    "http_403",
    "http_404",
    "http_429",
    "local_http_error:",
    "missing_openrouter_api_key",
    "missing_openrouter_provider_routing",
    "openrouter_lane_stateless_only",
    "ValueError: missing_openrouter_api_key",
    "ValueError: missing_openrouter_provider_routing",
    "ValueError: openrouter_lane_stateless_only",
)


class PaidBudgetExceeded(RuntimeError):
    """Raised when a paid call would exceed per-call, per-task, daily, or total caps."""


class PaidPolicyDenied(PermissionError):
    """Raised when a caller, grant, data class, provider, or selector violates paid isolation rules."""


class PaidSettlementConflict(RuntimeError):
    """Raised when a late settlement conflicts with an already-settled call."""


def ensure_paid_budget_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS paid_spend_ledger ("
        "call_id TEXT PRIMARY KEY, service TEXT NOT NULL, caller TEXT NOT NULL, "
        "task_id TEXT NOT NULL DEFAULT '', reserved_usd REAL NOT NULL, actual_usd REAL, "
        "state TEXT NOT NULL, day_utc TEXT NOT NULL, actual_provider TEXT, "
        "created_at REAL NOT NULL, updated_at REAL NOT NULL)"
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(paid_spend_ledger)").fetchall()}
    if "task_id" not in cols:
        conn.execute("ALTER TABLE paid_spend_ledger ADD COLUMN task_id TEXT NOT NULL DEFAULT ''")
    if "actual_provider" not in cols:
        conn.execute("ALTER TABLE paid_spend_ledger ADD COLUMN actual_provider TEXT")


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")


def validate_openrouter_endpoint(endpoint: str) -> str:
    ep = str(endpoint or "").strip() or DEFAULT_OPENROUTER_ENDPOINT
    p = urlparse(ep)
    if not p.hostname or p.username or p.password:
        raise ValueError("invalid_openrouter_endpoint")
    if p.scheme == "https" or (p.scheme == "http" and p.hostname in _LOOPBACK_HOSTS):
        return ep
    raise ValueError("invalid_openrouter_endpoint")


def _read_grant_file(grant_path: str | Path | None) -> dict:
    if not grant_path:
        raise PaidPolicyDenied("paid_grant_disabled")
    path = Path(grant_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise PaidPolicyDenied("paid_grant_disabled") from exc
    try:
        raw = os.read(fd, _MAX_GRANT_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_GRANT_BYTES:
        raise PaidPolicyDenied("paid_grant_invalid")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise PaidPolicyDenied("paid_grant_invalid") from exc
    if not isinstance(data, dict):
        raise PaidPolicyDenied("paid_grant_invalid")
    return data


def _parse_bounded_cap(raw: object, ceiling: float) -> float:
    if raw is None:
        return ceiling
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or float(raw) <= 0:
        raise PaidPolicyDenied("paid_grant_invalid")
    return min(float(raw), ceiling)


def _normalize_named_list(raw: object, *, lower: bool = False) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise PaidPolicyDenied("paid_grant_invalid")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise PaidPolicyDenied("paid_grant_invalid")
        val = item.strip().lower() if lower else item.strip()
        if val == "*" or "*" in val:
            raise PaidPolicyDenied("paid_wildcard_forbidden")
        if val not in seen:
            seen.add(val)
            out.append(val)
    return tuple(out)


def _validate_data_classes(raw: object) -> tuple[str, ...]:
    classes = _normalize_named_list(raw, lower=True)
    if any(c in FORBIDDEN_DATA_CLASSES or c not in PERMITTED_DATA_CLASSES for c in classes):
        raise PaidPolicyDenied("paid_data_class_forbidden")
    return classes


def _validate_max_price(raw: object) -> dict[str, float] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or not raw or (set(raw) - {"prompt", "completion", "request", "image"}):
        raise PaidPolicyDenied("paid_grant_invalid")
    out: dict[str, float] = {}
    for k, v in raw.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or float(v) < 0:
            raise PaidPolicyDenied("paid_grant_invalid")
        out[str(k)] = float(v)
    return out


def _validate_grant_entry(entry: object) -> dict:
    if not isinstance(entry, dict):
        raise PaidPolicyDenied("paid_grant_invalid")
    task_id = str(entry.get("task_id") or "").strip()
    caller = str(entry.get("caller") or "").strip()
    if not task_id or "*" in task_id or not caller or "*" in caller:
        raise PaidPolicyDenied("paid_wildcard_forbidden")
    if caller.lower() in BLOCKED_CALLERS:
        raise PaidPolicyDenied("caller_forbidden_on_paid_host")
    exp = entry.get("expires_at")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
        raise PaidPolicyDenied("paid_grant_invalid")
    task_budget = _parse_bounded_cap(entry.get("task_budget_usd"), DEFAULT_MAX_TOTAL_USD)
    if entry.get("task_budget_usd") is None:
        raise PaidPolicyDenied("paid_grant_invalid")
    return {
        "task_id": task_id,
        "caller": caller,
        "expires_at": float(exp),
        "task_budget_usd": task_budget,
        "max_call_usd": _parse_bounded_cap(entry.get("max_call_usd"), DEFAULT_MAX_CALL_USD),
        "max_day_usd": _parse_bounded_cap(entry.get("max_day_usd"), DEFAULT_MAX_DAY_USD),
        "max_total_usd": _parse_bounded_cap(entry.get("max_total_usd"), DEFAULT_MAX_TOTAL_USD),
        "allowed_data_classes": _validate_data_classes(entry.get("allowed_data_classes")),
        "allowed_providers": _normalize_named_list(entry.get("allowed_providers")),
        "allowed_models": _normalize_named_list(entry.get("allowed_models")),
        "max_price": _validate_max_price(entry.get("max_price")),
        "note": str(entry.get("note") or "").strip(),
    }


def _validate_call_data_classes(input_tiers: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not input_tiers or not isinstance(input_tiers, (list, tuple)):
        raise PaidPolicyDenied("paid_data_class_required")
    out: list[str] = []
    for raw in input_tiers:
        if not isinstance(raw, str) or not raw.strip():
            raise PaidPolicyDenied("paid_data_class_required")
        val = raw.strip().lower()
        if val in FORBIDDEN_DATA_CLASSES or val not in PERMITTED_DATA_CLASSES:
            raise PaidPolicyDenied("paid_data_class_forbidden")
        out.append(val)
    return tuple(out)


def _find_matching_grant(grants: object, caller: str, sid: str) -> dict:
    if not isinstance(grants, list) or not grants:
        raise PaidPolicyDenied("paid_task_not_authorized")
    caller_str = str(caller).strip()
    for raw_entry in grants:
        parsed = _validate_grant_entry(raw_entry)
        if parsed["task_id"] == sid and parsed["caller"] == caller_str:
            return parsed
    raise PaidPolicyDenied("paid_task_not_authorized")


def check_paid_grant(
    grant_path: str | Path | None,
    *,
    caller: str,
    story_id: str | None,
    model: str,
    input_tiers: list[str] | tuple[str, ...] | None,
    now: float | None = None,
) -> dict:
    """Fail-closed named-task check binding caller, task, expiry, budget, data class, provider, and model."""
    if str(caller or "").strip().lower() in BLOCKED_CALLERS:
        raise PaidPolicyDenied("caller_forbidden_on_paid_host")
    data = _read_grant_file(grant_path)
    if data.get("enabled") is not True:
        raise PaidPolicyDenied("paid_grant_disabled")
    sid = story_id.strip() if isinstance(story_id, str) else ""
    if not sid or "*" in sid:
        raise PaidPolicyDenied("paid_task_not_authorized")
    call_classes = _validate_call_data_classes(input_tiers)
    matched = _find_matching_grant(data.get("grants"), caller, sid)
    ts = time.time() if now is None else float(now)
    if ts >= matched["expires_at"]:
        raise PaidPolicyDenied("paid_grant_expired")
    if str(model or "").strip() not in matched["allowed_models"]:
        raise PaidPolicyDenied("paid_model_not_authorized")
    if any(c not in matched["allowed_data_classes"] for c in call_classes):
        raise PaidPolicyDenied("paid_data_class_not_authorized")
    return matched


def _atomic_write_json(target: Path, payload: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".openrouter-grant-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_paid_grants(
    grant_path: str | Path,
    *,
    enabled: bool,
    grants: list[dict] | tuple[dict, ...] = (),
    now: float | None = None,
) -> dict:
    """Atomically write named-task paid grant policy (no secrets stored; symlinks & wildcards refused)."""
    target = Path(grant_path)
    if target.is_symlink():
        raise ValueError("grant_symlink_refused")
    validated = [_validate_grant_entry(g) for g in grants] if enabled else []
    if enabled and not validated:
        raise ValueError("enabled_grant_requires_named_tasks")
    serializable = [
        {
            **g,
            "allowed_data_classes": list(g["allowed_data_classes"]),
            "allowed_providers": list(g["allowed_providers"]),
            "allowed_models": list(g["allowed_models"]),
        }
        for g in validated
    ]
    ts = time.time() if now is None else float(now)
    payload = {"enabled": bool(enabled), "grants": serializable, "updated_at": ts}
    _atomic_write_json(target, payload)
    return payload


def _ledger_sum(conn: sqlite3.Connection, sql: str, params: tuple) -> float:
    return float(conn.execute(sql, params).fetchone()[0])


def _enforce_paid_caps(
    conn: sqlite3.Connection, *, service: str, day: str, res: float,
    max_day_usd: float, max_total_usd: float, task_id: str, task_budget_usd: float | None,
) -> None:
    if task_budget_usd is not None:
        task_used = _ledger_sum(
            conn,
            "SELECT COALESCE(SUM(COALESCE(actual_usd, reserved_usd)), 0.0) "
            "FROM paid_spend_ledger WHERE service=? AND task_id=? AND state IN ('reserved', 'settled')",
            (service, str(task_id)),
        )
        if task_used + res > min(float(task_budget_usd), DEFAULT_MAX_TOTAL_USD) + 1e-9:
            raise PaidBudgetExceeded("paid_task_budget_exceeded")
    day_used = _ledger_sum(
        conn,
        "SELECT COALESCE(SUM(COALESCE(actual_usd, reserved_usd)), 0.0) "
        "FROM paid_spend_ledger WHERE service=? AND day_utc=? AND state IN ('reserved', 'settled')",
        (service, day),
    )
    if day_used + res > min(float(max_day_usd), DEFAULT_MAX_DAY_USD) + 1e-9:
        raise PaidBudgetExceeded("paid_daily_cap_exceeded")
    total_used = _ledger_sum(
        conn,
        "SELECT COALESCE(SUM(COALESCE(actual_usd, reserved_usd)), 0.0) "
        "FROM paid_spend_ledger WHERE service=? AND state IN ('reserved', 'settled')",
        (service,),
    )
    if total_used + res > min(float(max_total_usd), DEFAULT_MAX_TOTAL_USD) + 1e-9:
        raise PaidBudgetExceeded("paid_total_cap_exceeded")


def reserve_paid_call(
    conn: sqlite3.Connection,
    *,
    call_id: str,
    service: str,
    caller: str,
    explicitly_requested: bool,
    reserve_usd: float = DEFAULT_MAX_CALL_USD,
    max_call_usd: float = DEFAULT_MAX_CALL_USD,
    max_day_usd: float = DEFAULT_MAX_DAY_USD,
    max_total_usd: float = DEFAULT_MAX_TOTAL_USD,
    task_id: str = "",
    task_budget_usd: float | None = None,
    blocked_callers: frozenset[str] = BLOCKED_CALLERS,
    now: float | None = None,
) -> float:
    """Atomically reserve worst-case call cost under BEGIN IMMEDIATE against all caps."""
    if not explicitly_requested:
        raise PaidPolicyDenied("paid_lane_requires_explicit_selection")
    if str(caller or "").strip().lower() in blocked_callers:
        raise PaidPolicyDenied("caller_forbidden_on_paid_host")
    res = float(reserve_usd)
    if res <= 0 or res > min(float(max_call_usd), DEFAULT_MAX_CALL_USD):
        raise PaidBudgetExceeded("paid_call_cap_exceeded")
    ts = time.time() if now is None else float(now)
    day = _utc_day(ts)
    started_tx = not conn.in_transaction
    if started_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        _enforce_paid_caps(
            conn, service=service, day=day, res=res,
            max_day_usd=max_day_usd, max_total_usd=max_total_usd,
            task_id=task_id, task_budget_usd=task_budget_usd,
        )
        conn.execute(
            "INSERT INTO paid_spend_ledger (call_id, service, caller, task_id, reserved_usd, actual_usd, state, day_utc, actual_provider, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, NULL, 'reserved', ?, NULL, ?, ?)",
            (call_id, service, caller, str(task_id), res, day, ts, ts),
        )
        if started_tx:
            conn.execute("COMMIT")
        return res
    except Exception:
        if started_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _resolve_settlement_target(actual_usd: float | None, failed_without_charge: bool) -> float | None:
    if failed_without_charge and actual_usd is None:
        return 0.0
    if actual_usd is None:
        # Fail conservative: keep reserved worst-case amount rather than assuming $0.
        return None
    return max(0.0, float(actual_usd))


def _verify_settled_row(conn: sqlite3.Connection, call_id: str, target_val: float | None) -> None:
    row = conn.execute("SELECT state, actual_usd FROM paid_spend_ledger WHERE call_id=?", (call_id,)).fetchone()
    if row is None:
        raise PaidSettlementConflict("paid_call_not_found")
    prev_val = float(row[1]) if row[1] is not None else None
    if prev_val != target_val:
        raise PaidSettlementConflict("paid_settlement_conflict")


def settle_paid_call(
    conn: sqlite3.Connection,
    *,
    call_id: str,
    actual_usd: float | None,
    failed_without_charge: bool = False,
    actual_provider: str | None = None,
    now: float | None = None,
) -> None:
    """Settle a reserved call exactly once. Reject conflicting replays after settlement."""
    ts = time.time() if now is None else float(now)
    target_val = _resolve_settlement_target(actual_usd, failed_without_charge)
    provider = str(actual_provider).strip() if isinstance(actual_provider, str) and actual_provider.strip() else None
    started_tx = not conn.in_transaction
    if started_tx:
        conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "UPDATE paid_spend_ledger SET actual_usd=?, actual_provider=COALESCE(?, actual_provider), state='settled', updated_at=? "
            "WHERE call_id=? AND state='reserved'",
            (target_val, provider, ts, call_id),
        )
        if cur.rowcount == 0:
            _verify_settled_row(conn, call_id, target_val)
        if started_tx:
            conn.execute("COMMIT")
    except Exception:
        if started_tx and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def authorize_and_reserve_paid(
    conn: sqlite3.Connection,
    *,
    grant_path: str | Path | None,
    call_id: str,
    lane,
    caller: str,
    story_id: str | None,
    input_tiers: list[str] | tuple[str, ...] | None,
    explicitly_requested: bool,
    now: float | None = None,
) -> dict:
    """Authorize against Mark's named-task grant, atomically reserve budget, and return provider routing."""
    grant = check_paid_grant(
        grant_path, caller=caller, story_id=story_id,
        model=str(getattr(lane, "model", "")), input_tiers=input_tiers, now=now,
    )
    lane_cap = float(getattr(lane, "max_call_usd", DEFAULT_MAX_CALL_USD))
    reserve = min(lane_cap, grant["max_call_usd"])
    reserve_paid_call(
        conn,
        call_id=call_id,
        service=str(getattr(lane, "service", "openrouter")),
        caller=caller,
        explicitly_requested=explicitly_requested,
        reserve_usd=reserve,
        max_call_usd=grant["max_call_usd"],
        max_day_usd=grant["max_day_usd"],
        max_total_usd=grant["max_total_usd"],
        task_id=grant["task_id"],
        task_budget_usd=grant["task_budget_usd"],
        now=now,
    )
    routing: dict = {
        "only": list(grant["allowed_providers"]),
        "allow_fallbacks": False,
        "data_collection": "deny",
        "zdr": True,
    }
    if grant.get("max_price"):
        routing["max_price"] = dict(grant["max_price"])
    return routing


def _is_unbilled_failure(state: str, result: dict, cost_usd: float | None) -> bool:
    if state != "failed" or cost_usd is not None or result.get("timed_out"):
        return False
    err = str(result.get("error") or "").strip()
    return any(err.startswith(prefix) for prefix in _UNBILLED_ERROR_PREFIXES)


def settle_paid_from_result(
    conn: sqlite3.Connection,
    *,
    call_id: str,
    state: str,
    result: dict,
    now: float | None = None,
    ignore_already_settled: bool = False,
) -> None:
    raw_cost = result.get("cost_usd")
    cost_usd = float(raw_cost) if not isinstance(raw_cost, bool) and isinstance(raw_cost, (int, float)) else None
    provider = result.get("provider") if isinstance(result.get("provider"), str) else None
    unbilled = _is_unbilled_failure(state, result, cost_usd)
    try:
        settle_paid_call(
            conn, call_id=call_id, actual_usd=cost_usd, failed_without_charge=unbilled,
            actual_provider=provider, now=now,
        )
    except PaidSettlementConflict:
        if not ignore_already_settled:
            raise


def _read_active_grants_snapshot(grant_path: str | Path | None, ts: float) -> tuple[bool, list[dict]]:
    try:
        data = _read_grant_file(grant_path)
    except PaidPolicyDenied:
        return False, []
    if data.get("enabled") is not True or not isinstance(data.get("grants"), list):
        return False, []
    active: list[dict] = []
    for raw in data["grants"]:
        try:
            parsed = _validate_grant_entry(raw)
        except PaidPolicyDenied:
            continue
        if ts < parsed["expires_at"]:
            active.append({
                "task_id": parsed["task_id"],
                "caller": parsed["caller"],
                "expires_at": parsed["expires_at"],
                "task_budget_usd": parsed["task_budget_usd"],
                "allowed_data_classes": list(parsed["allowed_data_classes"]),
                "allowed_providers": list(parsed["allowed_providers"]),
                "allowed_models": list(parsed["allowed_models"]),
                "note": parsed["note"],
            })
    return True, active


def paid_status_snapshot(
    conn: sqlite3.Connection,
    *,
    grant_path: str | Path | None,
    service: str = "openrouter",
    now: float | None = None,
) -> dict:
    ts = time.time() if now is None else float(now)
    day = _utc_day(ts)
    day_used = _ledger_sum(
        conn,
        "SELECT COALESCE(SUM(COALESCE(actual_usd, reserved_usd)), 0.0) "
        "FROM paid_spend_ledger WHERE service=? AND day_utc=? AND state IN ('reserved', 'settled')",
        (service, day),
    )
    total_used = _ledger_sum(
        conn,
        "SELECT COALESCE(SUM(COALESCE(actual_usd, reserved_usd)), 0.0) "
        "FROM paid_spend_ledger WHERE service=? AND state IN ('reserved', 'settled')",
        (service,),
    )
    enabled, grants = _read_active_grants_snapshot(grant_path, ts)
    return {
        "enabled": enabled,
        "active": bool(enabled and grants),
        "grants": grants,
        "service": service,
        "day_utc": day,
        "day_used_usd": round(day_used, 6),
        "total_used_usd": round(total_used, 6),
        "caps": {
            "max_call_usd": DEFAULT_MAX_CALL_USD,
            "max_day_usd": DEFAULT_MAX_DAY_USD,
            "max_total_usd": DEFAULT_MAX_TOTAL_USD,
        },
    }
