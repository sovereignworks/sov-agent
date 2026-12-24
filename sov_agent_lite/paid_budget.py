"""Fail-closed paid-lane SQLite reservation ledger, overrun circuit breaker, and settlement."""

from __future__ import annotations

import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

from .paid_grants import (
    BLOCKED_CALLERS,
    DEFAULT_MAX_CALL_USD,
    DEFAULT_MAX_DAY_USD,
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_MAX_TOTAL_USD,
    DEFAULT_OPENROUTER_ENDPOINT,
    DEFAULT_PAID_GRANT_PATH,
    FORBIDDEN_DATA_CLASSES,
    PERMITTED_DATA_CLASSES,
    PaidBudgetExceeded,
    PaidPolicyDenied,
    PaidSettlementConflict,
    check_paid_grant,
    compute_worst_case_cost_usd,
    explicit_lane_allowed,
    read_active_grants_snapshot,
    validate_lane_endpoint_and_paid,
    validate_openrouter_endpoint,
    write_paid_grants,
)

__all__ = [
    "BLOCKED_CALLERS",
    "DEFAULT_MAX_CALL_USD",
    "DEFAULT_MAX_DAY_USD",
    "DEFAULT_MAX_OUTPUT_TOKENS",
    "DEFAULT_MAX_TOTAL_USD",
    "DEFAULT_OPENROUTER_ENDPOINT",
    "DEFAULT_PAID_GRANT_PATH",
    "FORBIDDEN_DATA_CLASSES",
    "PERMITTED_DATA_CLASSES",
    "PaidBudgetExceeded",
    "PaidPolicyDenied",
    "PaidSettlementConflict",
    "authorize_and_reserve_paid",
    "check_paid_grant",
    "compute_worst_case_cost_usd",
    "ensure_paid_budget_tables",
    "explicit_lane_allowed",
    "paid_status_snapshot",
    "reserve_lane_if_paid",
    "reserve_paid_call",
    "settle_lane_if_paid",
    "settle_paid_call",
    "settle_paid_from_result",
    "validate_lane_endpoint_and_paid",
    "validate_openrouter_endpoint",
    "write_paid_grants",
]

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


def ensure_paid_budget_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS paid_spend_ledger ("
        "call_id TEXT PRIMARY KEY, service TEXT NOT NULL, caller TEXT NOT NULL, "
        "task_id TEXT NOT NULL DEFAULT '', reserved_usd REAL NOT NULL, actual_usd REAL, "
        "state TEXT NOT NULL, day_utc TEXT NOT NULL, actual_provider TEXT, "
        "created_at REAL NOT NULL, updated_at REAL NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS paid_overrun_holds ("
        "service TEXT PRIMARY KEY, call_id TEXT NOT NULL, reserved_usd REAL NOT NULL, "
        "actual_usd REAL NOT NULL, created_at REAL NOT NULL)"
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(paid_spend_ledger)").fetchall()}
    if "task_id" not in cols:
        conn.execute("ALTER TABLE paid_spend_ledger ADD COLUMN task_id TEXT NOT NULL DEFAULT ''")
    if "actual_provider" not in cols:
        conn.execute("ALTER TABLE paid_spend_ledger ADD COLUMN actual_provider TEXT")


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")


def _ledger_sum(conn: sqlite3.Connection, sql: str, params: tuple) -> float:
    return float(conn.execute(sql, params).fetchone()[0])


def _enforce_paid_caps(
    conn: sqlite3.Connection, *, service: str, day: str, res: float,
    max_day_usd: float, max_total_usd: float, task_id: str, task_budget_usd: float | None,
) -> None:
    if conn.execute("SELECT 1 FROM paid_overrun_holds WHERE service=?", (service,)).fetchone() is not None:
        raise PaidBudgetExceeded("paid_overrun_hold_active")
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
        return None
    return max(0.0, float(actual_usd))


def _verify_settled_row(conn: sqlite3.Connection, call_id: str, target_val: float | None) -> None:
    row = conn.execute("SELECT state, actual_usd FROM paid_spend_ledger WHERE call_id=?", (call_id,)).fetchone()
    if row is None:
        raise PaidSettlementConflict("paid_call_not_found")
    prev_val = float(row[1]) if row[1] is not None else None
    if prev_val != target_val:
        raise PaidSettlementConflict("paid_settlement_conflict")


def _record_overrun_if_exceeded(conn: sqlite3.Connection, call_id: str, target_val: float | None, ts: float) -> None:
    if target_val is None:
        return
    row = conn.execute("SELECT service, reserved_usd FROM paid_spend_ledger WHERE call_id=?", (call_id,)).fetchone()
    if row is not None and target_val > float(row[1]) + 1e-9:
        conn.execute(
            "INSERT OR REPLACE INTO paid_overrun_holds (service, call_id, reserved_usd, actual_usd, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (str(row[0]), call_id, float(row[1]), float(target_val), ts),
        )


def settle_paid_call(
    conn: sqlite3.Connection,
    *,
    call_id: str,
    actual_usd: float | None,
    failed_without_charge: bool = False,
    actual_provider: str | None = None,
    now: float | None = None,
) -> None:
    """Settle a reserved call exactly once. Records overrun holds if actual spend exceeds reservation."""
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
        _record_overrun_if_exceeded(conn, call_id, target_val, ts)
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
    prompt: str,
    attachments: tuple = (),
    explicitly_requested: bool,
    now: float | None = None,
) -> dict:
    """Authorize named-task grant, prove worst-case cost fits reservation, and atomically reserve."""
    grant = check_paid_grant(
        grant_path, caller=caller, story_id=story_id,
        model=str(getattr(lane, "model", "")), input_tiers=input_tiers, now=now,
    )
    lane_cap = float(getattr(lane, "max_call_usd", DEFAULT_MAX_CALL_USD))
    reserve = min(lane_cap, grant["max_call_usd"])
    worst_case = compute_worst_case_cost_usd(
        prompt, attachments=attachments,
        max_price=grant["max_price"], max_output_tokens=grant["max_output_tokens"],
    )
    if worst_case > reserve + 1e-9:
        raise PaidBudgetExceeded("paid_worst_case_cost_exceeds_cap")
    reserve_paid_call(
        conn, call_id=call_id, service=str(getattr(lane, "service", "openrouter")),
        caller=caller, explicitly_requested=explicitly_requested, reserve_usd=reserve,
        max_call_usd=grant["max_call_usd"], max_day_usd=grant["max_day_usd"],
        max_total_usd=grant["max_total_usd"], task_id=grant["task_id"],
        task_budget_usd=grant["task_budget_usd"], now=now,
    )
    return {
        "provider": {
            "only": list(grant["allowed_providers"]),
            "allow_fallbacks": False,
            "data_collection": "deny",
            "zdr": True,
            "max_price": dict(grant["max_price"]),
        },
        "max_tokens": int(grant["max_output_tokens"]),
        "max_call_usd": reserve,
        "requested_model": str(getattr(lane, "model", "")),
    }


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


def reserve_lane_if_paid(
    conn: sqlite3.Connection, *, grant_path: str | Path | None, lane, call_id: str, caller: str,
    select: dict | None, resolved_alias: str | None, story_id: str | None, input_tiers: list[str] | None,
    prompt: str, attachments: tuple, now: float,
) -> dict | None:
    if not lane.paid:
        return None
    explicit = bool(resolved_alias is None and isinstance(select, dict) and select.get("client") == lane.client and select.get("model") == lane.model)
    return authorize_and_reserve_paid(
        conn, grant_path=grant_path, call_id=call_id, lane=lane, caller=caller, story_id=story_id,
        input_tiers=input_tiers, prompt=prompt, attachments=attachments, explicitly_requested=explicit, now=now,
    )


def settle_lane_if_paid(
    conn: sqlite3.Connection, lane, call_id: str, state: str, result: dict, now: float,
    *, ignore_already_settled: bool = False,
) -> None:
    if lane is not None and lane.paid:
        settle_paid_from_result(conn, call_id=call_id, state=state, result=result, now=now, ignore_already_settled=ignore_already_settled)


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
    overrun_row = conn.execute(
        "SELECT call_id, reserved_usd, actual_usd FROM paid_overrun_holds WHERE service=?",
        (service,),
    ).fetchone()
    enabled, grants = read_active_grants_snapshot(grant_path, ts)
    return {
        "enabled": enabled,
        "active": bool(enabled and grants and overrun_row is None),
        "overrun_hold": (
            {"call_id": overrun_row[0], "reserved_usd": float(overrun_row[1]), "actual_usd": float(overrun_row[2])}
            if overrun_row is not None else None
        ),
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
