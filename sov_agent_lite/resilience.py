"""Stale in_doubt run settlement, daily per-lane call counts, and reactive quota/ban backoffs."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

_AUTH_REVOKED_RE = re.compile(
    r"(oauth\s+token\s+(?:has\s+been\s+)?revoked|token\s+(?:has\s+been\s+)?revoked|failed\s+to\s+authenticate\s*:[^\n]*revoked|invalid_grant[^\n]*revoked)",
    re.IGNORECASE,
)
_BAN_RE = re.compile(
    r"(account\s+suspended|account\s+banned|access\s+revoked|policy\s+violation.*disabled|terms\s+of\s+service.*suspended)",
    re.IGNORECASE,
)
_QUOTA_RE = re.compile(
    r"(\b429\b|rate[\s_-]*limit|quota[\s_-]*exceeded|too\s+many\s+requests|usage\s+limit|credit\s+balance|exhausted\s+your\s+capacity|hit\s+your\s+limit)",
    re.IGNORECASE,
)
_LOCAL_UNAVAIL_RE = re.compile(r"\b(local_http_error|http_502|http_503)\b", re.IGNORECASE)
DEFAULT_STALE_GRACE_S = 300.0
AUTH_REVOKED_BACKOFF_S = 3600.0
QUOTA_BACKOFF_S = 600.0
BAN_BACKOFF_S = 3600.0
LOCAL_UNAVAIL_BACKOFF_S = 60.0


class DailyCapExceeded(RuntimeError):
    """Raised when a caller reaches its configured UTC daily_call_cap."""


def _utc_midnight(ts: float) -> float:
    return datetime.fromtimestamp(ts, tz=UTC).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def ensure_resilience_tables(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS service_backoffs (service TEXT PRIMARY KEY, backoff_until REAL NOT NULL, updated_at REAL NOT NULL)")


def auth_service_key(client: str, service: str) -> str:
    return f"auth:{client}/{service}"


def backoff_target_key(scope: str, lane_key: str, client: str, service: str) -> str:
    return auth_service_key(client, service) if scope == "auth" else lane_key


def lane_paused_until(backoffs: dict[str, float], lane_key: str, client: str, service: str) -> float | None:
    vals = [v for k in (lane_key, auth_service_key(client, service)) if (v := backoffs.get(k)) is not None]
    return max(vals) if vals else None


def classify_backoff(error: str, answer: str = "") -> tuple[str, float] | None:
    """Classify reactive pause scope ('auth'|'lane') and duration (s); auth matches error text only."""
    if _AUTH_REVOKED_RE.search(error or ""):
        return ("auth", AUTH_REVOKED_BACKOFF_S)
    blob = f"{error}\n{answer[:500]}"
    if _BAN_RE.search(blob):
        return ("lane", BAN_BACKOFF_S)
    if _QUOTA_RE.search(blob):
        return ("lane", QUOTA_BACKOFF_S)
    return ("lane", LOCAL_UNAVAIL_BACKOFF_S) if _LOCAL_UNAVAIL_RE.search(error or "") else None


def classify_quota_backoff_s(error: str, answer: str = "") -> float | None:
    """Return reactive pause duration (seconds) on real auth/quota/ban/local-unavail errors, or None. Never probes."""
    hit = classify_backoff(error, answer)
    return hit[1] if hit is not None else None


def clear_auth_backoff(conn: sqlite3.Connection, client: str, service: str) -> int:
    """Clear only the shared auth-revocation backoff row on verified recovery; leave lane/quota backoffs intact."""
    return conn.execute("DELETE FROM service_backoffs WHERE service=?", (auth_service_key(client, service),)).rowcount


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
    for row in rows:
        if on_kill is not None and row[1]:
            on_kill(row[1], row[2])
        conn.execute("UPDATE runs SET state='in_doubt', error=?, updated_at=?, finished_at=? WHERE id=?", (err, ts, ts, str(row[0])))
    return len(rows)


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
    for run_id, prev_err, trace_path in rows:
        reason = f"{prev_err.strip()}|settled_stale_in_doubt" if (prev_err and prev_err.strip()) else "settled_stale_in_doubt"
        if trace_path and Path(str(trace_path)).is_file():
            try:
                with Path(str(trace_path)).open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"event": "settled_stale_in_doubt", "run_id": str(run_id), "reason": reason, "ts": ts}) + "\n")
            except OSError:
                pass
        conn.execute(
            "UPDATE runs SET state='failed', error=?, updated_at=?, finished_at=COALESCE(finished_at, ?) WHERE id=?",
            (reason, ts, ts, str(run_id)),
        )
    return len(rows)
