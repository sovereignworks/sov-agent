"""Stale in_doubt run settlement, daily per-lane call counts, and reactive quota/ban backoffs."""

from __future__ import annotations

import json
import re
import sqlite3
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
DEFAULT_STALE_GRACE_S = 300.0
QUOTA_BACKOFF_S = 600.0
BAN_BACKOFF_S = 3600.0


def ensure_resilience_tables(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS service_backoffs ("
        "service TEXT PRIMARY KEY, backoff_until REAL NOT NULL, updated_at REAL NOT NULL)"
    )


def classify_quota_backoff_s(error: str, answer: str = "") -> float | None:
    """Return reactive pause duration (seconds) on real quota/ban errors, or None. Never probes."""
    blob = f"{error}\n{answer[:500]}"
    if _BAN_RE.search(blob):
        return BAN_BACKOFF_S
    if _QUOTA_RE.search(blob):
        return QUOTA_BACKOFF_S
    return None


def record_lane_backoff(
    conn: sqlite3.Connection, lane_key: str, duration_s: float, *, now: float | None = None
) -> float:
    ts = time.time() if now is None else float(now)
    until = ts + max(1.0, float(duration_s))
    conn.execute(
        "INSERT OR REPLACE INTO service_backoffs (service, backoff_until, updated_at) VALUES (?, ?, ?)",
        (lane_key, until, ts),
    )
    return until


def active_lane_backoffs(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, float]:
    ts = time.time() if now is None else float(now)
    rows = conn.execute(
        "SELECT service, backoff_until FROM service_backoffs WHERE backoff_until > ?", (ts,)
    ).fetchall()
    return {str(r[0]): float(r[1]) for r in rows}


def daily_lane_counts(conn: sqlite3.Connection, *, now: float | None = None) -> dict[str, int]:
    ts = time.time() if now is None else float(now)
    dt = datetime.fromtimestamp(ts, tz=UTC)
    midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    rows = conn.execute(
        "SELECT lane_key, COUNT(*) FROM runs WHERE created_at >= ? GROUP BY lane_key", (midnight,)
    ).fetchall()
    return {str(r[0]): int(r[1]) for r in rows}


def _annotate_trace(trace_path: str | None, run_id: str, reason: str, ts: float) -> None:
    if not trace_path:
        return
    p = Path(trace_path)
    if not p.is_file():
        return
    try:
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"event": "settled_stale_in_doubt", "run_id": run_id, "reason": reason, "ts": ts}) + "\n")
    except OSError:
        pass


def sweep_stale_in_doubt(
    conn: sqlite3.Connection, *, now: float | None = None, grace_s: float = DEFAULT_STALE_GRACE_S
) -> int:
    """Preserve trace and settle in_doubt runs past lease_until + grace to failed."""
    ts = time.time() if now is None else float(now)
    cutoff = ts - max(0.0, float(grace_s))
    rows = conn.execute(
        "SELECT id, error, trace_path FROM runs WHERE state='in_doubt' AND COALESCE(lease_until, updated_at) < ?",
        (cutoff,),
    ).fetchall()
    for r in rows:
        run_id, prev_err, trace_path = str(r[0]), str(r[1] or "").strip(), r[2]
        reason = f"{prev_err}|settled_stale_in_doubt" if prev_err else "settled_stale_in_doubt"
        _annotate_trace(str(trace_path) if trace_path else None, run_id, reason, ts)
        conn.execute(
            "UPDATE runs SET state='failed', error=?, updated_at=?, finished_at=COALESCE(finished_at, ?) WHERE id=?",
            (reason, ts, ts, run_id),
        )
    return len(rows)
