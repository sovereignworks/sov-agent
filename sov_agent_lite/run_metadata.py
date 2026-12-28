"""Strict 10-field read-only run metadata queries for authorized build/review sources."""
from __future__ import annotations

import hashlib
import math
import re
import sqlite3
import sys

DEFAULT_MAX_METADATA_ROWS = 200
DEFAULT_METADATA_TARGET_CALLERS = frozenset({"sovworks-author", "sovworks-review"})
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, caller TEXT NOT NULL, idempotency_key TEXT, request_hash TEXT NOT NULL,
    lane_key TEXT NOT NULL, family TEXT, review_tier TEXT, state TEXT NOT NULL, attempt_id TEXT NOT NULL,
    lease_until REAL NOT NULL, child_pid INTEGER, child_pgid INTEGER, child_start_ticks TEXT,
    cost_micros INTEGER NOT NULL DEFAULT 0, cost_reserved_micros INTEGER NOT NULL DEFAULT 0,
    cost_actual_micros INTEGER NOT NULL DEFAULT 0, answer TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '', session_id TEXT, failure_kind TEXT,
    privacy_tier TEXT NOT NULL DEFAULT 'standard', created_at REAL NOT NULL, updated_at REAL NOT NULL,
    target_repo TEXT, target_branch TEXT, story_id TEXT, finished_at REAL, UNIQUE(caller, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_runs_lane_state ON runs (lane_key, state);
CREATE TABLE IF NOT EXISTS run_workspace_artifacts (
    run_id TEXT PRIMARY KEY, base_sha TEXT, changed_files_json TEXT NOT NULL DEFAULT '[]',
    patch TEXT NOT NULL DEFAULT '', patch_sha256 TEXT
);
"""
TEN_METADATA_FIELDS = (
    "id", "caller", "state", "family", "lane", "target_repo",
    "idempotency_key", "created_at", "finished_at", "patch_sha256",
)
_CALLER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?$")


def artifact_digest(conn: sqlite3.Connection, run_id: str) -> tuple[bool, str | None, str | None]:
    art = conn.execute(
        "SELECT base_sha, patch_sha256, patch FROM run_workspace_artifacts WHERE run_id=?",
        (run_id,),
    ).fetchone()
    if art is None:
        return False, None, None
    digest = art["patch_sha256"]
    if not digest and art["patch"] is not None:
        digest = hashlib.sha256(str(art["patch"]).encode("utf-8")).hexdigest()
    return True, art["base_sha"], digest


def _project_ten(row: sqlite3.Row, patch_sha: str | None) -> dict:
    return {
        "id": row["id"],
        "caller": row["caller"],
        "state": row["state"],
        "family": row["family"],
        "lane": row["lane_key"],
        "target_repo": row["target_repo"],
        "idempotency_key": row["idempotency_key"],
        "created_at": row["created_at"],
        "finished_at": row["finished_at"],
        "patch_sha256": patch_sha,
    }


def get_run_attestation_meta(
    conn: sqlite3.Connection,
    call_id: str,
    *,
    caller: str | None,
    allow_cross_caller: bool,
    allowed_target_callers: frozenset[str],
) -> dict | None:
    row = conn.execute(
        "SELECT id, caller, state, lane_key, family, review_tier, resolved_alias, "
        "target_repo, target_branch, story_id, idempotency_key, created_at, finished_at "
        "FROM runs WHERE id=?",
        (call_id,),
    ).fetchone()
    if row is None:
        return None
    is_owner_or_internal = caller is None or row["caller"] == caller
    if not is_owner_or_internal:
        if not allow_cross_caller or row["caller"] not in allowed_target_callers:
            return None
        _, _, patch_sha = artifact_digest(conn, call_id)
        return _project_ten(row, patch_sha)
    att = dict(row)
    att["lane"] = row["lane_key"]
    has_art, base_sha, patch_sha = artifact_digest(conn, call_id)
    att["patch_sha256"] = patch_sha
    if has_art:
        att["workspace_base_sha"] = base_sha
        att["workspace_patch_sha256"] = patch_sha
    return att


def list_runs_metadata_rows(
    conn: sqlite3.Connection,
    *,
    caller: str,
    allow_cross_caller: bool,
    allowed_target_callers: frozenset[str],
    max_metadata_rows: int,
    target_caller: str,
    target_repo: str,
    window_start_ts: float,
    window_end_ts: float,
    limit: int | None = None,
) -> dict:
    if not allow_cross_caller:
        raise PermissionError("metadata_read_forbidden")
    if not isinstance(target_caller, str) or not 1 <= len(target_caller) <= 64 or _CALLER_RE.fullmatch(target_caller) is None:
        raise ValueError("invalid_target_caller")
    if target_caller not in allowed_target_callers:
        raise PermissionError("metadata_target_caller_forbidden")
    if not isinstance(target_repo, str) or not 1 <= len(target_repo) <= 128 or _REPO_RE.fullmatch(target_repo) is None:
        raise ValueError("invalid_target_repo")
    for val in (window_start_ts, window_end_ts):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise ValueError("invalid_time_window")
    if float(window_start_ts) > float(window_end_ts):
        raise ValueError("invalid_time_window")
    if limit is None:
        effective_limit = max_metadata_rows
    elif type(limit) is not int or limit < 1:
        raise ValueError("invalid_limit")
    else:
        effective_limit = min(limit, max_metadata_rows)
    rows = conn.execute(
        "SELECT id, caller, state, family, lane_key, target_repo, idempotency_key, created_at, finished_at "
        "FROM runs WHERE caller=? AND target_repo=? AND created_at >= ? AND created_at <= ? "
        "ORDER BY created_at ASC, id ASC LIMIT ?",
        (target_caller, target_repo, float(window_start_ts), float(window_end_ts), effective_limit + 1),
    ).fetchall()
    truncated = len(rows) > effective_limit
    if truncated:
        rows = rows[:effective_limit]
        print(
            f"[sov-agent] metadata_query_truncated caller={caller} target_caller={target_caller} "
            f"repo={target_repo} limit={effective_limit} cap_name=max_metadata_rows max_metadata_rows={max_metadata_rows}",
            file=sys.stderr,
            flush=True,
        )
    items = [_project_ten(r, artifact_digest(conn, r["id"])[2]) for r in rows]
    return {
        "ok": True,
        "runs": items,
        "complete": not truncated,
        "truncated": truncated,
        "limit": effective_limit,
        "max_metadata_rows": max_metadata_rows,
    }
