"""SQLite-backed multi-vendor router with canonical family enforcement and broker attestations."""
from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from . import auth_gate, mcp_inject, resilience, workspaces
from .adapters import kill_process_group
from .privacy import redact_log_text, validate_attachments
from .vendor_adapters import (
    CLIENT_FAMILY,
    VISION_CLIENTS,
    canonical_family,
    execute_vendor_lane,
)

VALID_REVIEW_TIERS = frozenset({"top", "standard", "smoke_only"})
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_STORY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SCHEMA_SQL = """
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


@dataclass(frozen=True)
class LaneSpec:
    client: str
    service: str
    model: str
    family: str = ""
    workers: int = 1
    binary: str = ""
    endpoint: str = ""
    review_tier: str = "standard"
    capabilities: tuple[str, ...] = ()
    allowed_roles: tuple[str, ...] = ()
    credential_env: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        client = str(self.client or "").strip().lower()
        object.__setattr__(self, "client", client)
        expected_family = canonical_family(client, self.model)
        declared = str(self.family or "").strip().lower()
        if declared and declared != expected_family:
            raise ValueError(f"lane_family_mismatch:{client}:{declared}!={expected_family}")
        object.__setattr__(self, "family", expected_family)
        if self.review_tier not in VALID_REVIEW_TIERS:
            raise ValueError("invalid_review_tier")
        if self.review_tier == "smoke_only" and "review" in self.allowed_roles:
            raise ValueError("smoke_only_cannot_review")
        for attr in ("capabilities", "allowed_roles"):
            if isinstance(getattr(self, attr), list):
                object.__setattr__(self, attr, tuple(getattr(self, attr)))
        if isinstance(self.credential_env, dict):
            object.__setattr__(self, "credential_env", tuple((str(k), str(v)) for k, v in self.credential_env.items()))
        if not isinstance(self.workers, int) or self.workers < 1:
            raise ValueError("invalid_workers")
        ep = str(self.endpoint or "").strip()
        object.__setattr__(self, "endpoint", ep)
        if client == "local":
            p = urlparse(ep)
            if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
                raise ValueError("invalid_local_endpoint")
        elif ep:
            raise ValueError("endpoint_only_for_local_client")

    @property
    def key(self) -> str:
        return f"{self.client}/{self.service}/{self.model}"


def _default_executor(lane: LaneSpec, prompt: str, timeout_s: float, on_spawn, **kw) -> dict:
    ws = kw.pop("workspace_dir", None)
    return execute_vendor_lane(lane, prompt, timeout_s=timeout_s, on_spawn=on_spawn, cwd=str(ws) if ws is not None else None, **kw)


class _NoCapacity(LookupError, RuntimeError):
    pass


_SELECTOR_KEYS = frozenset({"client", "service", "model", "family", "review_tier", "capability"})


def _validate_selector_dict(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict) or (set(raw) - _SELECTOR_KEYS) or any(not isinstance(k, str) or not isinstance(v, str) or not v.strip() for k, v in raw.items()):
        raise ValueError("invalid_selector")
    return {str(k): str(v).strip() for k, v in raw.items()}


def _normalize_aliases(raw: object) -> dict[str, tuple[dict[str, str], ...]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("invalid_alias_config")  # noqa: TRY004
    normalized: dict[str, tuple[dict[str, str], ...]] = {}
    for name, spec in raw.items():
        if not isinstance(name, str) or not name.strip() or name.strip() in normalized:
            raise ValueError("invalid_alias_config")
        items = [spec] if isinstance(spec, dict) else list(spec) if isinstance(spec, (list, tuple)) else []
        if not items:
            raise ValueError("invalid_alias_config")
        try:
            normalized[name.strip()] = tuple(_validate_selector_dict(item) for item in items)
        except ValueError as exc:
            raise ValueError("invalid_alias_config") from exc
    return normalized


class RouterStore:
    def __init__(
        self, db_path: str | Path, lanes: list[LaneSpec], *, executor=None,
        workspace_root: str | Path | None = None, mirror_root: str | Path | None = None,
        caller_policies: dict | None = None, agile_mcp: dict | None = None,
        ro_binds: tuple[str, ...] | list[str] | None = None, aliases: dict | None = None,
        auth_check_home: str | Path | None = None,
        auth_refresh_margin_s: float = auth_gate.DEFAULT_EXPIRY_MARGIN_S,
        renew_lock_dir: str | Path | None = None,
        login_workers: dict[str, int] | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self.lanes = list(lanes)
        self.executor = executor or _default_executor
        self.workspace_root = Path(workspace_root) if workspace_root else None
        self.mirror_root = Path(mirror_root) if mirror_root else None
        self.auth_check_home = Path(auth_check_home) if auth_check_home is not None else None
        self.auth_refresh_margin_s = float(auth_refresh_margin_s)
        self.login_workers: dict[str, int] = {"login:codex": 1}
        if isinstance(login_workers, dict):
            for k, v in login_workers.items():
                if type(v) is not int or v < 1:
                    raise ValueError("invalid_login_workers")
                key = str(k).strip().lower()
                if not key.startswith("login:"):
                    key = auth_gate.login_scope_key(key)
                self.login_workers[key] = v
        self.renew_lock_dir = Path(renew_lock_dir) if renew_lock_dir is not None else (
            Path(self.db_path).parent if self.db_path != ":memory:" and "mode=memory" not in self.db_path else None
        )
        self.caller_policies = dict(caller_policies or {})
        for pol in self.caller_policies.values():
            mcp_inject.validate_caller_agile_policy(pol if isinstance(pol, dict) else None)
        self.agile_mcp = mcp_inject.normalize_agile_mcp_config(agile_mcp)
        self.ro_bind_paths = mcp_inject.normalize_ro_bind_paths(ro_binds)
        self.aliases = _normalize_aliases(aliases)
        self.lock = threading.RLock()
        self._events: dict[str, threading.Event] = {}
        self._threads: set[threading.Thread] = set()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        with self.lock:
            self._conn.executescript(_SCHEMA_SQL)
            cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(run_workspace_artifacts)")}
            if "patch_sha256" not in cols:
                self._conn.execute("ALTER TABLE run_workspace_artifacts ADD COLUMN patch_sha256 TEXT")
            run_cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(runs)")}
            for col, ddl in (
                ("input_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("output_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("cache_read_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("tool_calls", "INTEGER NOT NULL DEFAULT 0"),
                ("tool_errors", "INTEGER NOT NULL DEFAULT 0"),
                ("trace_path", "TEXT"),
                ("resolved_alias", "TEXT"),
            ):
                if col not in run_cols:
                    self._conn.execute(f"ALTER TABLE runs ADD COLUMN {col} {ddl}")
            resilience.ensure_resilience_tables(self._conn)
            self._last_sweep_at = 0.0

    def close(self) -> None:
        with self.lock:
            threads = list(self._threads)
        for t in threads:
            t.join(timeout=5.0)
        with self.lock:
            self._conn.close()

    def reap_orphans(self, *, force_all: bool = False) -> int:
        now = time.time()
        with self.lock:
            reaped = resilience.reap_expired_running(self._conn, now=now, on_kill=lambda pgid, ticks: kill_process_group(pgid, grace_s=0.1, expected_ticks=ticks), force_all=force_all)
            return reaped + resilience.sweep_stale_in_doubt(self._conn, now=now)

    @staticmethod
    def validate_call_binding(target_repo, target_branch, story_id) -> None:
        if target_repo is not None and (not isinstance(target_repo, str) or not 1 <= len(target_repo) <= 128 or _REPO_RE.fullmatch(target_repo) is None or any(s in (".", "..") for s in target_repo.split("/"))):
            raise ValueError("invalid_target_repo")
        if target_branch is not None and (not isinstance(target_branch, str) or not 1 <= len(target_branch) <= 128 or _BRANCH_RE.fullmatch(target_branch) is None or target_branch.startswith(("-", "/", ".")) or target_branch.endswith(("/", ".", ".lock")) or any(bad in target_branch for bad in ("..", "//", "/.", ".lock/"))):
            raise ValueError("invalid_target_branch")
        if story_id is not None and (not isinstance(story_id, str) or not 1 <= len(story_id) <= 64 or _STORY_RE.fullmatch(story_id) is None):
            raise ValueError("invalid_story_id")

    def resolve_select_candidates(self, select: dict | None) -> tuple[dict[str, str], ...]:
        if not select:
            return ({},)
        if not isinstance(select, dict):
            raise ValueError("invalid_selector")  # noqa: TRY004
        res = dict(select)
        alias = res.pop("alias", None)
        overrides = _validate_selector_dict(res)
        if alias is None:
            return (overrides,)
        if not isinstance(alias, str):
            raise ValueError("unknown_alias")  # noqa: TRY004
        alias_key = alias.strip()
        if alias_key not in self.aliases:
            raise ValueError("unknown_alias")
        out: list[dict[str, str]] = []
        seen: set[tuple[tuple[str, str], ...]] = set()
        for cand in self.aliases[alias_key]:
            merged = _validate_selector_dict({**cand, **overrides})
            sig = tuple(sorted(merged.items()))
            if sig not in seen:
                seen.add(sig)
                out.append(merged)
        return tuple(out)

    @staticmethod
    def _lane_matches_selector(
        lane: LaneSpec, sel: dict[str, str], exclude_family: str | None,
        *, writable_workspace: bool, po_call: bool, has_attachments: bool = False,
    ) -> bool:
        if has_attachments and lane.client not in VISION_CLIENTS:
            return False
        if lane.client == "local" and (writable_workspace or po_call):
            return False
        if po_call and "po" not in lane.allowed_roles:
            return False
        if not po_call and writable_workspace and lane.allowed_roles and "author" not in lane.allowed_roles:
            return False
        if exclude_family and lane.family.casefold() == exclude_family.casefold():
            return False
        return not any((v not in lane.capabilities if k == "capability" else getattr(lane, k) != v) for k, v in sel.items())

    def _choose_lane(self, candidates: tuple[dict[str, str], ...], exclude_family: str | None, *, caller: str, writable_workspace: bool, po_call: bool = False, has_attachments: bool = False) -> LaneSpec:
        policy = self.caller_policies.get(caller) or {}
        allowed_clients, allowed_models = policy.get("allowed_clients"), policy.get("allowed_models")
        backoffs = resilience.active_lane_backoffs(self._conn)
        matched_disallowed = matched_allowed = False
        auth_blocked_reason: str | None = None
        for sel in candidates:
            if (allowed_clients is not None and sel.get("client") and sel["client"] not in allowed_clients) or (allowed_models is not None and sel.get("model") and sel["model"] not in allowed_models):
                matched_disallowed = True
                continue
            for lane in self.lanes:
                if not self._lane_matches_selector(lane, sel, exclude_family, writable_workspace=writable_workspace, po_call=po_call, has_attachments=has_attachments):
                    continue
                if (allowed_clients is not None and lane.client not in allowed_clients) or (allowed_models is not None and lane.model not in allowed_models):
                    matched_disallowed = True
                    continue
                matched_allowed = True
                login_key = auth_gate.login_scope_key(lane.client)
                if self.auth_check_home is not None:
                    cur_mtime = auth_gate.auth_file_mtime(lane.client, self.auth_check_home)
                    if resilience.clear_auth_hold_if_renewed(self._conn, login_key, cur_mtime):
                        backoffs.pop(login_key, None)
                    if auth_gate.is_login_renew_locked(lane.client, self.renew_lock_dir):
                        auth_blocked_reason = auth_blocked_reason or "login_renewal_in_progress"
                        continue
                    ready, reason = auth_gate.check_lane_auth_ready(
                        lane.client, host_home=self.auth_check_home, refresh_margin_s=self.auth_refresh_margin_s
                    )
                    if not ready:
                        auth_blocked_reason = auth_blocked_reason or reason
                        continue
                if lane.key in backoffs or login_key in backoffs:
                    continue
                n = int(self._conn.execute("SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,)).fetchone()["n"])
                if n >= lane.workers and resilience.reap_expired_running(self._conn, on_kill=lambda pgid, ticks: kill_process_group(pgid, grace_s=0.1, expected_ticks=ticks)):
                    n = int(self._conn.execute("SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,)).fetchone()["n"])
                login_cap = self.login_workers.get(login_key)
                if login_cap is not None and n < lane.workers:
                    prefixes = ("grok/", "grok-build/") if login_key == "login:grok" else (f"{login_key.split(':', 1)[1]}/",)
                    clauses = " OR ".join("lane_key LIKE ?" for _ in prefixes)
                    params = [f"{p}%" for p in prefixes]
                    login_n = int(
                        self._conn.execute(
                            f"SELECT count(*) AS n FROM runs WHERE state IN ('running', 'cancelling') AND ({clauses})",
                            params,
                        ).fetchone()["n"]
                    )
                    if login_n >= login_cap:
                        continue
                if n < lane.workers:
                    return lane
        if matched_disallowed and not matched_allowed:
            raise PermissionError("lane_not_allowed_for_caller")
        if auth_blocked_reason is not None:
            raise _NoCapacity(f"auth_unavailable:{auth_blocked_reason}")
        raise _NoCapacity("no_capacity")

    def _row_to_dict(self, row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        fields = (
            "id", "caller", "lane_key", "family", "review_tier", "state", "answer", "error", "session_id",
            "target_repo", "target_branch", "story_id", "created_at", "updated_at", "finished_at",
            "input_tokens", "output_tokens", "cache_read_tokens", "tool_calls", "tool_errors", "trace_path", "resolved_alias",
        )
        data = {k: row[k] for k in fields}
        art = self._conn.execute("SELECT base_sha, changed_files_json, patch, patch_sha256 FROM run_workspace_artifacts WHERE run_id=?", (row["id"],)).fetchone()
        if art is not None:
            data.update(workspace_base_sha=art["base_sha"], changed_files=json.loads(art["changed_files_json"] or "[]"), workspace_patch=art["patch"], workspace_patch_sha256=art["patch_sha256"])
        return data

    def get_run(self, call_id: str, *, caller: str | None = None) -> dict | None:
        with self.lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id=?", (call_id,)).fetchone()
            return None if (row is None or (caller is not None and row["caller"] != caller)) else self._row_to_dict(row)

    def get_run_attestation(self, call_id: str) -> dict | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT id, caller, state, lane_key, family, review_tier, resolved_alias, target_repo, target_branch, story_id, created_at, finished_at FROM runs WHERE id=?",
                (call_id,),
            ).fetchone()
            if row is None:
                return None
            att = dict(row)
            art = self._conn.execute("SELECT base_sha, patch_sha256 FROM run_workspace_artifacts WHERE run_id=?", (call_id,)).fetchone()
            if art is not None:
                att["workspace_base_sha"] = art["base_sha"]
                att["workspace_patch_sha256"] = art["patch_sha256"]
            return att

    def cancel_run(self, call_id: str, *, caller: str | None = None) -> dict | None:
        now = time.time()
        with self.lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id=?", (call_id,)).fetchone()
            if row is None or (caller is not None and row["caller"] != caller):
                return None
            if row["state"] in ("running", "cancelling"):
                if row["child_pgid"]:
                    kill_process_group(row["child_pgid"], grace_s=0.1, expected_ticks=row["child_start_ticks"])
                self._conn.execute("UPDATE runs SET state='cancelled', error='cancelled', updated_at=?, finished_at=? WHERE id=?", (now, now, call_id))
                if call_id in self._events:
                    self._events[call_id].set()
            return self._row_to_dict(self._conn.execute("SELECT * FROM runs WHERE id=?", (call_id,)).fetchone())

    def capacity_snapshot(self) -> dict:
        now = time.time()
        with self.lock:
            self._last_sweep_at, daily, backoffs, daily_callers = resilience.sweep_and_collect_metrics(
                self._conn, self._last_sweep_at, on_kill=lambda pgid, ticks: kill_process_group(pgid, grace_s=0.1, expected_ticks=ticks)
            )
            auth_holds = resilience.active_auth_holds(self._conn, now=now)
            auth_by_client = {
                c: auth_gate.client_capacity_auth_state(
                    c, host_home=self.auth_check_home, lock_dir=self.renew_lock_dir,
                    auth_holds=auth_holds, now=now, refresh_margin_s=self.auth_refresh_margin_s,
                )
                for c in {lane.client for lane in self.lanes}
            }
            snap = {
                lane.key: {
                    "client": lane.client, "family": lane.family, "model": lane.model, "review_tier": lane.review_tier,
                    "allowed_roles": list(lane.allowed_roles), "workers": lane.workers,
                    "running": int(self._conn.execute("SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,)).fetchone()["n"]),
                    "calls_today": daily.get(lane.key, 0), "paused_until": backoffs.get(lane.key),
                    **auth_by_client[lane.client],
                }
                for lane in self.lanes
            }
            return {
                "ok": True, "lanes": snap, "aliases": {n: [dict(c) for c in ch] for n, ch in self.aliases.items()},
                "canonical_families": dict(CLIENT_FAMILY),
                "caller_usage": resilience.caller_usage_snapshot(self.caller_policies, daily_callers),
            }

    def submit_call(
        self, caller: str, prompt: str, *, select: dict | None = None, exclude_family: str | None = None,
        idempotency_key: str | None = None, wait_s: float = 0.0, timeout_s: float = 60.0,
        deadline_s: float | None = None, resume_session_id: str | None = None, effort: str | None = None,
        writable_workspace: bool = False, target_repo: str | None = None, target_branch: str | None = None,
        story_id: str | None = None, workspace_repo: str | None = None, workspace_ref: str | None = None,
        workspace_repos: list | None = None, workspace_patch: str | None = None, attachments: list | None = None,
    ) -> tuple[int, dict]:
        self.validate_call_binding(target_repo, target_branch, story_id)
        validated_att = validate_attachments(attachments)
        if deadline_s is not None:
            timeout_s = deadline_s
        if isinstance(wait_s, bool) or not isinstance(wait_s, (int, float)) or not math.isfinite(wait_s) or not 0 <= wait_s <= 60.0:
            raise ValueError("invalid_timeout")
        if type(writable_workspace) is not bool:
            raise ValueError("invalid_writable_workspace")
        policy = self.caller_policies.get(caller)
        workspace_spec = workspaces.normalize_workspace_spec(
            workspace_repo=workspace_repo, workspace_ref=workspace_ref,
            workspace_repos=workspace_repos, workspace_patch=workspace_patch, writable_workspace=writable_workspace,
        )
        if isinstance(policy, dict) and policy.get("allow_workspace") is False and (writable_workspace or workspace_spec is not None):
            raise PermissionError("workspace_forbidden_for_caller")
        if writable_workspace and not (isinstance(policy, dict) and policy.get("allow_writable_workspace") is True and self.workspace_root is not None):
            raise PermissionError("writable_workspace_forbidden")
        if workspace_spec is not None and (self.workspace_root is None or self.mirror_root is None):
            raise PermissionError("workspace_not_configured")
        timeout_s = workspaces.resolve_deadline_s(timeout_s, caller_policy=policy if isinstance(policy, dict) else None)
        call_agile_mcp = mcp_inject.resolve_call_agile_mcp(self.agile_mcp, policy=policy, writable_workspace=writable_workspace, workspace_spec=workspace_spec)
        po_call = bool(isinstance(policy, dict) and policy.get("agile_mcp_role") == "po" and policy.get("allow_po_mcp") is True and not (workspace_spec and workspace_spec.get("mode") == "multi"))
        resolved_candidates = self.resolve_select_candidates(select)
        resolved_alias = str(select.get("alias") or "").strip() or None if isinstance(select, dict) and select.get("alias") else None
        hash_select = None if not select else (dict(resolved_candidates[0]) if len(resolved_candidates) == 1 else [dict(c) for c in resolved_candidates])
        hash_obj: dict = {"p": prompt, "s": hash_select, "w": writable_workspace, "ws": workspace_spec}
        for hk, hv in (("ef", exclude_family), ("rs", resume_session_id), ("eff", effort), ("tr", target_repo), ("tb", target_branch), ("sid", story_id)):
            if hv is not None:
                hash_obj[hk] = hv
        if validated_att:
            hash_obj["a"] = [[m, hashlib.sha256(b).hexdigest()] for m, b in validated_att]
        req_hash = hashlib.sha256(json.dumps(hash_obj, sort_keys=True).encode()).hexdigest()

        now = time.time()
        with self.lock:
            if idempotency_key:
                existing = self._conn.execute("SELECT * FROM runs WHERE caller=? AND idempotency_key=?", (caller, idempotency_key)).fetchone()
                if existing is not None:
                    if existing["request_hash"] != req_hash:
                        raise RuntimeError("idempotency_conflict")
                    row_dict = self._row_to_dict(existing)
                    assert row_dict is not None
                    return 200, row_dict
            resilience.enforce_caller_daily_cap(self._conn, caller, policy if isinstance(policy, dict) else None, now=now)
            # Atomic barrier: hold LOCK_SH across final lane readiness check + INSERT INTO runs
            # so a concurrent renewer acquiring LOCK_EX always sees this running row (and cannot race).
            lane = self._choose_lane(resolved_candidates, exclude_family, caller=caller, writable_workspace=writable_workspace, po_call=po_call, has_attachments=bool(validated_att))
            with auth_gate.hold_login_admission_shared(lane.client, self.renew_lock_dir) as acquired:
                if not acquired:
                    raise _NoCapacity("auth_unavailable:login_renewal_in_progress")
                if self.auth_check_home is not None:
                    cur_mtime = auth_gate.auth_file_mtime(lane.client, self.auth_check_home)
                    resilience.clear_auth_hold_if_renewed(self._conn, auth_gate.login_scope_key(lane.client), cur_mtime)
                    ready, reason = auth_gate.check_lane_auth_ready(
                        lane.client, host_home=self.auth_check_home, refresh_margin_s=self.auth_refresh_margin_s
                    )
                    if not ready:
                        raise _NoCapacity(f"auth_unavailable:{reason}")
                call_id, attempt_id = uuid.uuid4().hex, uuid.uuid4().hex
                is_mem = self.db_path == ":memory:" or "mode=memory" in self.db_path or self.db_path.startswith("file::memory:")
                trace_path = None if is_mem else str(Path(self.db_path).parent / "traces" / f"{call_id}.jsonl")
                self._conn.execute(
                    "INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, family, review_tier, resolved_alias, state, attempt_id, lease_until, created_at, updated_at, target_repo, target_branch, story_id, trace_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
                    (call_id, caller, idempotency_key, req_hash, lane.key, lane.family, lane.review_tier, resolved_alias, attempt_id, now + timeout_s + 30.0, now, now, target_repo, target_branch, story_id, trace_path),
                )
            ev = threading.Event()
            self._events[call_id] = ev
            trace_meta = {"call_id": call_id, "caller": caller, "lane_key": lane.key, "resolved_alias": resolved_alias, "story_id": story_id, "target_repo": target_repo, "writable_workspace": writable_workspace, "attachment_count": len(validated_att)}
            t = threading.Thread(target=self._run_worker, args=(call_id, lane, prompt, timeout_s, resume_session_id, effort, writable_workspace, workspace_spec, policy, call_agile_mcp, trace_path, trace_meta, validated_att), daemon=True)
            self._threads.add(t)
            t.start()

        if wait_s > 0:
            ev.wait(timeout=wait_s)
        row = self.get_run(call_id)
        assert row is not None
        return (200 if row["state"] != "running" else 202), row

    def _run_worker(self, call_id, lane, prompt, timeout_s, resume_session_id, effort, writable_workspace, workspace_spec, policy, call_agile_mcp, trace_path, trace_meta, attachments=()) -> None:

        def on_spawn(pid: int, pgid: int, ticks: str | None) -> None:
            with self.lock:
                cur = self._conn.execute("SELECT state FROM runs WHERE id=?", (call_id,)).fetchone()
                if cur is not None and cur["state"] == "cancelled":
                    kill_process_group(pgid, grace_s=0.1, expected_ticks=ticks, force_group=True)
                    return
                self._conn.execute("UPDATE runs SET child_pid=?, child_pgid=?, child_start_ticks=?, updated_at=? WHERE id=?", (pid, pgid, ticks, time.time(), call_id))

        def invoke(ws_path: Path | None, ws_mode: str | None) -> dict:
            with self.lock:
                cur = self._conn.execute("SELECT state FROM runs WHERE id=?", (call_id,)).fetchone()
                if cur is not None and cur["state"] == "cancelled":
                    return {"ok": False, "state": "cancelled", "answer": "", "error": "cancelled", "session_id": None}
            params = inspect.signature(self.executor).parameters
            has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if writable_workspace and not (has_kw or "writable_workspace" in params):
                raise RuntimeError("executor_lacks_writable_workspace")
            opt = {
                "resume_session_id": resume_session_id, "workspace_dir": ws_path, "effort": effort,
                "writable_workspace": writable_workspace, "workspace_mode": ws_mode,
                "agile_mcp": call_agile_mcp, "ro_bind_paths": self.ro_bind_paths,
                "trace_path": trace_path, "trace_meta": trace_meta, "attachments": attachments,
            }
            return self.executor(lane, prompt, timeout_s, on_spawn, **{k: v for k, v in opt.items() if has_kw or k in params})

        result: dict = {"ok": False, "state": "failed", "answer": "", "error": "uninitialized", "session_id": None}
        try:
            if self.workspace_root is not None:
                with workspaces.create_author_workspace(self.workspace_root, call_id, caller_policy=policy, writable=writable_workspace) as ws_path:
                    ws_meta = None
                    if workspace_spec is not None:
                        if self.mirror_root is None:
                            raise RuntimeError("mirror_root_not_configured")
                        ws_meta = workspaces.populate_workspace(ws_path, workspace_spec, mirror_root=self.mirror_root, writable=writable_workspace)
                    ws_mode = ("writable" if writable_workspace else "read_only") if (workspace_spec is not None or writable_workspace) else None
                    result = invoke(ws_path, ws_mode)
                    if not isinstance(result, dict):
                        result = {"ok": True, "state": "done", "answer": str(result)}
                    if writable_workspace and ws_meta and ws_meta.get("base_sha") and result.get("state", "done" if result.get("ok") else "failed") == "done":
                        cap = workspaces.capture_workspace_changes(ws_path, base_sha=ws_meta["base_sha"])
                        result = {**result, "workspace_base_sha": cap["base_sha"], "changed_files": cap["changed_files"], "workspace_patch": cap["patch"], "workspace_patch_sha256": cap["patch_sha256"]}
            else:
                result = invoke(None, None)
                if not isinstance(result, dict):
                    result = {"ok": True, "state": "done", "answer": str(result)}
        except Exception as exc:  # noqa: BLE001
            err = redact_log_text(f"{type(exc).__name__}: {exc}")
            print(f"[sov-agent] worker_error call={call_id} lane={lane.key} err={err}", file=sys.stderr, flush=True)
            result = {"ok": False, "state": "failed", "answer": "", "error": err, "session_id": None}

        now = time.time()
        state = str(result.get("state") or ("done" if result.get("ok") else "failed"))
        with self.lock:
            cur = self._conn.execute("SELECT state FROM runs WHERE id=?", (call_id,)).fetchone()
            if cur is not None and cur["state"] == "running":
                def _s_int(val) -> int:
                    return min(val, (1 << 63) - 1) if type(val) is int and val >= 0 else 0

                err_redacted, ans_text = redact_log_text(str(result.get("error") or "")), str(result.get("answer") or "")
                self._conn.execute(
                    "UPDATE runs SET state=?, answer=?, error=?, session_id=?, input_tokens=?, output_tokens=?, cache_read_tokens=?, tool_calls=?, tool_errors=?, trace_path=COALESCE(?, trace_path), updated_at=?, finished_at=? WHERE id=?",
                    (
                        state, ans_text, err_redacted, result.get("session_id"),
                        _s_int(result.get("input_tokens")), _s_int(result.get("output_tokens")), _s_int(result.get("cache_read_tokens")),
                        _s_int(result.get("tool_calls")), _s_int(result.get("tool_errors")), result.get("trace_path"), now, now, call_id,
                    ),
                )
                login_key = auth_gate.login_scope_key(lane.client)
                cur_mtime = auth_gate.auth_file_mtime(lane.client, self.auth_check_home) if self.auth_check_home is not None else None
                if state != "done" and resilience.is_ban_failure(err_redacted, ans_text):
                    resilience.record_ban_hold(self._conn, login_key, auth_mtime=cur_mtime, now=now)
                else:
                    if state != "done" and (backoff_s := resilience.classify_quota_backoff_s(err_redacted, ans_text)):
                        resilience.record_lane_backoff(self._conn, lane.key, backoff_s, now=now)
                    resilience.record_auth_outcome(
                        self._conn, login_key, ok=(state == "done"),
                        auth_error=(state != "done" and resilience.is_auth_failure(err_redacted, ans_text)),
                        auth_mtime=cur_mtime, now=now,
                    )
                if "workspace_patch" in result:
                    self._conn.execute(
                        "INSERT OR REPLACE INTO run_workspace_artifacts (run_id, base_sha, changed_files_json, patch, patch_sha256) VALUES (?, ?, ?, ?, ?)",
                        (call_id, result.get("workspace_base_sha"), json.dumps(result.get("changed_files") or []), str(result.get("workspace_patch") or ""), result.get("workspace_patch_sha256")),
                    )
            ev = self._events.pop(call_id, None)
            if ev is not None:
                ev.set()
            self._threads.discard(threading.current_thread())
