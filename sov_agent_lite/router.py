"""Router store."""
import hashlib
import inspect
import json
import math
import shlex
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from .adapters import kill_process_group, pid_matches, run_local_http_adapter, run_subprocess_adapter
from .catalog import VALID_REVIEW_TIERS, TOP_TIER_REVIEW_CAPABILITY, is_smoke_only_model
from .db_backend import open_backend
from .http_adapters import run_ollama_http_adapter, run_openai_http_adapter
from .mcp_inject import normalize_agile_mcp_config, normalize_ro_bind_paths, resolve_call_agile_mcp
from .privacy import PRIVACY_ORDER, contains_sensitive_data, effective_privacy_tier, is_verified_loopback_url, redact_text
from .quota import QuotaTracker, QuotaWindow
from .router_lifecycle import RouterLifecycleMixin, _classify_returncode
from .vendor_adapters import SESSION_ID_RE, VENDOR_SPECS, execute_vendor_lane, validate_session_id
from .workspaces import capture_workspace_changes, create_author_workspace, normalize_workspace_spec, populate_workspace, resolve_deadline_s


def _normalize_credential_env(value):
    import re

    if value is None:
        return None
    forbidden = {
        'HOME', 'PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH',
        'PYTHONSTARTUP', 'BASH_ENV', 'ENV', 'XDG_CONFIG_HOME',
        'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME',
        'SOV_AGENT_SANDBOX', 'GROK_SANDBOX', 'OPENCODE_DISABLE_WRITE',
        'GIT_TERMINAL_PROMPT', 'AGY_CLI_DISABLE_AUTO_UPDATE',
    }
    entries = [value] if isinstance(value, dict) else value
    if not isinstance(entries, (list, tuple)):
        raise ValueError('invalid credential_env')
    normalized = []
    for entry in entries:
        if isinstance(entry, dict):
            if set(entry) != {'env', 'file'}:
                raise ValueError('invalid credential_env')
            env_name, file_path = entry['env'], entry['file']
        elif isinstance(entry, (list, tuple)) and len(entry) == 2:
            env_name, file_path = entry
        else:
            raise ValueError('invalid credential_env')
        if (
            not isinstance(env_name, str)
            or re.fullmatch(r'\A[A-Z_][A-Z0-9_]{0,127}\Z', env_name) is None
            or env_name in forbidden
            or not isinstance(file_path, str)
            or not file_path
            or any(char in file_path for char in ('\x00', '\r', '\n'))
        ):
            raise ValueError('invalid credential_env')
        normalized.append((env_name, file_path))
    return tuple(normalized)


@dataclass(frozen=True)
class LaneSpec:
    client: str
    service: str
    model: str
    family: str
    is_local: bool = False
    cost_mode: str = 'subscription'
    cost_per_call_micros: int = 0
    workers: int = 1
    endpoint_url: str = ''
    binary: str = ''
    adapter_kind: str = ''
    allowed_hosts: tuple[str, ...] = ()
    review_tier: str | None = None
    capabilities: tuple[str, ...] = ()
    allowed_roles: tuple[str, ...] = ()
    credential_env: dict | tuple | list | None = None
    def __post_init__(self):
        object.__setattr__(self, 'credential_env', _normalize_credential_env(self.credential_env))
        if self.review_tier is None:
            object.__setattr__(self, "review_tier", "smoke_only" if is_smoke_only_model(self.model) else "standard")
        if not isinstance(self.review_tier, str) or self.review_tier not in VALID_REVIEW_TIERS:
            raise ValueError('invalid_review_tier')
        if self.review_tier == "smoke_only" and "review" in self.allowed_roles:
            raise ValueError("smoke_only_cannot_review")
        if isinstance(self.capabilities, list):
            object.__setattr__(self, 'capabilities', tuple(self.capabilities))
        if not isinstance(self.capabilities, tuple) or not all(
            isinstance(value, str) and value and value == value.strip()
            for value in self.capabilities
        ):
            raise ValueError('invalid_capabilities')
        if self.review_tier == 'top' and (
            not isinstance(self.model, str) or not self.model.strip()
        ):
            raise ValueError('top_tier_requires_explicit_model')
        if is_smoke_only_model(self.model) and self.review_tier != 'smoke_only':
            raise ValueError('smoke_only_model_requires_smoke_only_tier')
        if TOP_TIER_REVIEW_CAPABILITY in self.capabilities and self.review_tier != 'top':
            raise ValueError('top_tier_review_capability_requires_top_tier')
        if type(self.cost_per_call_micros) is not int or self.cost_per_call_micros < 0:
            raise ValueError('invalid cost_per_call_micros')
        if type(self.workers) is not int or self.workers < 1:
            raise ValueError('invalid workers')
        if self.cost_mode not in ('subscription', 'metered', 'free'):
            raise ValueError('invalid cost_mode')
        if not isinstance(self.adapter_kind, str) or self.adapter_kind not in ('', 'cli', 'openai-http', 'ollama-http', 'stub'):
            raise ValueError('invalid adapter_kind')
        if isinstance(self.allowed_hosts, list):
            object.__setattr__(self, 'allowed_hosts', tuple(self.allowed_hosts))
        if not isinstance(self.allowed_hosts, tuple) or not all(isinstance(host, str) for host in self.allowed_hosts):
            raise ValueError('invalid allowed_hosts')
        if self.is_local and not (bool(self.endpoint_url) and (is_verified_loopback_url(self.endpoint_url) or (bool(self.allowed_hosts) and self.adapter_kind in ('openai-http', 'ollama-http')))):
            raise PermissionError('is_local requires verified loopback endpoint_url')
    @property
    def key(self):
        return '/'.join((self.client, self.service, self.model))

def _default_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None, workspace_dir=None, effort=None, writable_workspace=False, workspace_mode=None, agile_mcp=None, ro_bind_paths=()):
    cwd = str(workspace_dir) if workspace_dir is not None else None
    if lane.adapter_kind == 'openai-http':
        return run_openai_http_adapter(lane.endpoint_url, lane.model, prompt, timeout_s=timeout_s, allowed_hosts=lane.allowed_hosts, on_cancel_hook=on_cancel_hook)
    if lane.adapter_kind == 'ollama-http':
        return run_ollama_http_adapter(lane.endpoint_url, lane.model, prompt, timeout_s=timeout_s, allowed_hosts=lane.allowed_hosts, on_cancel_hook=on_cancel_hook)
    if lane.adapter_kind == '' and lane.is_local and lane.endpoint_url:
        return run_local_http_adapter(lane.endpoint_url, lane.model, prompt, timeout_s=timeout_s, on_cancel_hook=on_cancel_hook)
    tokens = shlex.split(lane.binary) if lane.binary else []
    if "--continue" in tokens:
        raise ValueError("blind_continue_forbidden")
    if lane.client in VENDOR_SPECS:
        return execute_vendor_lane(lane, prompt, timeout_s=timeout_s, resume_session_id=resume_session_id, on_spawn=on_spawn, on_cancel_hook=on_cancel_hook, cwd=cwd, **({'effort': effort} if effort is not None else {}), **({'writable_workspace': True} if writable_workspace else {}), **({'workspace_mode': workspace_mode} if workspace_mode is not None else {}), **({'agile_mcp': agile_mcp} if agile_mcp is not None else {}), **({'ro_bind_paths': ro_bind_paths} if ro_bind_paths else {}))
    return run_subprocess_adapter(tokens, prompt, timeout_s=timeout_s, on_spawn=on_spawn, cwd=cwd)

def _validate_bounds(wait_s, deadline_s):
    if isinstance(wait_s, bool) or not isinstance(wait_s, (int, float)) or not math.isfinite(wait_s) or not 0 <= wait_s <= 60.0:
        raise ValueError("invalid_timeout")
    if isinstance(deadline_s, bool) or not isinstance(deadline_s, (int, float)) or not math.isfinite(deadline_s) or not 1.0 <= deadline_s <= 14400.0:
        raise ValueError("invalid_timeout")

class _NoCapacity(LookupError, RuntimeError):
    def __init__(self, message='no_capacity_or_budget', busy=False):
        super().__init__(message)
        self.busy = busy

class RouterStore(RouterLifecycleMixin):
    def __init__(self, db_path, lanes, *, aliases=None, budget_cap_micros=0, executor=None, max_workers=4, lease_s=120.0, privacy_floor='external_ok', auto_migrate=True, caller_policies=None, in_doubt_release_s: float = 3600.0, preflight_holds: dict[str, str] | None = None, workspace_root: str | Path | None = None, mirror_root: str | Path | None = None, agile_mcp: dict | None = None, ro_binds: tuple[str, ...] | list[str] | None = None):
        if privacy_floor not in PRIVACY_ORDER or lease_s <= 0:
            raise ValueError('invalid privacy floor or lease')
        if type(budget_cap_micros) is not int or budget_cap_micros < 0:
            raise ValueError('invalid budget cap')
        if isinstance(in_doubt_release_s, bool) or not isinstance(in_doubt_release_s, (int, float)) or not math.isfinite(in_doubt_release_s) or in_doubt_release_s <= 0:
            raise ValueError('invalid in_doubt_release_s')
        self.in_doubt_release_s = float(in_doubt_release_s)
        self.workspace_root = Path(workspace_root) if workspace_root is not None else None
        self.mirror_root = Path(mirror_root) if mirror_root is not None else None
        self.agile_mcp = normalize_agile_mcp_config(agile_mcp)
        self.ro_bind_paths = normalize_ro_bind_paths(ro_binds)
        self.lanes = list(lanes)
        self._preflight_holds = {str(k): str(v) for k, v in (preflight_holds or {}).items()}
        if len({lane.key for lane in self.lanes}) != len(self.lanes):
            raise ValueError('duplicate lane')
        self.aliases = dict(aliases or {})
        self.caller_policies = dict(caller_policies or {})
        self.quota_tracker = QuotaTracker()
        self.quota = self.quota_tracker
        self.lease_s, self.privacy_floor = lease_s, privacy_floor
        self.executor = executor or _default_executor
        signature = inspect.signature(self.executor)
        self._accepts_cancel_hook = False
        self._accepts_resume = 'resume_session_id' in signature.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in signature.parameters.values())
        self._accepts_workspace_dir = 'workspace_dir' in signature.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in signature.parameters.values())
        try:
            signature.bind(None, '', 60.0, None, on_cancel_hook=None)
            self.legacy = False
            self._accepts_cancel_hook = True
        except TypeError:
            try:
                signature.bind(None, '', 60.0, None)
                self.legacy = False
            except TypeError:
                signature.bind(None, '')
                self.legacy = True
        self.lock = threading.RLock()
        self._events = {}
        self.events = self._events
        self._cancel_hooks: dict[str, Callable[[], None]] = {}
        self.closed = False
        self.db_path = db_path
        self.backend = open_backend(db_path, auto_migrate=auto_migrate)
        self.db = self.backend
        with self._transaction() as cur:
            self.backend.execute(cur, 'INSERT INTO budget (id, cap_micros, spent_micros, reserved_micros) VALUES (?, ?, 0, 0) ON CONFLICT(id) DO UPDATE SET cap_micros = excluded.cap_micros', (1, budget_cap_micros))
        self._load_persisted_quota()
        self.pool = ThreadPoolExecutor(max_workers=max_workers)
    def set_preflight_holds(self, holds: dict[str, str]) -> None:
        self._preflight_holds = {str(k): str(v) for k, v in (holds or {}).items()}
    @contextmanager
    def _transaction(self):
        with self.lock:
            with self.backend.tx() as cur:
                yield cur
    def _greatest(self, left, right):
        return self.backend.greatest(left, right)
    def _load_persisted_quota(self):
        with self._transaction() as cur:
            windows = self.backend.fetchall(cur, 'SELECT service, "window" AS window_name, used, quota_limit, resets_at, observed_at, confidence FROM quota_windows')
            backoffs = self.backend.fetchall(cur, 'SELECT service, backoff_until FROM service_backoffs')
        for row in windows:
            try:
                self.quota_tracker.record(QuotaWindow(row['service'], row['window_name'], row['used'], row['quota_limit'], row['resets_at'], row['observed_at'], row['confidence']))
            except Exception:
                continue
        for row in backoffs:
            try:
                self.quota_tracker._backoff_until[row['service']] = float(row['backoff_until'])
            except Exception:
                continue
    def record_quota_window(self, window: QuotaWindow):
        with self._transaction() as cur:
            self.backend.execute(cur, 'INSERT INTO quota_windows (service, "window", used, quota_limit, resets_at, observed_at, confidence) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(service, "window") DO UPDATE SET used=excluded.used, quota_limit=excluded.quota_limit, resets_at=excluded.resets_at, observed_at=excluded.observed_at, confidence=excluded.confidence', (window.service, window.window, window.used, window.limit, window.resets_at, window.observed_at, window.confidence))
        self.quota_tracker.record(window)
    def record_service_rate_limit(self, service: str, backoff_s: float):
        now = time.time()
        self.quota_tracker.record_rate_limit(service, backoff_s, now=now)
        until = now + float(backoff_s)
        sql = f"INSERT INTO service_backoffs (service, backoff_until, updated_at) VALUES (?, ?, ?) ON CONFLICT(service) DO UPDATE SET backoff_until={self._greatest('service_backoffs.backoff_until', 'excluded.backoff_until')}, updated_at=excluded.updated_at"
        with self._transaction() as cur:
            self.backend.execute(cur, sql, (service, until, now))
    def _prune_events(self):
        with self.lock:
            if len(self._events) > 256:
                for call_id, event in list(self._events.items()):
                    if event.is_set():
                        self._events.pop(call_id, None)
                    if len(self._events) <= 256:
                        break
    def _set_event(self, call_id):
        with self.lock:
            self._cancel_hooks.pop(call_id, None)
            event = self._events.get(call_id)
            if event is not None:
                event.set()
            self._prune_events()
    def resolve_select(self, select: dict | None) -> dict | None:
        if select is None:
            return None
        if not isinstance(select, dict):
            raise ValueError('invalid selector')
        for value in select.values():
            if isinstance(value, (list, dict)):
                raise ValueError('invalid selector')
        result, seen = dict(select), set()
        while 'alias' in result or result.get('client') in self.aliases:
            name = result.pop('alias') if 'alias' in result else result.pop('client')
            if not isinstance(name, str) or name in seen or name not in self.aliases:
                raise ValueError('unknown or cyclic alias')
            seen.add(name)
            target = self.aliases[name]
            result = {**({'alias': target} if isinstance(target, str) else dict(target)), **result}
        return self._normalize_select(result)
    @staticmethod
    def _normalize_select(select):
        if select is None:
            return None
        if not isinstance(select, dict):
            raise ValueError('invalid selector')
        result = dict(select)
        if set(result) - {'client', 'service', 'model', 'family', 'is_local', 'review_tier', 'capability'}:
            raise ValueError('invalid selector')
        for key, value in result.items():
            if isinstance(value, (list, dict)):
                raise ValueError('invalid selector')
            if key != 'is_local' and not isinstance(value, str):
                raise ValueError('invalid selector')
            if key == 'review_tier' and value not in VALID_REVIEW_TIERS:
                raise ValueError('invalid selector')
            if key == 'capability' and (not value or value != value.strip()):
                raise ValueError('invalid selector')
        return result
    def _choose(self, cur, select, tier, exclude_family, now, allowed_lane_key=None, caller=None, writable_workspace=False):
        select = self._normalize_select(select)
        if exclude_family is not None and not isinstance(exclude_family, str):
            raise ValueError('invalid selector')
        budget = self.backend.fetchone(cur, 'SELECT * FROM budget WHERE id=1')
        allowed_clients = None
        policy = self.caller_policies.get(caller) if caller is not None else None
        if isinstance(policy, dict) and policy.get('allowed_clients') is not None:
            allowed_clients = list(policy['allowed_clients'])
            if select and isinstance(select.get('client'), str) and select['client'] not in allowed_clients:
                raise PermissionError('lane_not_allowed_for_caller')
        for backoff_row in self.backend.fetchall(cur, 'SELECT service, backoff_until FROM service_backoffs WHERE backoff_until > ?', (now,)):
            try:
                service_name = backoff_row['service']
                until_value = float(backoff_row['backoff_until'])
                current_until = self.quota_tracker._backoff_until.get(service_name, 0)
                if until_value > float(current_until or 0):
                    self.quota_tracker._backoff_until[service_name] = until_value
            except Exception:
                continue
        for quota_row in self.backend.fetchall(cur, 'SELECT service, "window" AS window_name, used, quota_limit, resets_at, observed_at, confidence FROM quota_windows'):
            try:
                self.quota_tracker.record(QuotaWindow(quota_row['service'], quota_row['window_name'], quota_row['used'], quota_row['quota_limit'], quota_row['resets_at'], quota_row['observed_at'], quota_row['confidence']))
            except Exception:
                continue
        busy = False
        for lane in self.lanes:
            if allowed_lane_key is not None and lane.key != allowed_lane_key:
                continue
            if allowed_clients is not None and lane.client not in allowed_clients:
                continue
            if writable_workspace:
                if lane.client == 'claude':
                    continue
                if lane.allowed_roles and 'author' not in lane.allowed_roles:
                    continue
            if (tier == 'local_only' and not lane.is_local) or (
                exclude_family is not None and lane.family.casefold() == exclude_family.casefold()
            ):
                continue
            if any(
                value not in lane.capabilities if key == 'capability'
                else getattr(lane, key) != value
                for key, value in (select or {}).items()
            ):
                continue
            if lane.key in self._preflight_holds:
                continue
            if self.backend.fetchone(cur, 'SELECT 1 AS one FROM lane_holds WHERE lane_key=? AND held_until>?', (lane.key, now)):
                continue
            if not self.quota_tracker.score_lane(lane.service)["allow_dispatch"]:
                continue
            row = self.backend.fetchone(cur, "SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,))
            if int(row['n']) >= lane.workers:
                busy = True
                continue
            if budget['spent_micros'] + budget['reserved_micros'] + lane.cost_per_call_micros > budget['cap_micros']:
                continue
            return lane
        raise _NoCapacity('no_capacity_or_budget', busy=busy)
    @staticmethod
    def _validate_call_binding(target_repo, target_branch, story_id):
        import re

        if target_repo is not None and (
            not isinstance(target_repo, str)
            or not 1 <= len(target_repo) <= 128
            or re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?', target_repo) is None
            or any(segment in ('.', '..') for segment in target_repo.split('/'))
        ):
            raise ValueError('invalid_target_repo')
        if target_branch is not None and (
            not isinstance(target_branch, str)
            or not 1 <= len(target_branch) <= 128
            or re.fullmatch(r'[A-Za-z0-9._/-]+', target_branch) is None
            or target_branch.startswith(('-', '/', '.'))
            or target_branch.endswith(('/', '.', '.lock'))
            or any(part in target_branch for part in ('..', '//', '/.', '.lock/'))
        ):
            raise ValueError('invalid_target_branch')
        if story_id is not None and (
            not isinstance(story_id, str)
            or not 1 <= len(story_id) <= 64
            or re.fullmatch(r'[A-Za-z0-9._-]+', story_id) is None
        ):
            raise ValueError('invalid_story_id')

    def submit_call(self, caller, prompt, *, select=None, input_tiers=('local_only',), exclude_family=None, idempotency_key=None, wait_s=0.0, timeout_s=60.0, deadline_s=None, resume_session_id: str | None = None, effort=None, writable_workspace: bool = False, target_repo=None, target_branch=None, story_id=None, workspace_repo=None, workspace_ref=None, workspace_repos=None, workspace_patch=None) -> tuple[int, dict]:
        self._validate_call_binding(target_repo, target_branch, story_id)
        if deadline_s is not None:
            timeout_s = deadline_s
        _validate_bounds(wait_s, timeout_s)
        if type(writable_workspace) is not bool:
            raise ValueError('invalid writable_workspace')
        policy = self.caller_policies.get(caller)
        workspace_spec = normalize_workspace_spec(
            workspace_repo=workspace_repo,
            workspace_ref=workspace_ref,
            workspace_repos=workspace_repos,
            workspace_patch=workspace_patch,
            writable_workspace=writable_workspace,
        )
        if writable_workspace and not (isinstance(policy, dict) and policy.get('allow_writable_workspace') is True and self.workspace_root is not None):
            raise PermissionError('writable_workspace_forbidden')
        if workspace_spec is not None and (self.workspace_root is None or self.mirror_root is None):
            raise PermissionError('workspace_not_configured')
        policy = dict(policy) if isinstance(policy, dict) else None
        if self.caller_policies or self.workspace_root is not None:
            timeout_s = resolve_deadline_s(timeout_s, caller_policy=policy)
        if effort is not None and not isinstance(effort, str):
            raise ValueError('invalid effort')
        select = self.resolve_select(select)
        tier = effective_privacy_tier(input_tiers, floor=self.privacy_floor)
        if resume_session_id is not None:
            if not isinstance(resume_session_id, str):
                raise ValueError("invalid_session_id")
            try:
                validate_session_id(resume_session_id)
            except Exception:
                raise ValueError("invalid_session_id") from None
            if not SESSION_ID_RE.fullmatch(resume_session_id):
                raise ValueError("invalid_session_id")
        request_fields = [prompt, select, tier, exclude_family, timeout_s, resume_session_id]
        if effort is not None:
            request_fields.append({"effort": effort})
        if writable_workspace:
            request_fields.append({'writable_workspace': True})
        if workspace_spec is not None:
            request_fields.append({'workspace_spec': workspace_spec})
        binding = {
            key: value for key, value in (
                ('target_repo', target_repo), ('target_branch', target_branch), ('story_id', story_id),
            ) if value is not None
        }
        if binding:
            request_fields.append(binding)
        request = json.dumps(request_fields, sort_keys=True, separators=(',', ':'))
        digest = hashlib.sha256(request.encode()).hexdigest()
        fresh = False
        queue_wait_s = min(float(wait_s), 5.0) if wait_s and float(wait_s) > 0 else 0.0
        poll_deadline = time.monotonic() + queue_wait_s
        event = None
        call_id = attempt = None
        lane = None
        while True:
            now = time.time()
            lease_until = now + self.lease_s
            try:
                with self._transaction() as cur:
                    if self.closed:
                        raise RuntimeError('store_closed')
                    row = self.backend.fetchone(cur, 'SELECT * FROM runs WHERE caller=? AND idempotency_key=?', (caller, idempotency_key)) if idempotency_key is not None else None
                    if row is not None:
                        if row['request_hash'] != digest:
                            raise RuntimeError('idempotency_conflict')
                        call_id = row['id']
                        lane = next((item for item in self.lanes if item.key == row['lane_key']), None)
                    else:
                        allowed_lane_key = None
                        if resume_session_id is not None:
                            session_row = self.backend.fetchone(cur, 'SELECT caller, lane_key, privacy_tier FROM sessions WHERE session_id = ?', (resume_session_id,))
                            if session_row is None or session_row['caller'] != caller:
                                raise PermissionError("session_not_owned")
                            allowed_lane_key = session_row['lane_key']
                        lane = self._choose(cur, select, tier, exclude_family, now, allowed_lane_key=allowed_lane_key, caller=caller, writable_workspace=writable_workspace)
                        if not lane.is_local and contains_sensitive_data(prompt):
                            raise PermissionError('sensitive_prompt_external_forbidden')
                        call_id, attempt = uuid.uuid4().hex, uuid.uuid4().hex
                        cost = lane.cost_per_call_micros
                        self.backend.execute(cur, 'UPDATE budget SET reserved_micros=reserved_micros+? WHERE id=1', (cost,))
                        self.backend.execute(
                            cur,
                            "INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, cost_micros, cost_reserved_micros, cost_actual_micros, answer, error, privacy_tier, created_at, updated_at, target_repo, target_branch, story_id) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, 0, '', '', ?, ?, ?, ?, ?, ?)",
                            (call_id, caller, idempotency_key, digest, lane.key, lane.family, lane.review_tier,
                             attempt, lease_until, cost, cost, tier, now, now, target_repo, target_branch, story_id),
                        )
                        self._events[call_id] = threading.Event()
                        self._prune_events()
                        fresh = True
                    event = self._events.get(call_id)
                break
            except _NoCapacity as exc:
                if not exc.busy or queue_wait_s <= 0 or time.monotonic() >= poll_deadline:
                    raise _NoCapacity('no_capacity_or_budget') from None
                time.sleep(0.1)
        if fresh:
            try:
                self.pool.submit(self._execute, call_id, attempt, lane, prompt, timeout_s, resume_session_id, policy, writable_workspace, effort=effort, workspace_spec=workspace_spec)
            except Exception as exc:
                self._finish(call_id, attempt, {'state': 'failed', 'error': str(exc)})
        if wait_s > 0 and event is not None:
            event.wait(wait_s)
        row = self.get_run(call_id, caller=caller)
        return (202 if row['state'] == 'running' else 200), row
    def _execute(self, call_id, attempt, lane, prompt, timeout_s, resume_session_id=None, policy=None, writable_workspace=False, effort=None, workspace_spec=None):
        def on_spawn(pid, pgid, ticks):
            with self._transaction() as cur:
                changed = self.backend.execute(cur, "UPDATE runs SET child_pid=?, child_pgid=?, child_start_ticks=? WHERE id=? AND attempt_id=? AND state='running'", (pid, pgid, ticks, call_id, attempt)).rowcount
            if not changed:
                kill_process_group(pgid, expected_ticks=ticks)
                raise RuntimeError('attempt_no_longer_running')
        def on_cancel_hook(hook):
            if not callable(hook):
                raise TypeError('invalid cancel hook')
            with self.lock:
                with self._transaction() as cur:
                    row = self.backend.fetchone(cur, "SELECT 1 AS one FROM runs WHERE id=? AND attempt_id=? AND state='running'", (call_id, attempt))
                if row is not None:
                    self._cancel_hooks[call_id] = hook
                    return
            hook()
            raise RuntimeError('attempt_no_longer_running')
        def invoke(workspace_dir=None, workspace_mode=None):
            kwargs = {}
            try:
                parameters = inspect.signature(self.executor).parameters
            except (TypeError, ValueError):
                parameters = {}
            effort_parameter = parameters.get('effort')
            accepts_effort = (
                effort_parameter is not None
                and effort_parameter.kind in (
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                )
            ) or any(
                parameter.kind == inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            )
            if accepts_effort:
                kwargs['effort'] = effort
            if writable_workspace:
                writable_parameter = parameters.get('writable_workspace')
                accepts_writable = (
                    writable_parameter is not None
                    and writable_parameter.kind in (
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.KEYWORD_ONLY,
                    )
                ) or any(
                    parameter.kind == inspect.Parameter.VAR_KEYWORD
                    for parameter in parameters.values()
                )
                if not accepts_writable:
                    raise RuntimeError('executor_lacks_writable_workspace')
                kwargs['writable_workspace'] = writable_workspace
            if workspace_mode is not None:
                mode_param = parameters.get('workspace_mode')
                accepts_mode = (
                    mode_param is not None
                    and mode_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                ) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values())
                if accepts_mode:
                    kwargs['workspace_mode'] = workspace_mode
            call_mcp = resolve_call_agile_mcp(self.agile_mcp, policy=policy, writable_workspace=writable_workspace, workspace_spec=workspace_spec)
            if call_mcp is not None:
                mcp_param = parameters.get('agile_mcp')
                accepts_mcp = (
                    mcp_param is not None
                    and mcp_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                ) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values())
                if accepts_mcp:
                    kwargs['agile_mcp'] = call_mcp
            if self.ro_bind_paths:
                ro_param = parameters.get('ro_bind_paths')
                accepts_ro = (
                    ro_param is not None
                    and ro_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                ) or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values())
                if accepts_ro:
                    kwargs['ro_bind_paths'] = self.ro_bind_paths
            if workspace_dir is not None and self._accepts_workspace_dir:
                kwargs['workspace_dir'] = workspace_dir
            if self.legacy:
                return self.executor(lane, prompt, **kwargs)
            if self._accepts_cancel_hook:
                kwargs['on_cancel_hook'] = on_cancel_hook
            if self._accepts_resume:
                kwargs['resume_session_id'] = resume_session_id
            return self.executor(lane, prompt, timeout_s, on_spawn, **kwargs)
        stop_hb = threading.Event()
        heartbeat = None
        def renew_lease():
            interval = max(0.05, min(self.lease_s / 3.0, 15.0))
            while not stop_hb.wait(interval):
                try:
                    with self._transaction() as cur:
                        if stop_hb.is_set():
                            return
                        changed = self.backend.execute(cur, "UPDATE runs SET lease_until=? WHERE id=? AND attempt_id=? AND state='running'", (time.time() + self.lease_s, call_id, attempt)).rowcount
                    if not changed:
                        return
                except Exception:
                    # A failed renewal leaves the existing lease to expire.
                    return
        try:
            with self._transaction() as cur:
                active = self.backend.fetchone(cur, "SELECT 1 AS one FROM runs WHERE id=? AND attempt_id=? AND state='running'", (call_id, attempt))
            if active is None:
                return
            heartbeat = threading.Thread(target=renew_lease, daemon=True)
            heartbeat.start()
            if self.workspace_root is not None:
                with create_author_workspace(self.workspace_root, call_id, caller_policy=policy, writable=writable_workspace) as ws_path:
                    ws_meta = None
                    ws_mode = None
                    if workspace_spec is not None:
                        ws_meta = populate_workspace(ws_path, workspace_spec, mirror_root=self.mirror_root, writable=writable_workspace)
                        ws_mode = 'writable' if writable_workspace else 'read_only'
                    elif writable_workspace:
                        ws_mode = 'writable'
                    result = invoke(ws_path, workspace_mode=ws_mode)
                    if not isinstance(result, dict):
                        result = {'ok': True, 'answer': str(result)}
                    if writable_workspace and ws_meta and ws_meta.get('base_sha') and result.get('state', 'done' if result.get('ok') else 'failed') == 'done':
                        captured = capture_workspace_changes(ws_path, base_sha=ws_meta['base_sha'])
                        result = dict(result)
                        result['workspace_base_sha'] = captured['base_sha']
                        result['changed_files'] = captured['changed_files']
                        result['workspace_patch'] = captured['patch']
            else:
                result = invoke()
                if not isinstance(result, dict):
                    result = {'ok': True, 'answer': str(result)}
        except Exception as exc:
            result = {'state': 'in_doubt', 'error': str(exc)}
        finally:
            stop_hb.set()
            if heartbeat is not None and heartbeat.ident is not None:
                heartbeat.join()
        try:
            self._finish(call_id, attempt, result)
        except Exception:
            pass
        finally:
            self._set_event(call_id)
    def dispatch_call(self, caller, prompt, **kwargs):
        kwargs['wait_s'] = 30.0
        return self.submit_call(caller, prompt, **kwargs)[1]
    def get_run_attestation(self, call_id) -> dict | None:
        if not isinstance(call_id, str) or not call_id:
            return None
        with self._transaction() as cur:
            row = self.backend.fetchone(
                cur,
                'SELECT id, caller, state, lane_key, family, review_tier, created_at, '
                'finished_at, target_repo, target_branch, story_id FROM runs WHERE id=?',
                (call_id,),
            )
            if row is None:
                return None
            lane = next((item for item in self.lanes if item.key == row['lane_key']), None)
            family = row['family']
            review_tier = row['review_tier']
            if family in (None, '') and lane is not None:
                family = lane.family
            if review_tier in (None, ''):
                review_tier = lane.review_tier if lane is not None else None
            attestation = {'ok': True, 'id': row['id'], 'state': row['state'], 'lane_key': row['lane_key'], 'family': family, 'review_tier': review_tier, 'created_at': row['created_at']}
            if row['target_repo'] is not None or row['target_branch'] is not None or row['story_id'] is not None:
                attestation.update({'caller': row['caller'], 'finished_at': row['finished_at'], 'target_repo': row['target_repo'], 'target_branch': row['target_branch'], 'story_id': row['story_id']})
            findings = self.backend.fetchone(
                cur, 'SELECT findings_json FROM run_suspected_secrets WHERE run_id=?', (call_id,)
            )
            suspected = _parse_suspected_secrets(findings['findings_json'] if findings is not None else None)
            if suspected:
                attestation.update({'suspected_secret': True, 'suspected_secrets': suspected})
            return attestation
    def get_run(self, call_id, *, caller) -> dict | None:
        with self._transaction() as cur:
            row = self.backend.fetchone(cur, 'SELECT * FROM runs WHERE id=? AND caller=?', (call_id, caller))
            if row is None:
                return None
            result = dict(row)
            findings = self.backend.fetchone(
                cur, 'SELECT findings_json FROM run_suspected_secrets WHERE run_id=?', (call_id,)
            )
            suspected = _parse_suspected_secrets(findings['findings_json'] if findings is not None else None)
            result['suspected_secrets'] = suspected
            result['suspected_secret'] = bool(suspected)
            ws_art = self.backend.fetchone(
                cur, 'SELECT base_sha, changed_files_json, patch FROM run_workspace_artifacts WHERE run_id=?', (call_id,)
            )
            if ws_art is not None:
                try:
                    changed_files = json.loads(ws_art['changed_files_json'] or '[]')
                except (TypeError, ValueError):
                    changed_files = []
                result['workspace_base_sha'] = ws_art['base_sha']
                result['changed_files'] = changed_files if isinstance(changed_files, list) else []
                result['workspace_patch'] = ws_art['patch'] or '' 
            lane = next((item for item in self.lanes if item.key == row['lane_key']), None)
            if result.get('family') in (None, '') and lane is not None:
                result['family'] = lane.family
            if result.get('review_tier') is None:
                result['review_tier'] = lane.review_tier if lane is not None else None
            return result
    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
        self.pool.shutdown(wait=True)
        with self.lock:
            self._cancel_hooks.clear()
            self._events.clear()
        try:
            self.backend.close()
        except Exception:
            pass



def _parse_suspected_secrets(raw) -> list[dict[str, object]]:
    import json

    try:
        findings = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return []
    if not isinstance(findings, list) or any(
        not isinstance(item, dict)
        or item.keys() != {'kind', 'offset'}
        or not isinstance(item['kind'], str)
        or type(item['offset']) is not int
        for item in findings
    ):
        return []
    return findings
