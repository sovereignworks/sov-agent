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
from .adapters import kill_process_group, pid_matches, run_local_http_adapter, run_subprocess_adapter
from .db_backend import open_backend
from .privacy import PRIVACY_ORDER, contains_sensitive_data, effective_privacy_tier, is_verified_loopback_url, redact_text
from .quota import QuotaTracker, QuotaWindow
from .vendor_adapters import SESSION_ID_RE, VENDOR_SPECS, execute_vendor_lane, validate_session_id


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
    def __post_init__(self):
        if type(self.cost_per_call_micros) is not int or self.cost_per_call_micros < 0:
            raise ValueError('invalid cost_per_call_micros')
        if type(self.workers) is not int or self.workers < 1:
            raise ValueError('invalid workers')
        if self.cost_mode not in ('subscription', 'metered', 'free'):
            raise ValueError('invalid cost_mode')
        if self.is_local and not (bool(self.endpoint_url) and is_verified_loopback_url(self.endpoint_url)):
            raise PermissionError('is_local requires verified loopback endpoint_url')
    @property
    def key(self):
        return '/'.join((self.client, self.service, self.model))

def _default_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
    if lane.is_local and lane.endpoint_url:
        return run_local_http_adapter(lane.endpoint_url, lane.model, prompt, timeout_s=timeout_s, on_cancel_hook=on_cancel_hook)
    tokens = shlex.split(lane.binary) if lane.binary else []
    if "--continue" in tokens:
        raise ValueError("blind_continue_forbidden")
    if lane.client in VENDOR_SPECS:
        return execute_vendor_lane(lane, prompt, timeout_s=timeout_s, resume_session_id=resume_session_id, on_spawn=on_spawn, on_cancel_hook=on_cancel_hook)
    return run_subprocess_adapter(tokens, prompt, timeout_s=timeout_s, on_spawn=on_spawn)

def _validate_bounds(wait_s, deadline_s):
    if isinstance(wait_s, bool) or not isinstance(wait_s, (int, float)) or not math.isfinite(wait_s) or not 0 <= wait_s <= 60.0:
        raise ValueError("invalid_timeout")
    if isinstance(deadline_s, bool) or not isinstance(deadline_s, (int, float)) or not math.isfinite(deadline_s) or not 1.0 <= deadline_s <= 14400.0:
        raise ValueError("invalid_timeout")

class _NoCapacity(LookupError, RuntimeError):
    def __init__(self, message='no_capacity_or_budget', busy=False):
        super().__init__(message)
        self.busy = busy

def _classify_returncode(returncode, answer, error):
    try:
        from .autopsy import classify_failure
    except Exception:
        return None
    try:
        params = inspect.signature(classify_failure).parameters
        kwargs = {}
        for name in params:
            if name in ('returncode', 'return_code', 'exit_code', 'code'):
                kwargs[name] = returncode
            elif name in ('error', 'stderr'):
                kwargs[name] = error
            elif name in ('answer', 'stdout', 'output'):
                kwargs[name] = answer
        result = classify_failure(**kwargs) if kwargs else classify_failure(returncode)
    except Exception:
        return None
    if isinstance(result, dict):
        return result
    if isinstance(result, str):
        return {'kind': result}
    kind = getattr(result, 'kind', None)
    if isinstance(kind, str):
        data = {'kind': kind}
        ttl = getattr(result, 'hold_ttl_s', None)
        if ttl is not None:
            data['hold_ttl_s'] = ttl
        return data
    return None

class RouterStore:
    def __init__(self, db_path, lanes, *, aliases=None, budget_cap_micros=0, executor=None, max_workers=4, lease_s=120.0, privacy_floor='external_ok', auto_migrate=True, caller_policies=None, in_doubt_release_s: float = 3600.0):
        if privacy_floor not in PRIVACY_ORDER or lease_s <= 0:
            raise ValueError('invalid privacy floor or lease')
        if type(budget_cap_micros) is not int or budget_cap_micros < 0:
            raise ValueError('invalid budget cap')
        if isinstance(in_doubt_release_s, bool) or not isinstance(in_doubt_release_s, (int, float)) or not math.isfinite(in_doubt_release_s) or in_doubt_release_s <= 0:
            raise ValueError('invalid in_doubt_release_s')
        self.in_doubt_release_s = float(in_doubt_release_s)
        self.lanes = list(lanes)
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
        if set(result) - {'client', 'service', 'model', 'family', 'is_local'}:
            raise ValueError('invalid selector')
        for key, value in result.items():
            if key != 'is_local' and not isinstance(value, str):
                raise ValueError('invalid selector')
        return result
    def _choose(self, cur, select, tier, exclude_family, now, allowed_lane_key=None, caller=None):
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
            if (tier == 'local_only' and not lane.is_local) or lane.family == exclude_family:
                continue
            if any(getattr(lane, key) != value for key, value in (select or {}).items()):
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
    def submit_call(self, caller, prompt, *, select=None, input_tiers=('local_only',), exclude_family=None, idempotency_key=None, wait_s=0.0, timeout_s=60.0, deadline_s=None, resume_session_id: str | None = None, effort=None) -> tuple[int, dict]:
        if deadline_s is not None:
            timeout_s = deadline_s
        _validate_bounds(wait_s, timeout_s)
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
        request = json.dumps([prompt, select, tier, exclude_family, timeout_s, resume_session_id], sort_keys=True, separators=(',', ':'))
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
                        lane = next(item for item in self.lanes if item.key == row['lane_key'])
                    else:
                        allowed_lane_key = None
                        if resume_session_id is not None:
                            session_row = self.backend.fetchone(cur, 'SELECT caller, lane_key, privacy_tier FROM sessions WHERE session_id = ?', (resume_session_id,))
                            if session_row is None or session_row['caller'] != caller:
                                raise PermissionError("session_not_owned")
                            allowed_lane_key = session_row['lane_key']
                        lane = self._choose(cur, select, tier, exclude_family, now, allowed_lane_key=allowed_lane_key, caller=caller)
                        if not lane.is_local and contains_sensitive_data(prompt):
                            raise PermissionError('sensitive_prompt_external_forbidden')
                        call_id, attempt = uuid.uuid4().hex, uuid.uuid4().hex
                        cost = lane.cost_per_call_micros
                        self.backend.execute(cur, 'UPDATE budget SET reserved_micros=reserved_micros+? WHERE id=1', (cost,))
                        self.backend.execute(cur, "INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, state, attempt_id, lease_until, cost_micros, cost_reserved_micros, cost_actual_micros, answer, error, privacy_tier, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, 0, '', '', ?, ?, ?)", (call_id, caller, idempotency_key, digest, lane.key, attempt, lease_until, cost, cost, tier, now, now))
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
                self.pool.submit(self._execute, call_id, attempt, lane, prompt, timeout_s, resume_session_id)
            except Exception as exc:
                self._finish(call_id, attempt, {'state': 'failed', 'error': str(exc)})
        if wait_s > 0 and event is not None:
            event.wait(wait_s)
        row = self.get_run(call_id, caller=caller)
        return (202 if row['state'] == 'running' else 200), row
    def _execute(self, call_id, attempt, lane, prompt, timeout_s, resume_session_id=None):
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
            if self.legacy:
                result = self.executor(lane, prompt)
            elif self._accepts_cancel_hook:
                if self._accepts_resume:
                    result = self.executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=on_cancel_hook, resume_session_id=resume_session_id)
                else:
                    result = self.executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=on_cancel_hook)
            elif self._accepts_resume:
                result = self.executor(lane, prompt, timeout_s, on_spawn, resume_session_id=resume_session_id)
            else:
                result = self.executor(lane, prompt, timeout_s, on_spawn)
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
    def _finish(self, call_id, attempt, result):
        try:
            state = result.get('state', 'done' if result.get('ok') else 'failed')
            if state not in ('done', 'failed', 'in_doubt', 'cancelled'):
                state = 'in_doubt'
            answer, error = (redact_text(str(result.get(key, ''))) for key in ('answer', 'error'))
            failure = result.get('failure') if isinstance(result, dict) else None
            if not isinstance(failure, dict) and isinstance(result, dict) and result.get('returncode') is not None:
                failure = _classify_returncode(result.get('returncode'), answer, error)
            failure_kind = failure.get('kind') if isinstance(failure, dict) else None
            if failure_kind is None and isinstance(result, dict):
                failure_kind = result.get('failure_kind')
            session_value = result.get('session_id') if isinstance(result, dict) else None
            hold_ttl_s = failure.get('hold_ttl_s', 0) if isinstance(failure, dict) else 0
            record_backoff = False
            service_value = None
            backoff_ttl = 0.0
            with self._transaction() as cur:
                row = self.backend.fetchone(cur, 'SELECT * FROM runs WHERE id=? AND attempt_id=?', (call_id, attempt))
                if row is None:
                    return
                lane_key_value = row['lane_key']
                lane = next((item for item in self.lanes if item.key == lane_key_value), None)
                if row['state'] == 'running':
                    cost = row['cost_reserved_micros']
                    actual = cost if state == 'done' else 0
                    self.backend.execute(cur, "UPDATE runs SET state=?, answer=?, error=?, session_id=?, failure_kind=?, cost_actual_micros=?, updated_at=? WHERE id=? AND attempt_id=? AND state='running'", (state, answer, error, session_value, failure_kind, actual, time.time(), call_id, attempt))
                    if state != 'in_doubt':
                        self.backend.execute(cur, f"UPDATE budget SET reserved_micros={self._greatest('0', 'reserved_micros-?')}, spent_micros=spent_micros+? WHERE id=1", (cost, actual))
                    if isinstance(session_value, str) and SESSION_ID_RE.fullmatch(session_value):
                        now_ts = time.time()
                        tier_value = row.get('privacy_tier', 'standard') if isinstance(row, dict) else 'standard'
                        self.backend.execute(cur, 'INSERT INTO sessions (session_id, caller, lane_key, privacy_tier, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(session_id) DO UPDATE SET lane_key=excluded.lane_key, privacy_tier=excluded.privacy_tier, last_used_at=excluded.last_used_at WHERE sessions.caller=excluded.caller', (session_value, row['caller'], lane_key_value, tier_value or 'standard', now_ts, now_ts))
                    if failure_kind in ('auth_expired', 'rate_limited', 'quota_exhausted', 'rate_limit') and isinstance(hold_ttl_s, (int, float)) and not isinstance(hold_ttl_s, bool) and hold_ttl_s > 0 and lane is not None:
                        now_ts = time.time()
                        self.backend.execute(cur, f"INSERT INTO lane_holds (lane_key, reason, held_until, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(lane_key) DO UPDATE SET reason=excluded.reason, held_until={self._greatest('lane_holds.held_until', 'excluded.held_until')}", (lane.key, redact_text(failure_kind), now_ts + float(hold_ttl_s), now_ts))
                    if failure_kind in ('rate_limit', 'rate_limited') and lane is not None:
                        ttl = float(hold_ttl_s) if isinstance(hold_ttl_s, (int, float)) and not isinstance(hold_ttl_s, bool) and hold_ttl_s > 0 else 300.0
                        now_ts = time.time()
                        self.backend.execute(cur, f"INSERT INTO service_backoffs (service, backoff_until, updated_at) VALUES (?, ?, ?) ON CONFLICT(service) DO UPDATE SET backoff_until={self._greatest('service_backoffs.backoff_until', 'excluded.backoff_until')}, updated_at=excluded.updated_at", (lane.service, now_ts + ttl, now_ts))
                        record_backoff = True
                        service_value = lane.service
                        backoff_ttl = ttl
            if record_backoff and service_value is not None:
                self.quota_tracker.record_rate_limit(service_value, backoff_ttl)
            # Quota ingestion must never roll back completion or budget settlement.
            quota_windows = result.get('quota_windows') if isinstance(result, dict) else None
            if isinstance(quota_windows, (list, tuple)):
                for item in quota_windows:
                    if isinstance(item, QuotaWindow):
                        try:
                            self.record_quota_window(item)
                        except Exception:
                            continue
                    elif isinstance(item, dict):
                        try:
                            service = item.get('service', lane.service if lane is not None else None)
                            window = item.get('window')
                            if not isinstance(service, str) or not service.strip():
                                continue
                            if not isinstance(window, str) or not window.strip():
                                continue
                            quota_window = QuotaWindow(
                                service=service,
                                window=window,
                                used=item.get('used'),
                                limit=item['limit'],
                                resets_at=item.get('resets_at'),
                                observed_at=item.get('observed_at', time.time()),
                                confidence=item.get('confidence', 'observed'),
                            )
                            self.record_quota_window(quota_window)
                        except Exception:
                            continue
        finally:
            self._set_event(call_id)
    def settle_in_doubt(self, call_id: str, *, billed_micros: int = 0) -> dict | None:
        with self._transaction() as cur:
            if type(billed_micros) is not int or billed_micros < 0:
                raise ValueError('invalid billed_micros')
            row = self.backend.fetchone(cur, "SELECT * FROM runs WHERE id=? AND state='in_doubt'", (call_id,))
            if row is None:
                return None
            reserved = row['cost_reserved_micros']
            self.backend.execute(cur, "UPDATE runs SET state='settled', cost_actual_micros=?, updated_at=? WHERE id=? AND state='in_doubt'", (billed_micros, time.time(), call_id))
            self.backend.execute(cur, f"UPDATE budget SET spent_micros=spent_micros+?, reserved_micros={self._greatest('0', 'reserved_micros-?')} WHERE id=1", (billed_micros, reserved))
            return self.backend.fetchone(cur, 'SELECT * FROM runs WHERE id=?', (call_id,))
    def dispatch_call(self, caller, prompt, **kwargs):
        kwargs['wait_s'] = 30.0
        return self.submit_call(caller, prompt, **kwargs)[1]
    def get_run(self, call_id, *, caller) -> dict | None:
        with self._transaction() as cur:
            row = self.backend.fetchone(cur, 'SELECT * FROM runs WHERE id=? AND caller=?', (call_id, caller))
            return dict(row) if row is not None else None
    def cancel_run(self, call_id, *, caller) -> dict | None:
        hook = None
        pid = pgid = ticks = attempt = None
        with self._transaction() as cur:
            row = self.backend.fetchone(cur, 'SELECT * FROM runs WHERE id=? AND caller=?', (call_id, caller))
            if row is None:
                return None
            if row['state'] != 'running':
                return dict(row)
            attempt = row['attempt_id']
            pid, pgid, ticks = row['child_pid'], row['child_pgid'], row['child_start_ticks']
            self.backend.execute(cur, "UPDATE runs SET state='cancelling', updated_at=? WHERE id=? AND attempt_id=? AND state='running'", (time.time(), call_id, attempt))
            hook = self._cancel_hooks.pop(call_id, None)
        if hook is not None:
            try:
                hook()
            except Exception:
                pass
        if pgid and pid_matches(pid, ticks):
            kill_process_group(pgid, expected_ticks=ticks)
        with self._transaction() as cur:
            self.backend.execute(cur, "UPDATE runs SET state='in_doubt', error='cancelled', updated_at=? WHERE id=? AND attempt_id=? AND state='cancelling'", (time.time(), call_id, attempt))
        self._set_event(call_id)
        return self.get_run(call_id, caller=caller)
    def set_hold(self, lane_key, reason, ttl_s):
        now = time.time()
        with self._transaction() as cur:
            self.backend.execute(cur, f"INSERT INTO lane_holds (lane_key, reason, held_until, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(lane_key) DO UPDATE SET reason=excluded.reason, held_until={self._greatest('lane_holds.held_until', 'excluded.held_until')}", (lane_key, redact_text(reason), now + ttl_s, now))
    def clear_expired_holds(self, now=None):
        with self._transaction() as cur:
            return self.backend.execute(cur, 'DELETE FROM lane_holds WHERE held_until<=?', (time.time() if now is None else now,)).rowcount
    def reap_stale_runs(self, now=None) -> list[str]:
        now = time.time() if now is None else now
        claimed = []
        with self._transaction() as cur:
            rows = self.backend.fetchall(cur, "SELECT * FROM runs WHERE state IN ('running', 'cancelling') AND lease_until<?", (now,))
            for row in rows:
                changed = self.backend.execute(cur, "UPDATE runs SET state='cancelling', updated_at=? WHERE id=? AND attempt_id=? AND state IN ('running', 'cancelling') AND lease_until<?", (now, row['id'], row['attempt_id'], now)).rowcount
                if changed:
                    claimed.append(row)
        reaped = []
        for row in claimed:
            with self.lock:
                hook = self._cancel_hooks.pop(row['id'], None)
            if hook is not None:
                try:
                    hook()
                except Exception:
                    pass
            if row['child_pgid']:
                try:
                    kill_process_group(row['child_pgid'], grace_s=0.0, expected_ticks=row['child_start_ticks'])
                except Exception:
                    pass
            with self._transaction() as cur:
                self.backend.execute(cur, "UPDATE runs SET state='in_doubt', error='lease_expired', updated_at=? WHERE id=? AND attempt_id=? AND state='cancelling'", (now, row['id'], row['attempt_id']))
            self._set_event(row['id'])
            reaped.append(row['id'])
        released = []
        cutoff = now - self.in_doubt_release_s
        with self._transaction() as cur:
            rows = self.backend.fetchall(cur, "SELECT id, cost_reserved_micros FROM runs WHERE state='in_doubt' AND cost_reserved_micros > 0 AND updated_at < ?", (cutoff,))
            for row in rows:
                reserved = row['cost_reserved_micros']
                changed = self.backend.execute(cur, "UPDATE runs SET state='settled', cost_actual_micros=0, cost_reserved_micros=0, updated_at=? WHERE id=? AND state='in_doubt' AND cost_reserved_micros=? AND cost_reserved_micros > 0 AND updated_at < ?", (now, row['id'], reserved, cutoff)).rowcount
                if changed:
                    self.backend.execute(cur, f"UPDATE budget SET reserved_micros={self._greatest('0', 'reserved_micros-?')} WHERE id=1", (reserved,))
                    released.append(row['id'])
        for call_id in released:
            self._set_event(call_id)
        return reaped + released
    def capacity_snapshot(self) -> dict:
        with self._transaction() as cur:
            counts = {lane.key: {'workers': lane.workers, 'running': 0, 'held': False} for lane in self.lanes}
            for row in self.backend.fetchall(cur, 'SELECT lane_key, state, count(*) AS total FROM runs GROUP BY lane_key, state'):
                if row['lane_key'] in counts:
                    counts[row['lane_key']][row['state']] = row['total']
            for row in self.backend.fetchall(cur, 'SELECT lane_key FROM lane_holds WHERE held_until>?', (time.time(),)):
                if row['lane_key'] in counts:
                    counts[row['lane_key']]['held'] = True
            budget = self.backend.fetchone(cur, 'SELECT * FROM budget WHERE id=1')
            return {'lanes': counts, 'aliases': {name: self.resolve_select({'alias': name}) for name in self.aliases}, 'budget': dict(budget), 'quota': self.quota_tracker.snapshot()}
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
