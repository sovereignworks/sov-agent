"""Run completion, cancellation, holds, and lifecycle maintenance."""
import inspect
import time

from .adapters import kill_process_group, pid_matches
import json

from .privacy import detect_suspected_secrets, redact_log_text, redact_text
from .probes import reconcile_lane_health
from .quota import QuotaWindow
from .vendor_adapters import SESSION_ID_RE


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


class RouterLifecycleMixin:
    def _finish(self, call_id, attempt, result):
        try:
            state = result.get('state', 'done' if result.get('ok') else 'failed')
            if state not in ('done', 'failed', 'in_doubt', 'cancelled'):
                state = 'in_doubt'
            raw_answer = str(result.get('answer', ''))
            suspected = detect_suspected_secrets(raw_answer) if state == 'done' else []
            suspected_json = json.dumps(suspected, separators=(',', ':'))
            redacted_answer = redact_log_text(raw_answer)
            error = redact_log_text(str(result.get('error', '')))
            failure = result.get('failure') if isinstance(result, dict) else None
            if not isinstance(failure, dict) and isinstance(result, dict) and result.get('returncode') is not None:
                failure = _classify_returncode(result.get('returncode'), redacted_answer, error)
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
                try:
                    privacy_tier = row['privacy_tier']
                except (KeyError, IndexError):
                    privacy_tier = None
                stored_answer = (
                    raw_answer
                    if state == 'done' and privacy_tier == 'external_ok' and lane is not None and not lane.is_local
                    else redacted_answer
                )
                if row['state'] == 'running':
                    cost = row['cost_reserved_micros']
                    actual = cost if state == 'done' else 0
                    now = time.time()
                    self.backend.execute(cur, "UPDATE runs SET state=?, answer=?, error=?, session_id=?, failure_kind=?, cost_actual_micros=?, updated_at=?, finished_at=? WHERE id=? AND attempt_id=? AND state='running'", (state, stored_answer, error, session_value, failure_kind, actual, now, now, call_id, attempt))
                    if suspected:
                        self.backend.execute(
                            cur,
                            'INSERT INTO run_suspected_secrets (run_id, findings_json) VALUES (?, ?) '
                            'ON CONFLICT(run_id) DO UPDATE SET findings_json=excluded.findings_json',
                            (call_id, suspected_json),
                        )
                    if isinstance(result, dict) and ('workspace_patch' in result or 'changed_files' in result):
                        ws_base = result.get('workspace_base_sha')
                        ws_files = json.dumps(list(result.get('changed_files') or []), separators=(',', ':'))
                        ws_patch = str(result.get('workspace_patch') or '')
                        self.backend.execute(
                            cur,
                            'INSERT INTO run_workspace_artifacts (run_id, base_sha, changed_files_json, patch) VALUES (?, ?, ?, ?) '
                            'ON CONFLICT(run_id) DO UPDATE SET base_sha=excluded.base_sha, changed_files_json=excluded.changed_files_json, patch=excluded.patch',
                            (call_id, ws_base, ws_files, ws_patch),
                        )
                    if state != 'in_doubt':
                        self.backend.execute(cur, f"UPDATE budget SET reserved_micros={self._greatest('0', 'reserved_micros-?')}, spent_micros=spent_micros+? WHERE id=1", (cost, actual))
                    if isinstance(session_value, str) and SESSION_ID_RE.fullmatch(session_value):
                        now_ts = time.time()
                        tier_value = row.get('privacy_tier', 'standard') if isinstance(row, dict) else 'standard'
                        self.backend.execute(cur, 'INSERT INTO sessions (session_id, caller, lane_key, privacy_tier, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(session_id) DO UPDATE SET lane_key=excluded.lane_key, privacy_tier=excluded.privacy_tier, last_used_at=excluded.last_used_at WHERE sessions.caller=excluded.caller', (session_value, row['caller'], lane_key_value, tier_value or 'standard', now_ts, now_ts))
                    if failure_kind in ('auth_expired', 'rate_limited', 'quota_exhausted', 'rate_limit') and isinstance(hold_ttl_s, (int, float)) and not isinstance(hold_ttl_s, bool) and hold_ttl_s > 0 and lane is not None:
                        now_ts = time.time()
                        self.backend.execute(cur, f"INSERT INTO lane_holds (lane_key, reason, held_until, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(lane_key) DO UPDATE SET reason=excluded.reason, held_until={self._greatest('lane_holds.held_until', 'excluded.held_until')}", (lane.key, redact_log_text(failure_kind), now_ts + float(hold_ttl_s), now_ts))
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
            now = time.time()
            self.backend.execute(cur, "UPDATE runs SET state='in_doubt', error='cancelled', updated_at=?, finished_at=? WHERE id=? AND attempt_id=? AND state='cancelling'", (now, now, call_id, attempt))
        self._set_event(call_id)
        return self.get_run(call_id, caller=caller)

    def run_probes(self, *, lane_keys=None, timeout_s=15.0) -> dict[str, dict]:
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not 0 < timeout_s < float('inf')
        ):
            raise ValueError('invalid_probe_timeout')
        if lane_keys is not None and (
            not isinstance(lane_keys, (list, tuple))
            or any(not isinstance(key, str) or not key.strip() for key in lane_keys)
        ):
            raise ValueError('invalid_probe_lane_keys')

        lanes = {lane.key: lane for lane in self.lanes}
        selected = lanes if lane_keys is None else dict.fromkeys(lane_keys)
        if any(key not in lanes for key in selected):
            raise ValueError('unknown_probe_lane')

        # Reconciliation supplies its default timeout to this adapter.
        def _probe_exec(lane, prompt, _default_timeout_s):
            if self.legacy:
                return self.executor(lane, prompt)
            return self.executor(lane, prompt, timeout_s, lambda *_args: None)

        return {
            key: reconcile_lane_health(self, lanes[key], _probe_exec)
            for key in selected
        }

    def set_hold(self, lane_key, reason, ttl_s):
        now = time.time()
        with self._transaction() as cur:
            self.backend.execute(cur, f"INSERT INTO lane_holds (lane_key, reason, held_until, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(lane_key) DO UPDATE SET reason=excluded.reason, held_until={self._greatest('lane_holds.held_until', 'excluded.held_until')}", (lane_key, redact_log_text(reason), now + ttl_s, now))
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
                self.backend.execute(cur, "UPDATE runs SET state='in_doubt', error='lease_expired', updated_at=?, finished_at=? WHERE id=? AND attempt_id=? AND state='cancelling'", (now, now, row['id'], row['attempt_id']))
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
            counts = {
                lane.key: {
                    'workers': lane.workers,
                    'running': 0,
                    'held': False,
                    'family': lane.family,
                    'review_tier': lane.review_tier,
                    'capabilities': list(lane.capabilities),
                }
                for lane in self.lanes
            }
            for row in self.backend.fetchall(cur, 'SELECT lane_key, state, count(*) AS total FROM runs GROUP BY lane_key, state'):
                if row['lane_key'] in counts:
                    counts[row['lane_key']][row['state']] = row['total']
            for row in self.backend.fetchall(cur, 'SELECT lane_key, reason FROM lane_holds WHERE held_until>?', (time.time(),)):
                if row['lane_key'] in counts:
                    counts[row['lane_key']]['held'] = True
                    if row['reason']:
                        counts[row['lane_key']]['hold_reason'] = row['reason']
            for lane_key, reason in self._preflight_holds.items():
                if lane_key in counts:
                    counts[lane_key]['held'] = True
                    counts[lane_key]['hold_reason'] = reason
            budget = self.backend.fetchone(cur, 'SELECT * FROM budget WHERE id=1')
            return {'lanes': counts, 'aliases': {name: self.resolve_select({'alias': name}) for name in self.aliases}, 'budget': dict(budget), 'quota': self.quota_tracker.snapshot()}
