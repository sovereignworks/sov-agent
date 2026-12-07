import hmac
import json
import math
import socket
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .doctor import run_doctor
from .metrics import CONTENT_TYPE as METRICS_CONTENT_TYPE, render_prometheus_metrics
from .privacy import PRIVACY_ORDER, effective_privacy_tier
from .router import RouterStore


class _HTTPError(Exception):
    def __init__(self, status, error):
        self.status, self.error = status, error


def _body(handler, limit, *, allow_empty=False):
    lengths = handler.headers.get_all('Content-Length', [])
    if allow_empty and not lengths:
        return {}
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
        raise _HTTPError(400, 'invalid_content_length')
    length = int(lengths[0])
    if length > limit:
        raise _HTTPError(413, 'body_too_large')
    if allow_empty and length == 0:
        return {}
    raw = handler.rfile.read(length)
    if len(raw) != length:
        raise _HTTPError(400, 'incomplete_body')
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise _HTTPError(400, 'invalid_json') from None
    if not isinstance(data, dict):
        raise _HTTPError(400, 'invalid_request')
    version = data.pop('schema_version', 1)
    if type(version) is not int or version != 1:
        raise _HTTPError(400, 'invalid_schema_version')
    return data


def _submit(store, caller, data):
    allowed = {'prompt', 'select', 'input_tiers', 'exclude_family', 'idempotency_key', 'wait_s', 'timeout_s', 'deadline_s', 'resume_session_id', 'effort', 'writable_workspace', 'target_repo', 'target_branch', 'story_id', 'workspace_repo', 'workspace_ref', 'workspace_repos', 'workspace_patch'}
    if set(data) - allowed or not isinstance(data.get('prompt'), str):
        raise ValueError('invalid request')
    target_repo = data.get('target_repo')
    target_branch = data.get('target_branch')
    story_id = data.get('story_id')
    try:
        RouterStore._validate_call_binding(target_repo, target_branch, story_id)
    except ValueError as exc:
        raise _HTTPError(400, str(exc)) from None
    writable_workspace = data.get('writable_workspace', False)
    if type(writable_workspace) is not bool:
        raise ValueError('invalid writable_workspace')
    tiers = data.get('input_tiers', ['local_only'])
    if not isinstance(tiers, (list, tuple)) or any(not isinstance(t, str) or t not in PRIVACY_ORDER for t in tiers):
        raise ValueError('invalid tiers')
    if 'wait_s' in data or True:
        value = data.get('wait_s', 0.0)
        if isinstance(value, bool) or type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 60.0:
            raise ValueError('invalid timeout')
    for key in ('timeout_s', 'deadline_s'):
        if key in data:
            value = data[key]
            if isinstance(value, bool) or type(value) not in (int, float) or not math.isfinite(value) or not 1.0 <= value <= 14400.0:
                raise ValueError('invalid timeout')
    if 'timeout_s' in data and 'deadline_s' in data:
        raise ValueError('invalid timeout')
    if data.get('effort') is not None and not isinstance(data['effort'], str):
        raise ValueError('invalid field')
    for key in ('exclude_family', 'idempotency_key', 'resume_session_id'):
        if data.get(key) is not None and not isinstance(data[key], str):
            raise ValueError('invalid field')
    if data.get('select') is not None:
        if not isinstance(data['select'], dict):
            raise ValueError('invalid selector')
        for sel_value in data['select'].values():
            if isinstance(sel_value, (list, dict)):
                raise ValueError('invalid selector')
            if not isinstance(sel_value, (str, bool)):
                raise ValueError('invalid selector')
    selector = store.resolve_select(data.get('select'))
    if effective_privacy_tier(tiers, floor=store.privacy_floor) == 'local_only':
        matches = [lane for lane in store.lanes if all(getattr(lane, key) == value for key, value in (selector or {}).items()) and lane.family != data.get('exclude_family')]
        if matches and not any(lane.is_local for lane in matches):
            raise PermissionError('privacy restriction')
    body = dict(data)
    resume = body.pop('resume_session_id', None)
    body.pop('writable_workspace', None)
    ws_kwargs = {k: body.pop(k) for k in ('workspace_repo', 'workspace_ref', 'workspace_repos', 'workspace_patch') if k in body}
    for key in ('target_repo', 'target_branch', 'story_id'):
        body.pop(key, None)
    if 'deadline_s' in body:
        body['timeout_s'] = body.pop('deadline_s')
    return store.submit_call(
        caller, resume_session_id=resume, writable_workspace=writable_workspace,
        target_repo=target_repo, target_branch=target_branch, story_id=story_id,
        **ws_kwargs, **body,
    )


def create_server(store: RouterStore, tokens: dict[str, str], host: str = '127.0.0.1', port: int = 0, *, allow_non_loopback: bool = False, max_body_bytes: int = 2 * 1024 * 1024) -> ThreadingHTTPServer:
    if host not in ('127.0.0.1', 'localhost', '::1') and not (allow_non_loopback and bool(tokens)):
        raise ValueError('non_loopback_bind_refused')
    if type(max_body_bytes) is not int or max_body_bytes < 0:
        raise ValueError('invalid body limit')
    credentials = tuple((token.encode('utf-8'), caller) for token, caller in tokens.items())

    class Handler(BaseHTTPRequestHandler):
        timeout = 5.0

        def log_message(self, format, *args):
            pass

        def _caller(self):
            headers = self.headers.get_all('Authorization', [])
            if len(headers) != 1:
                raise _HTTPError(401, 'unauthorized')
            parts = headers[0].split()
            if len(parts) != 2 or parts[0].lower() != 'bearer':
                raise _HTTPError(401, 'unauthorized')
            candidate = parts[1].encode('utf-8')
            caller = None
            for token, identity in credentials:
                if hmac.compare_digest(candidate, token):
                    caller = identity
            if caller is None:
                raise _HTTPError(401, 'unauthorized')
            return caller

        def _route(self):
            parsed = urlsplit(self.path)
            path, method = parsed.path, self.command
            if method == 'GET' and path == '/health':
                return 200, {'ok': True, 'service': 'sov-agent-lite', 'version': __version__}
            caller = self._caller()
            if method == 'GET' and path == '/metrics':
                metrics_snapshot = dict(store.capacity_snapshot())
                metadata = {lane.key: lane for lane in store.lanes}
                lanes = metrics_snapshot.get('lanes', [])
                rows = lanes.items() if isinstance(lanes, Mapping) else (
                    (row.get('key', row.get('lane_key')), row) for row in lanes
                )
                enriched = []
                for key, row in rows:
                    lane = metadata.get(key)
                    entry = dict(row)
                    if lane is not None:
                        entry.update(client=lane.client, service=lane.service,
                                     model=lane.model, workers=lane.workers)
                    hold = row.get('hold')
                    held = hold.get('active', True) is not False if isinstance(hold, Mapping) else bool(hold)
                    entry.update(key=key, in_flight=row.get('running', 0),
                                 held=bool(row.get('held', row.get('hold_active', held))))
                    enriched.append(entry)
                metrics_snapshot['lanes'] = enriched
                payload = render_prometheus_metrics(metrics_snapshot).encode('utf-8')
                return 200, payload, METRICS_CONTENT_TYPE
            if method == 'GET' and path == '/v1/me':
                return 200, {'ok': True, 'caller': caller}
            if method == 'GET' and path == '/v1/capacity':
                return 200, store.capacity_snapshot()
            if method == 'GET' and path == '/v1/doctor':
                aliases = parse_qs(parsed.query).get('alias', [])
                return 200, run_doctor(store, aliases=aliases)
            if method == 'POST' and path == '/v1/probes/run':
                policy = getattr(store, 'caller_policies', {}).get(caller, {})
                if not isinstance(policy, Mapping):
                    raise PermissionError('probes_operator_only')
                roles = policy.get('roles')
                if not (
                    policy.get('role') == 'operator'
                    or (isinstance(roles, (list, tuple, set, frozenset)) and 'operator' in roles)
                    or policy.get('allow_probes') is True
                ):
                    raise PermissionError('probes_operator_only')
                data = _body(self, max_body_bytes, allow_empty=True)
                if data.keys() - {'lane_keys', 'timeout_s'}:
                    raise _HTTPError(400, 'invalid_probe_request')
                if 'lane_keys' in data:
                    lane_keys = data['lane_keys']
                    if not isinstance(lane_keys, (list, tuple)) or any(
                        not isinstance(key, str) or not key.strip() for key in lane_keys
                    ):
                        raise _HTTPError(400, 'invalid_probe_lane_keys')
                if 'timeout_s' in data:
                    timeout_s = data['timeout_s']
                    if (
                        isinstance(timeout_s, bool)
                        or not isinstance(timeout_s, (int, float))
                        or not 0 < timeout_s < float('inf')
                    ):
                        raise _HTTPError(400, 'invalid_probe_timeout')
                try:
                    return 200, store.run_probes(**data)
                except ValueError as exc:
                    error = str(exc)
                    if error in {'invalid_probe_lane_keys', 'invalid_probe_timeout', 'unknown_probe_lane'}:
                        raise _HTTPError(400, error) from None
                    raise
            if method == 'POST' and path == '/v1/calls':
                return _submit(store, caller, _body(self, max_body_bytes))
            if method == 'GET' and path.startswith('/v1/calls/') and path.endswith('/attestation'):
                cid = path[len('/v1/calls/'):-len('/attestation')]
                if not cid or '/' in cid:
                    raise _HTTPError(404, 'not_found')
                att = store.get_run_attestation(cid)
                return (200, att) if att is not None else (404, {'ok': False, 'error': 'not_found'})
            if path.startswith('/v1/calls/') and method in ('GET', 'DELETE'):
                cid = path[len('/v1/calls/'):]
                operation = store.get_run if method == 'GET' else store.cancel_run
                run = operation(cid, caller=caller)
                return (200, run) if run is not None else (404, {'ok': False, 'error': 'not_found'})
            raise _HTTPError(404, 'not_found')

        def _handle(self):
            self.close_connection = True
            self.connection.settimeout(5.0)
            content_type = 'application/json'
            try:
                if self.headers.get_all('Transfer-Encoding'):
                    raise _HTTPError(400, 'transfer_encoding_not_supported')
                lengths = self.headers.get_all('Content-Length', [])
                if lengths and (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()):
                    raise _HTTPError(400, 'invalid_content_length')
                if lengths and int(lengths[0]) > max_body_bytes:
                    raise _HTTPError(413, 'body_too_large')
                response = self._route()
                if len(response) == 3:
                    status, payload, content_type = response
                else:
                    status, result = response
                    payload = json.dumps(result).encode('utf-8')
            except Exception as exc:
                content_type = 'application/json'
                status, error = 500, 'internal_error'
                if isinstance(exc, _HTTPError):
                    status, error = exc.status, exc.error
                elif isinstance(exc, PermissionError):
                    status, error = 403, 'forbidden'
                elif isinstance(exc, LookupError):
                    status, error = 503, 'unavailable'
                elif isinstance(exc, ValueError):
                    status, error = 400, 'invalid_request'
                elif isinstance(exc, RuntimeError) and str(exc) == 'idempotency_conflict':
                    status, error = 409, 'idempotency_conflict'
                elif isinstance(exc, RuntimeError) and str(exc) == 'no_capacity_or_budget':
                    status, error = 503, 'unavailable'
                payload = json.dumps({'ok': False, 'error': error}).encode('utf-8')
            try:
                self.send_response(status)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(payload)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                pass

        do_GET = do_POST = do_DELETE = _handle

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ':' in host else socket.AF_INET
        daemon_threads = True

    return Server((host, port), Handler)


make_server = build_server = create_server
