import math
import re
import time
from collections.abc import Mapping


KNOWN_ANSWER_TOKEN = 'PROBE_OK'
KNOWN_ANSWER_PROMPT = 'Reply with exact token PROBE_OK'
_TOKEN = re.compile(r'(?<!\w)PROBE_OK(?!\w)')
_HOLD_TTLS = {
    'auth_expired': 3600,
    'quota_exhausted': 900,
    'transient': 60,
}


def _field(value, name, default=None):
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def classify_failure(failure):
    status = _field(failure, 'status_code', _field(failure, 'status'))
    if status is None:
        status = _field(_field(failure, 'response'), 'status_code')
    text = str(failure).casefold()
    if status in (401, 403, '401', '403') or any(term in text for term in (
        'auth_expired', 'unauthorized', 'invalid api key', 'invalid_api_key',
        'token expired', 'expired token', 'authentication',
    )):
        return 'auth_expired'
    if status in (402, '402') or any(term in text for term in (
        'quota_exhausted', 'insufficient_quota', 'quota exceeded',
        'quota exhausted', 'insufficient credits', 'credit balance',
        'billing limit',
    )):
        return 'quota_exhausted'
    return 'transient'


def _metered(lane):
    return (
        bool(_field(lane, 'metered', False))
        or bool(_field(lane, 'is_metered', False))
        or _field(lane, 'cost_mode') == 'metered'
        or _field(lane, 'service') == 'openrouter'
        or _field(lane, 'provider') == 'openrouter'
    )


def _answer(result):
    if isinstance(result, str):
        return result
    if _field(result, 'ok', True) is False:
        return ''
    for name in ('answer', 'text', 'output', 'content'):
        value = _field(result, name)
        if isinstance(value, str):
            return value
    return ''


def probe_lane(lane, executor, *, timeout_s=15.0, allow_metered=False):
    if _metered(lane) and allow_metered is not True:
        return {'ok': False, 'skipped': True, 'reason': 'metered_probe_refused'}
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
    ):
        raise ValueError('invalid_probe_timeout')
    try:
        result = executor(lane, KNOWN_ANSWER_PROMPT, timeout_s)
    except Exception as failure:
        return {'ok': False, 'reason': classify_failure(failure)}
    if _TOKEN.search(_answer(result)):
        return {'ok': True}
    return {'ok': False, 'reason': classify_failure(result)}


def _row_hold(row):
    hold = _field(row, 'hold')
    if isinstance(hold, Mapping):
        return hold
    return row if _field(row, 'held', False) else None


def _lane_hold(snapshot, key):
    holds = snapshot.get('holds', {})
    if isinstance(holds, Mapping):
        hold = holds.get(key)
        if isinstance(hold, Mapping):
            return hold
    lanes = snapshot.get('lanes', [])
    if isinstance(lanes, Mapping):
        return _row_hold(lanes.get(key, {}))
    for row in lanes:
        if _field(row, 'key', _field(row, 'lane_key')) == key:
            return _row_hold(row)
    return None


def _expires_at(hold):
    if hold is None:
        return None
    value = _field(hold, 'expires_at', _field(hold, 'hold_until'))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if math.isfinite(value):
            return value
    return None


def reconcile_lane_health(store, lane, executor, *, now=None, allow_metered=False):
    result = probe_lane(lane, executor, allow_metered=allow_metered)
    if result.get('skipped'):
        return {
            'healthy': False,
            'action': 'skipped',
            'reason': result['reason'],
        }
    timestamp = time.time() if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(timestamp)
    ):
        raise ValueError('invalid_probe_time')
    raw_key = _field(lane, 'key')
    key = raw_key() if callable(raw_key) else raw_key
    hold = _lane_hold(store.capacity_snapshot(), key)
    expires = _expires_at(hold)
    if result['ok']:
        was_held = hold is not None
        cleared = store.clear_expired_holds(timestamp)
        still_held = _lane_hold(store.capacity_snapshot(), key) is not None
        if (
            (isinstance(cleared, int) and cleared > 0)
            or (expires is not None and expires <= timestamp)
            or (was_held and not still_held)
        ):
            return {'healthy': True, 'action': 'recovered'}
        if still_held or (was_held and expires is not None and expires > timestamp):
            return {'healthy': True, 'action': 'hold_retained'}
        return {'healthy': True, 'action': 'healthy'}
    kind = result['reason']
    ttl_s = _HOLD_TTLS[kind]
    if expires is not None:
        ttl_s = max(ttl_s, math.ceil(expires - timestamp))
    store.set_hold(key, kind, ttl_s)
    return {'healthy': False, 'action': 'held', 'reason': kind}
