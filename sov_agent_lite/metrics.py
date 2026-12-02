import math
from collections.abc import Mapping


CONTENT_TYPE = 'text/plain; version=0.0.4'


def _label(value):
    if not isinstance(value, str):
        value = ''
    return (
        value.replace('\\', '\\\\')
        .replace('"', '\\"')
        .replace('\n', '\\n')
        .replace('\r', '\\n')
    )


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return '0'
    if isinstance(value, float) and not math.isfinite(value):
        return '0'
    if value < 0:
        return '0'
    return str(value)


def _rows(snapshot):
    lanes = snapshot.get('lanes', [])
    if isinstance(lanes, Mapping):
        return [(key, row) for key, row in lanes.items() if isinstance(row, Mapping)]
    if isinstance(lanes, (list, tuple)):
        return [
            (row.get('key', row.get('lane_key')), row)
            for row in lanes if isinstance(row, Mapping)
        ]
    return []


def _probe(probes, key, row):
    identity = tuple(row.get(name, '') for name in ('client', 'service', 'model'))
    for candidate in (key, identity):
        try:
            result = probes.get(candidate)
        except TypeError:
            continue
        if isinstance(result, Mapping):
            return result
        if isinstance(result, bool):
            return {'ok': result}
    return {}


def _held(row):
    if 'held' in row:
        return bool(row['held'])
    if 'hold_active' in row:
        return bool(row['hold_active'])
    hold = row.get('hold')
    if isinstance(hold, Mapping):
        return hold.get('active', True) is not False
    return bool(hold)


def render_prometheus_metrics(snapshot: dict, *, probe_results: dict | None = None) -> str:
    probes = probe_results if isinstance(probe_results, Mapping) else {}
    rows = _rows(snapshot)
    samples = {
        'sov_agent_lane_up': [],
        'sov_agent_lane_in_flight': [],
        'sov_agent_lane_workers': [],
    }
    held_count = 0
    for key, row in rows:
        labels = ','.join(
            f'{name}="{_label(row.get(name, ""))}"'
            for name in ('client', 'service', 'model')
        )
        held = _held(row)
        held_count += int(held)
        probe = _probe(probes, key, row)
        healthy = row.get('healthy', True) is True
        if probe and not probe.get('skipped', False):
            healthy = healthy and probe.get('healthy', probe.get('ok', False)) is True
        samples['sov_agent_lane_up'].append((labels, str(int(not held and healthy))))
        samples['sov_agent_lane_in_flight'].append((labels, _number(row.get('in_flight', 0))))
        samples['sov_agent_lane_workers'].append((labels, _number(row.get('workers', 0))))
    lines = []
    for name, values in samples.items():
        lines.append(f'# TYPE {name} gauge')
        for labels, value in sorted(values):
            lines.append(f'{name}{{{labels}}} {value}')
    name = 'sov_agent_holds_active'
    lines.extend((
        f'# TYPE {name} gauge',
        f'{name} {_number(snapshot.get("holds_active", held_count))}',
    ))
    budget = snapshot.get('budget', {})
    if not isinstance(budget, Mapping):
        budget = {}
    for field in ('spent_micros', 'reserved_micros', 'cap_micros'):
        name = f'sov_agent_budget_{field}'
        value = snapshot.get(f'budget_{field}', budget.get(field, 0))
        lines.extend((f'# TYPE {name} gauge', f'{name} {_number(value)}'))
    return '\n'.join(lines) + '\n'
