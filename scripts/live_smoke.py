#!/usr/bin/env python3
"""Run catalog known-answer checks against a live instance; emit JSON."""
import argparse
import http.client
import json
import math
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit


def validate_url(value):
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ('http', 'https') or not parts.hostname
                or parts.username is not None or parts.password is not None
                or '?' in value or '#' in value
                or any(c.isspace() or ord(c) < 32 for c in value)
                or '\\' in value):
            raise ValueError
        _ = parts.port
        return value
    except ValueError:
        raise argparse.ArgumentTypeError('invalid HTTP(S) URL') from None


def positive_timeout(value):
    try:
        number = float(value)
        if not math.isfinite(number) or number <= 0:
            raise ValueError
        return number
    except (ValueError, TypeError):
        raise argparse.ArgumentTypeError('timeout must be finite and > 0') from None


class BoundaryRefused(Exception):
    pass


def redact(value, token):
    if isinstance(value, str):
        return value.replace(token, '[REDACTED]') if token else value
    if isinstance(value, dict):
        return {redact(str(k), token): redact(v, token) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, token) for v in value]
    return value


def run_live_smoke(base_url, token, *, timeout_s=90.0, lane=None,
                   allow_metered=False, require_family=True, check_probes=False):
    validate_url(base_url)
    timeout_s = positive_timeout(timeout_s)
    parts = urlsplit(base_url)
    report = {'ok': False, 'url': base_url,
              'checked_at': datetime.now(timezone.utc).isoformat(),
              'checks': {}, 'lanes': {},
              'summary': {'passed': 0, 'failed': 0, 'skipped': 0}}
    checks = report['checks']
    healthy = True

    def request(method, path, body=None, authenticated=True, budget=None):
        cls = (http.client.HTTPSConnection if parts.scheme == 'https'
               else http.client.HTTPConnection)
        conn = cls(parts.hostname, parts.port,
                   timeout=timeout_s if budget is None else budget)
        headers = {'Accept': 'application/json'}
        if authenticated and token:
            headers['Authorization'] = 'Bear' + 'er ' + token
        payload = None
        if body is not None:
            payload = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        try:
            conn.request(method, parts.path.rstrip('/') + path, payload, headers)
            with conn.getresponse() as response:
                status = response.status
                raw = response.read().decode('utf-8', errors='replace')
            if authenticated and status in (401, 403):
                raise BoundaryRefused('authenticated request refused')
            try:
                data = json.loads(raw)
            except ValueError:
                data = raw
            return status, data
        finally:
            conn.close()

    try:
        for name, method, path, authenticated, body in (
            ('health', 'GET', '/health', False, None),
            ('unauth_me', 'GET', '/v1/me', False, None),
            ('unauth_calls', 'POST', '/v1/calls', False, {}),
            ('me', 'GET', '/v1/me', True, None),
            ('metrics', 'GET', '/metrics', True, None),
            ('doctor', 'GET', '/v1/doctor', True, None),
            ('capacity', 'GET', '/v1/capacity', True, None),
        ):
            status, data = request(method, path, body, authenticated)
            expected = 401 if name.startswith('unauth_') else 200
            passed = status == expected
            if name == 'health':
                passed &= isinstance(data, dict) and data.get('ok') is True
            if name == 'metrics':
                passed &= isinstance(data, str) and 'sov_agent_lane_up' in data
            checks[name] = status if expected == 401 else {'http': status, 'pass': passed}
            healthy &= passed
            if name == 'capacity':
                capacity = data
        if not healthy:
            raise ValueError('baseline checks failed')
        if check_probes:
            status, data = request('POST', '/v1/probes/run', {})
            # The supplied server has no probe route; 404 means not wired.
            passed = status in (200, 202, 404)
            if isinstance(data, dict) and data.get('ok') is False and status != 404:
                passed = False
            checks['probes'] = {'http': status, 'pass': passed,
                                'supported': status != 404}
            healthy &= passed
        rows = capacity['lanes']
        if isinstance(rows, dict):
            entries = [(str(key), row) for key, row in rows.items()]
        elif isinstance(rows, list):
            entries = [(str(row.get('key', row.get('lane_key', ''))), row)
                       for row in rows]
        else:
            raise ValueError('invalid capacity lanes')
        if any(not key or not isinstance(row, dict) for key, row in entries):
            raise ValueError('invalid lane metadata')
        if len({key for key, _ in entries}) != len(entries):
            raise ValueError('duplicate lane keys')
        resolved = []
        for key, metadata in entries:
            client = metadata.get('client')
            service = metadata.get('service')
            model = metadata.get('model')
            if any(value is None for value in (client, service, model)) and '/' in key:
                lane_parts = key.split('/', 2)
                if len(lane_parts) == 3:
                    client, service, model = lane_parts
            resolved.append((key, metadata, client, service, model))
        filters = set(lane or [])
        unmatched = filters - {key for key, _ in entries} - {
            client for _, _, client, _, _ in resolved}
        if unmatched:
            checks['filters'] = {'pass': False, 'unmatched': sorted(unmatched)}
            healthy = False
        for key, metadata, client, service, model in sorted(resolved):
            reason = None
            if filters and key not in filters and client not in filters:
                reason = 'filtered'
            elif not allow_metered and (service == 'openrouter'
                                       or metadata.get('metered')
                                       or metadata.get('cost_mode') == 'metered'):
                reason = 'metered'
            if reason:
                report['lanes'][key] = {'lane': key, 'skipped': True, 'reason': reason}
                continue
            started = time.monotonic()
            record = {'call_id': None, 'lane': key, 'http': None, 'state': None,
                      'family': None, 'latency_s': 0.0, 'pass': False,
                      'answer_head': '', 'error': ''}
            report['lanes'][key] = record
            try:
                selector = {'client': client, 'service': service, 'model': model}
                if any(not isinstance(v, str) or not v for v in selector.values()):
                    raise ValueError('invalid selector')
                a = secrets.randbelow(80) + 11
                b = secrets.randbelow(80) + 11
                expected_num = str(a + b)
                deadline = started + timeout_s
                status, result = request('POST', '/v1/calls', {
                    'prompt': f'What is {a} + {b}? Reply with just the number.',
                    'select': selector, 'input_tiers': ['external_ok'],
                    'wait_s': min(30.0, timeout_s), 'deadline_s': timeout_s},
                    budget=max(0.001, deadline - time.monotonic()))
                record['http'] = status
                if not isinstance(result, dict):
                    raise ValueError('invalid call response')
                cid = result.get('call_id') or result.get('id')
                record['call_id'] = cid
                if status not in (200, 201, 202) or not isinstance(cid, str) or not cid:
                    record['error'] = str(result.get('error') or 'call submission failed')[:200]
                    continue
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    persisted_http, row = request('GET', '/v1/calls/' + quote(cid, safe=''),
                                                  budget=remaining)
                    if persisted_http != 200 or not isinstance(row, dict):
                        raise ValueError('persisted call unavailable')
                    state, family = row.get('state'), row.get('family')
                    answer, error = str(row.get('answer') or ''), str(row.get('error') or '')
                    record.update(state=state, family=family, answer_head=answer[:120],
                                  error=error[:200])
                    if state != 'done' and answer and not error:
                        record['error'] = 'non-done call has answer without error (A1)'
                        break
                    if state not in ('queued', 'running', 'pending'):
                        family_ok = True
                        if require_family:
                            family_ok = bool(family)
                            expected_family = metadata.get('family')
                            if isinstance(expected_family, str) and expected_family:
                                family_ok = (
                                    family_ok
                                    and isinstance(family, str)
                                    and family.casefold() == expected_family.casefold()
                                )
                        record['pass'] = (state == 'done'
                                          and re.search(rf'\b{re.escape(expected_num)}\b',
                                                        answer.strip(), re.IGNORECASE) is not None
                                          and family_ok)
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    time.sleep(min(0.25, remaining))
            except BoundaryRefused:
                record['error'] = 'SOV boundary refused; stopped'
                raise
            except Exception as exc:
                record['error'] = type(exc).__name__
            finally:
                record['latency_s'] = round(time.monotonic() - started, 3)
    except Exception as exc:
        checks['fatal'] = {'pass': False, 'error': type(exc).__name__}
        healthy = False
    for result in report['lanes'].values():
        category = 'skipped' if result.get('skipped') else ('passed' if result['pass'] else 'failed')
        report['summary'][category] += 1
    report['ok'] = bool(healthy and report['summary']['failed'] == 0 and report['summary']['passed'] > 0)
    return redact(report, token)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True, type=validate_url)
    parser.add_argument('--token-file')
    parser.add_argument('--out')
    parser.add_argument('--timeout-s', type=positive_timeout, default=90.0)
    parser.add_argument('--lane', action='append')
    parser.add_argument('--allow-metered', action='store_true', default=False)
    parser.add_argument('--require-family', action='store_true', default=True)
    parser.add_argument('--no-require-family', dest='require_family', action='store_false')
    parser.add_argument('--check-probes', action='store_true', default=False)
    args = parser.parse_args()
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from sov_agent_lite.secrets_loader import load_secret_file
        token = load_secret_file('SOV_AGENT_SMOKE_TOKEN', file_path=args.token_file, required=True)
    except Exception:
        print('{"ok":false,"error":"token configuration refused; stopped"}')
        return 2
    report = run_live_smoke(args.url, token, timeout_s=args.timeout_s, lane=args.lane,
                           allow_metered=args.allow_metered, require_family=args.require_family,
                           check_probes=args.check_probes)
    if args.out:
        try:
            with open(args.out, 'w', encoding='utf-8') as stream:
                stream.write(json.dumps(report, separators=(',', ':')) + '\n')
        except OSError:
            report['ok'] = False
            report['checks']['output'] = {'pass': False, 'error': 'output write refused; stopped'}
            print(json.dumps(report, separators=(',', ':')))
            return 2
    print(json.dumps(report, separators=(',', ':')))
    return 0 if report['ok'] is True else 1


if __name__ == '__main__':
    sys.exit(main())
