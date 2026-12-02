import errno
import http.client
import json
import os
import shlex
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.doctor import main, run_doctor
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import build_server, create_server, make_server

_MASK = "[" + "REDACTED" + "]"


class DoctorDecimalTests(unittest.TestCase):
    def test_postgresql_decimal_report_is_json_serializable(self):
        # No database connection: reproduce PostgreSQL aggregate result types.
        for mapping in (False, True):
            for value in (Decimal('9007199254740993'), Decimal('0'), None):
                with self.subTest(mapping=mapping, value=value):
                    db = MagicMock()
                    db.is_pg = True
                    budget = (Decimal('9999999999999999'), Decimal('2'), value)
                    rows = [
                        dict(zip(('cap_micros', 'spent_micros', 'reserved_micros'), budget)) if mapping else budget,
                        {'total': value} if mapping else (value,),
                        None,
                        {'n': Decimal('0')} if mapping else (Decimal('0'),),
                    ]
                    cursors = []
                    for row in rows:
                        cursor = MagicMock()
                        cursor.fetchone.return_value = row
                        cursor.__iter__.return_value = iter(())
                        cursors.append(cursor)
                    db.execute.side_effect = cursors
                    store = SimpleNamespace(db=db, lock=threading.RLock(), lanes=[])
                    report = run_doctor(store)
                    self.assertTrue(report['ok'])
                    for key in ('reserved_micros', 'expected_micros'):
                        self.assertIs(type(report['ledger'][key]), int)
                        self.assertEqual(report['ledger'][key], int(value or 0))
                    self.assertIs(type(report['expired_holds']), int)
                    self.assertEqual(json.loads(json.dumps(report)), report)


class RouterServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'router.db'
        self.release, self.started = threading.Event(), threading.Event()
        self.seen = []
        self.secret = 'ghp_' + 'A' * 20
        self.hostname = 'host.example' + '.ts.' + 'net'
        self.ip = '.'.join(str(part) for part in (192, 168, 1, 23))
        self.local = LaneSpec('local', 'test', 'small', 'local', is_local=True, endpoint_url="http://127.0.0.1:11434", workers=4, binary=sys.executable)
        self.remote = LaneSpec('remote', 'test', 'large', 'remote', workers=4, binary=sys.executable,
                               cost_per_call_micros=5)
        self.store = RouterStore(self.path, [self.local, self.remote], aliases={'sol': {'client': 'remote'}},
                                 executor=self.execute, budget_cap_micros=100)
        self.addCleanup(self.store.close)
        self.addCleanup(self.release.set)
        self.server = create_server(self.store, {'token-a': 'A', 'token-b': 'B'}, max_body_bytes=4096)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)

    def stop_server(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def execute(self, lane, prompt):
        self.seen.append(prompt)
        if prompt == 'slow':
            self.started.set()
            self.release.wait(10)
        sensitive_output = ' '.join((self.secret, self.hostname, self.ip))
        return {'ok': True, 'answer': sensitive_output, 'error': sensitive_output}

    def request(self, method, path, body=None, token='token-a', headers=None):
        connection = http.client.HTTPConnection(*self.server.server_address[:2], timeout=3)
        request_headers = {'Authorization': 'Bearer ' + token}
        request_headers.update(headers or {})
        payload = json.dumps(body) if body is not None else None
        try:
            connection.request(method, path, body=payload, headers=request_headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def call(self, prompt='hello', **kwargs):
        return self.request('POST', '/v1/calls', {'prompt': prompt, 'wait_s': 1, **kwargs})

    def test_nonblocking_capacity_doctor_and_parallel_call(self):
        status, slow = self.call('slow', wait_s=0)
        self.assertEqual(status, 202)
        self.assertTrue(self.started.wait(1))
        for path in ('/v1/capacity', '/v1/doctor?alias=sol'):
            started = time.monotonic()
            self.assertEqual(self.request('GET', path)[0], 200)
            self.assertLess(time.monotonic() - started, 1)
            self.assertFalse(self.release.is_set())
        status, fast = self.call()
        self.assertEqual((status, fast['state']), (200, 'done'))
        self.assertEqual(self.store.get_run(slow['id'], caller='A')['state'], 'running')

    def test_idempotency_and_conflict(self):
        first = self.call(idempotency_key='same')[1]
        second = self.call(idempotency_key='same')[1]
        self.assertEqual(first['id'], second['id'])
        self.assertEqual(self.seen, ['hello'])
        self.assertEqual(self.call('different', idempotency_key='same')[0], 409)
        self.assertEqual(self.seen, ['hello'])
        status, other = self.request('POST', '/v1/calls',
                                     {'prompt': 'hello', 'idempotency_key': 'same', 'wait_s': 1}, token='token-b')
        self.assertEqual(status, 200)
        self.assertNotEqual(first['id'], other['id'])

    def test_caller_isolation(self):
        run = self.call()[1]
        path = '/v1/calls/' + run['id']
        for method in ('GET', 'DELETE'):
            self.assertEqual(self.request(method, path, token='token-b')[0], 404)
        self.assertEqual(self.request('GET', path)[0], 200)
        status, capacity = self.request('GET', '/v1/capacity', token='token-b')
        self.assertEqual(status, 200)
        self.assertNotIn(run['id'], json.dumps(capacity))

    def test_privacy_and_persisted_redaction(self):
        self.assertEqual(self.call(select={'alias': 'sol'}, input_tiers=['local_only'])[0], 403)
        self.assertEqual(self.seen, [])
        for sensitive in (self.secret, self.hostname, self.ip):
            with self.subTest(sensitive_kind=(sensitive == self.secret, sensitive == self.hostname)):
                with self.assertRaises(PermissionError):
                    self.store.submit_call('A', sensitive, select={'alias': 'sol'},
                                           input_tiers=['external_redacted'], wait_s=1)
                status, _ = self.call(sensitive, select={'alias': 'sol'},
                                      input_tiers=['external_redacted'])
                self.assertEqual(status, 403)
                self.assertEqual(self.seen, [])
        prompt = ' '.join((self.secret, self.hostname, self.ip))
        self.assertTrue(self.local.is_local)
        status, run = self.call(prompt, select={'client': 'local'}, input_tiers=['local_only'])
        self.assertEqual((status, run['state']), (200, 'done'))
        self.assertEqual(self.seen, [prompt])
        with self.store.lock:
            row = self.store.db.execute('SELECT answer, error FROM runs WHERE id=?', (run['id'],)).fetchone()
        returned = self.store.get_run(run['id'], caller='A')
        for text in (*row, run['answer'], run['error'], returned['answer'], returned['error']):
            for sensitive in (self.secret, self.hostname, self.ip):
                self.assertNotIn(sensitive, text)
            self.assertIn(_MASK, text)

    def test_output_truncation_fails_closed(self):
        result = run_subprocess_adapter(
            [sys.executable, '-c', 'import sys; sys.stdout.write("x" * 4096); sys.stdout.flush()'],
            '', timeout_s=5.0, on_spawn=None, max_stdout_bytes=64,
        )
        self.assertIs(result['ok'], False)
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(result['error'], 'output_truncated')

    def test_doctor_observational_and_fix(self):
        run = self.call()[1]
        with self.store.lock:
            self.store.db.execute("UPDATE runs SET state='running', lease_until=0, child_pid=-1 WHERE id=?", (run['id'],))
        self.store.set_hold(self.remote.key, 'expired', -1)
        with self.store.lock:
            before = self.store.db.total_changes
        with patch.object(self.store, 'submit_call', side_effect=AssertionError('unexpected probe')):
            report = run_doctor(self.store, aliases=['sol', 'missing'])
        self.assertEqual(report['aliases'], {'sol': 'CONFIGURED', 'missing': 'UNKNOWN'})
        self.assertEqual(report['stale_runs'], [run['id']])
        self.assertEqual(report['expired_holds'], 1)
        self.assertEqual(self.store.db.total_changes, before)
        fixed = run_doctor(self.store, fix=True)
        backup = Path(fixed['fixes_applied'][0]['path'])
        self.assertTrue(backup.is_file())
        self.assertEqual(backup.stat().st_mode & 0o077, 0)
        connection = sqlite3.connect(backup)
        try:
            self.assertEqual(connection.execute('SELECT state FROM runs').fetchone()[0], 'running')
        finally:
            connection.close()
        self.assertEqual(self.store.get_run(run['id'], caller='A')['state'], 'in_doubt')
        self.assertEqual(run_doctor(self.store)['expired_holds'], 0)

    def test_doctor_ledger_permissions_and_spend_cap(self):
        os.chmod(self.path, 0o644)
        with self.store.lock:
            self.store.db.execute('UPDATE budget SET reserved_micros=7')
        report = run_doctor(self.store, probe_lane='sol', spend_cap_micros=4)
        self.assertFalse(report['ledger']['ok'])
        self.assertIn('database_world_readable', report['warnings'])
        self.assertEqual(report['error'], 'spend_cap_exceeded')
        self.assertEqual(self.seen, [])
        with self.store.lock:
            self.store.db.execute('UPDATE budget SET reserved_micros=0')
        report = run_doctor(self.store, probe_lane='sol', spend_cap_micros=5)
        self.assertTrue(report['probe_ok'])
        self.assertEqual(report['state'], 'done')
        self.assertGreaterEqual(report['latency_s'], 0)
        self.assertEqual(len(self.seen), 1)
        self.assertTrue(run_doctor(self.store)['ledger']['ok'])

    def test_http_hardening_and_auth(self):
        self.assertEqual(self.call(schema_version=True)[0], 400)
        self.assertEqual(self.call(schema_version=1.0)[0], 400)
        self.assertEqual(self.request('POST', '/v1/calls', headers={'Content-Length': '4097'})[0], 413)
        self.assertEqual(self.request('POST', '/v1/calls', headers={'Transfer-Encoding': 'chunked'})[0], 400)
        self.assertEqual(self.request('GET', '/v1/me', token='wrong')[0], 401)
        self.assertEqual(self.request('GET', '/v1/me')[1]['caller'], 'A')
        self.assertEqual(self.request('GET', '/health', token='wrong')[1]['service'], 'sov-agent-lite')
        for options in ({}, {'allow_non_loopback': True}):
            with self.assertRaises(ValueError):
                create_server(self.store, {}, host='0.0.0.0', **options)
        with self.assertRaises(ValueError):
            create_server(self.store, {'token': 'caller'}, host='0.0.0.0')
        self.assertIs(make_server, create_server)
        self.assertIs(build_server, create_server)

    def test_sanitized_errors_and_mappings(self):
        for exception, status in ((PermissionError(self.secret), 403), (LookupError(self.secret), 503),
                                  (ValueError(self.secret), 400), (Exception(self.secret), 500)):
            with patch.object(self.store, 'submit_call', side_effect=exception):
                actual, result = self.call()
            self.assertEqual(actual, status)
            self.assertNotIn(self.secret, json.dumps(result))
        with patch.object(self.store, 'capacity_snapshot', side_effect=Exception(self.hostname)):
            self.assertEqual(self.request('GET', '/v1/capacity'),
                             (500, {'ok': False, 'error': 'internal_error'}))

    def test_local_endpoint_validation(self):
        with self.assertRaises(PermissionError):
            LaneSpec('bad', 'test', 'model', 'local', is_local=True, endpoint_url='http://example.com')

    def test_cli_read_only_and_readiness(self):
        with patch('builtins.print') as output:
            self.assertEqual(main(['--db', str(self.path), '--json']), 0)
        self.assertEqual(json.loads(output.call_args.args[0])['database']['quick_check'], ['ok'])
        with patch('sov_agent_lite.doctor.shutil.which', return_value=None):
            self.assertEqual(run_doctor(self.store)['lanes'][self.remote.key], 'UNAVAILABLE')
        with patch.object(self.store, 'submit_call') as submit:
            self.request('GET', '/v1/doctor?fix=true&probe_lane=sol&alias=sol')
            submit.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('python3'), 'requires Linux and python3')
    def test_real_timeout_kills_process_group(self):
        pidfile = Path(self.temp.name) / 'pids.json'
        script = '\n'.join([
            'import json, os, subprocess, sys, time',
            'child = subprocess.Popen(["sleep", "60"])',
            'with open(sys.argv[1], "w") as stream:',
            '    json.dump([os.getpid(), child.pid], stream)',
            'time.sleep(60)',
        ])
        # Local Python subprocess without an HTTP endpoint; P1 #9 forbids is_local=True without a verified loopback endpoint_url.
        lane = LaneSpec('process', 'test', 'model', 'local', is_local=False,
                        binary=shlex.join(['python3', '-c', script, str(pidfile)]))
        store = RouterStore(Path(self.temp.name) / 'process.db', [lane])
        self.addCleanup(store.close)
        status, run = store.submit_call('A', '', timeout_s=2, wait_s=6, input_tiers=['external_ok'])
        self.assertEqual((status, run['state'], run['error']), (200, 'in_doubt', 'timeout'))
        parent, child = json.loads(pidfile.read_text())
        self.assertEqual(parent, run['child_pgid'])
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and any(self.process_running(pid) for pid in (parent, child)):
            time.sleep(0.02)
        self.assertFalse(self.process_running(parent))
        self.assertFalse(self.process_running(child))
        self.assertTrue(run_doctor(store)['ledger']['ok'])

    @staticmethod
    def process_running(pid):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            return state not in ("Z", "X")
        except FileNotFoundError as exc:
            assert exc.errno == errno.ENOENT
            return False


if __name__ == '__main__':
    unittest.main()
