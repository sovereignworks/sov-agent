"""Attack tests for scripts/live_smoke.py against a real cli serve."""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / 'scripts' / 'live_smoke.py'
SECRET = '[REDACTED]'
OK_STUB = (
    "import re, sys\n"
    "text = sys.stdin.read() + ' ' + ' '.join(sys.argv[1:])\n"
    "m = re.search(r'(\\d+)\\s*\\+\\s*(\\d+)', text)\n"
    "sys.stdout.write(str(int(m.group(1)) + int(m.group(2))) if m else 'NO-SUM')\n"
)
FAIL_STUB = "import sys\nsys.stdout.write('WRONG-ANSWER')\nsys.exit(1)\n"


def _free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _wait_ready(proc, port):
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        result = sock.connect_ex(('127.0.0.1', port))
        sock.close()
        if result == 0:
            return True
        time.sleep(0.1)
    return False


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            stream.close()


def _start_server(lane_specs):
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)
    server_tokens = base / 'server_tokens.json'
    server_tokens.write_text(json.dumps({SECRET: 'smoke'}), encoding='utf-8')
    os.chmod(server_tokens, 0o400)
    smoke_token = base / 'smoke_token.txt'
    smoke_token.write_text(SECRET + '\n', encoding='utf-8')
    os.chmod(smoke_token, 0o400)
    stubs = {}
    for name, body in (('ok', OK_STUB), ('fail', FAIL_STUB)):
        path = base / ('stub_' + name + '.py')
        path.write_text(body, encoding='utf-8')
        stubs[name] = str(path)
    lanes = []
    for spec in lane_specs:
        lanes.append({
            'client': spec['client'],
            'service': spec['service'],
            'model': spec['model'],
            'family': spec.get('family', 'test'),
            'workers': 1,
            'cost_mode': 'metered' if spec.get('metered') else 'subscription',
            'binary': sys.executable + ' ' + stubs[spec['stub']],
        })
    config = base / 'config.json'
    config.write_text(json.dumps({'lanes': lanes}), encoding='utf-8')
    port = _free_port()
    cmd = [sys.executable, '-m', 'sov_agent_lite.cli', 'serve', '--host', '127.0.0.1', '--port', str(port), '--db', str(base / 'calls.db'), '--config', str(config), '--tokens-file', str(server_tokens)]
    env = dict(os.environ)
    env.pop('SOV_AGENT_SMOKE_TOKEN', None)
    proc = subprocess.Popen(cmd, cwd=str(ROOT), env=env,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    ready = _wait_ready(proc, port)
    server = {'proc': proc, 'tmp': tmp, 'token': smoke_token, 'port': port,
              'url': 'http://127.0.0.1:' + str(port), 'ready': ready}
    return server


class LiveSmokeScriptAttackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _start_server([
            {'key': 'cli-ok', 'stub': 'ok', 'client': 'cli',
             'service': 'cli', 'model': 'stub-ok'},
            {'key': 'metered-ok', 'stub': 'ok', 'client': 'openrouter',
             'service': 'openrouter', 'model': 'stub-metered',
             'metered': True},
        ])

    @classmethod
    def tearDownClass(cls):
        _stop(cls.server['proc'])
        cls.server['tmp'].cleanup()

    def _out(self):
        handle = tempfile.NamedTemporaryFile(
            mode='w', suffix='.json', delete=False, encoding='utf-8')
        handle.close()
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def _run_smoke(self, url, token, out, extra):
        self.assertTrue(SMOKE.is_file(), f"missing live smoke script: {SMOKE}")
        cmd = [sys.executable, str(SMOKE), '--url', url, '--token-file',
               str(token), '--out', str(out), '--timeout-s', '30'] + list(extra)
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT)
        env.pop('SOV_AGENT_SMOKE_TOKEN', None)
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
        self.assertTrue(Path(out).is_file() and Path(out).stat().st_size > 0, f"smoke script did not write report: {run.stderr}")
        report = json.loads(Path(out).read_text(encoding='utf-8'))
        return run, report

    def _start_null_family_stub(self, answer_transform=str, *, family=None,
                                expected_family=None, empty_lanes=False,
                                metered=False):
        saved = {'marker': 'NO-SUM', 'prompt': ''}
        self.null_family_stub = saved
        lanes = {} if empty_lanes else {
            'cli/cli/stub-ok': {
                'client': 'cli', 'service': 'cli', 'model': 'stub-ok',
                'family': expected_family,
                'cost_mode': 'metered' if metered else 'subscription',
                'workers': 1,
            }
        }

        class _NullFamilyHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _authed(self):
                return self.headers.get("Authorization") == ("Bear" + "er " + SECRET)

            def _send_json(self, code, payload):
                body = json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_text(self, code, text):
                body = text.encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'text/plain; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == '/health':
                    self._send_json(200, {"ok": True})
                    return
                if not self._authed():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                if self.path == '/v1/me':
                    self._send_json(200, {"caller": "smoke"})
                elif self.path == '/v1/calls/c-null-fam':
                    self._send_json(200, {"id": "c-null-fam", "state": "done", "answer": saved['marker'], "family": family})
                elif self.path == '/metrics':
                    self._send_text(200, "sov_agent_lane_up 1\n")
                elif self.path == '/v1/doctor':
                    self._send_json(200, {"ok": True})
                elif self.path == '/v1/capacity':
                    self._send_json(200, {"lanes": lanes})
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self):
                if self.path != '/v1/calls':
                    self._send_json(404, {"error": "not found"})
                    return
                if not self._authed():
                    self._send_json(401, {"error": "unauthorized"})
                    return
                length = int(self.headers.get('Content-Length') or 0)
                raw = self.rfile.read(length) if length > 0 else b''
                prompt = json.loads(raw.decode('utf-8'))['prompt']
                saved['prompt'] = prompt
                match = re.search(r'(\d+)\s*\+\s*(\d+)', prompt)
                marker = (answer_transform(int(match.group(1)) + int(match.group(2)))
                          if match else 'NO-SUM')
                saved['marker'] = marker
                self._send_json(200, {"id": "c-null-fam", "call_id": "c-null-fam", "state": "done", "answer": marker, "family": family})

        server = ThreadingHTTPServer(('127.0.0.1', 0), _NullFamilyHandler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def _cleanup():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(_cleanup)
        return 'http://127.0.0.1:' + str(server.server_address[1])

    def test_passing_lane_baseline_and_redacted_report(self):
        self.assertTrue(self.server['ready'])
        out = self._out()
        run, report = self._run_smoke(self.server['url'], self.server['token'],
                                 out, ['--no-require-family'])
        self.assertEqual(run.returncode, 0)
        self.assertTrue(report['ok'])
        self.assertEqual(report['checks']['health']['http'], 200)
        self.assertTrue(report['checks']['health']['pass'])
        self.assertEqual(report['checks']['unauth_me'], 401)
        self.assertEqual(report['checks']['unauth_calls'], 401)
        self.assertEqual(report['checks']['metrics']['http'], 200)
        self.assertEqual(report['checks']['doctor']['http'], 200)
        self.assertEqual(report['checks']['capacity']['http'], 200)
        lane = report['lanes']['cli/cli/stub-ok']
        self.assertTrue(lane['pass'])
        self.assertTrue(lane['call_id'])
        self.assertIsInstance(lane['call_id'], str)
        self.assertRegex(lane['answer_head'], r'^\d+$')
        self.assertGreaterEqual(report['summary']['skipped'], 1)
        text = out.read_text(encoding='utf-8')
        self.assertEqual(text.count(SECRET), 0)
        self.assertNotIn(SECRET, run.stdout)

    def test_arithmetic_prompt_accepts_correct_sums_and_rejects_wrong_answers(self):
        cases = [
            ('number', str, True),
            ('punctuation', lambda total: f'{total}.', True),
            ('sentence', lambda total: f'The answer is {total}.', True),
            ('whitespace', lambda total: f'  {total}\n', True),
            ('wrong_sum', lambda total: str(total + 1), False),
            ('embedded_number', lambda total: f'9{total}9', False),
            ('embedded_word', lambda total: f'x{total}x', False),
            ('embedded_underscore', lambda total: f'_{total}_', False),
            ('refusal', lambda total: "I can't comply with that request.", False),
        ]
        for name, transform, expected_pass in cases:
            with self.subTest(name=name):
                url = self._start_null_family_stub(answer_transform=transform)
                out = self._out()
                run, report = self._run_smoke(
                    url, self.server['token'], out, ['--no-require-family'])
                prompt = self.null_family_stub['prompt']
                self.assertNotIn('Reply with ONLY the exact token', prompt)
                match = re.fullmatch(
                    r'What is (\d+) \+ (\d+)\? Reply with just the number\.', prompt)
                self.assertIsNotNone(match)
                a, b = map(int, match.groups())
                self.assertTrue(11 <= a <= 90)
                self.assertTrue(11 <= b <= 90)
                self.assertEqual(self.null_family_stub['marker'], transform(a + b))
                self.assertEqual(run.returncode, 0 if expected_pass else 1)
                self.assertEqual(report['ok'], expected_pass)
                self.assertEqual(report['lanes']['cli/cli/stub-ok']['pass'], expected_pass)
                self.assertEqual(report['summary']['failed'], 0 if expected_pass else 1)
                self.assertEqual(report['summary']['passed'], 1 if expected_pass else 0)

    def test_arithmetic_expected_family_matching(self):
        cases = [
            ('exact', 'test', 'test', True, True),
            ('case_insensitive', 'TeSt', 'test', True, True),
            ('unicode_casefold', 'Straße', 'STRASSE', True, True),
            ('mismatch', 'other', 'test', True, False),
            ('missing', None, 'test', True, False),
            ('non_string', 123, 'test', True, False),
            ('unspecified', 'test', None, True, True),
            ('disabled', 'other', 'test', False, True),
        ]
        for name, family, expected_family, require_family, expected_pass in cases:
            with self.subTest(name=name):
                url = self._start_null_family_stub(
                    family=family, expected_family=expected_family)
                run, report = self._run_smoke(
                    url, self.server['token'], self._out(),
                    ['--require-family' if require_family else '--no-require-family'])
                lane = report['lanes']['cli/cli/stub-ok']
                self.assertRegex(lane['answer_head'], r'^\d+$')
                self.assertEqual(lane['family'], family)
                self.assertEqual(lane['pass'], expected_pass)
                self.assertEqual(run.returncode, 0 if expected_pass else 1)
                self.assertEqual(report['ok'], expected_pass)
                self.assertEqual(report['summary']['passed'], 1 if expected_pass else 0)
                self.assertEqual(report['summary']['failed'], 0 if expected_pass else 1)

    def test_metered_lane_skipped_by_default(self):
        self.assertTrue(self.server['ready'])
        out = self._out()
        run, report = self._run_smoke(self.server['url'], self.server['token'],
                                 out, ['--no-require-family'])
        self.assertEqual(run.returncode, 0)
        self.assertGreaterEqual(report['summary']['skipped'], 1)
        self.assertTrue(report['lanes']['openrouter/openrouter/stub-metered']['skipped'])
        self.assertEqual(report['lanes']['openrouter/openrouter/stub-metered']['reason'], 'metered')

    def test_failing_lane_exits_one(self):
        server = _start_server([
            {'key': 'cli-fail', 'stub': 'fail', 'client': 'cli',
             'service': 'cli', 'model': 'stub-fail'}])
        self.addCleanup(server['tmp'].cleanup)
        self.addCleanup(_stop, server['proc'])
        self.assertTrue(server['ready'])
        out = self._out()
        run, report = self._run_smoke(server['url'], server['token'], out,
                                 ['--no-require-family'])
        self.assertEqual(run.returncode, 1)
        self.assertFalse(report['ok'])
        self.assertGreaterEqual(report['summary']['failed'], 1)
        self.assertFalse(report['lanes']['cli/cli/stub-fail']['pass'])

    def test_require_family_fails_when_family_missing(self):
        url = self._start_null_family_stub()
        out = self._out()
        run, report = self._run_smoke(url, self.server['token'],
                                 out, ['--require-family'])
        self.assertEqual(run.returncode, 1)
        self.assertIsNone(report['lanes']['cli/cli/stub-ok']['family'])
        self.assertFalse(report['lanes']['cli/cli/stub-ok']['pass'])
        self.assertFalse(report['ok'])

    def test_require_family_passes_against_real_server(self):
        self.assertTrue(self.server['ready'])
        out = self._out()
        run, report = self._run_smoke(self.server['url'], self.server['token'],
                                 out, ['--require-family'])
        self.assertEqual(run.returncode, 0)
        self.assertTrue(report['ok'])
        self.assertTrue(report['lanes']['cli/cli/stub-ok']['pass'])
        self.assertEqual(report['lanes']['cli/cli/stub-ok']['family'], 'test')

    def test_invalid_url_and_missing_token_exit_two(self):
        self.assertTrue(SMOKE.is_file())
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT)
        env.pop('SOV_AGENT_SMOKE_TOKEN', None)
        bad_urls = ['http://' + 'u' + ':p@' + '127.0.0.1:8080',
                    'ftp://127.0.0.1:8080']
        for bad in bad_urls:
            out = self._out()
            run = subprocess.run(
                [sys.executable, str(SMOKE), '--url', bad, '--token-file',
                 str(self.server['token']), '--out', str(out)],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(run.returncode, 2)
            self.assertNotEqual(run.returncode, 0)
        out = self._out()
        run = subprocess.run(
            [sys.executable, str(SMOKE), '--url', self.server['url'],
             '--token-file', str(Path(self.server['tmp'].name) / 'nope'),
             '--out', str(out)], capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(run.returncode, 2)
        self.assertNotEqual(run.returncode, 0)


if __name__ == '__main__':
    unittest.main()
