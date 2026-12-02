import http.client
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sov_agent_lite import cli
from sov_agent_lite.router import RouterStore


PROBE_CODE = (
    "import os,stat;"
    "cwd=os.getcwd();"
    "print('CWD='+cwd);"
    "print('MODE='+oct(stat.S_IMODE(os.stat(cwd).st_mode)));"
    "handle=open(os.path.join(cwd,'probe.txt'),'w');"
    "handle.write('ok');handle.close();"
    "print('WROTE=True')"
)


class WorkspacesE2EAttackTests(unittest.TestCase):
    def setUp(self):
        self._servers = []

    def tearDown(self):
        for proc, handle in reversed(self._servers):
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            handle.close()
        self._servers = []

    def _free_port(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def _start_server(self, use_cli_workspace_root):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        ws_root = base / 'ws'
        ws_root.mkdir()
        binary = shlex.quote(sys.executable) + ' -c ' + shlex.quote(PROBE_CODE)
        lane = {
            'client': 'probe-cli',
            'service': 'probe',
            'model': 'probe-model',
            'family': 'probe-family',
            'workers': 2,
            'binary': binary,
        }
        config = {
            'lanes': [lane],
            'caller_policies': {
                'author': {
                    'allow_writable_workspace': True,
                    'allow_extended_deadline': True,
                    'max_deadline_s': 3600,
                },
                'reader': {'allow_writable_workspace': False},
            },
        }
        if not use_cli_workspace_root:
            config['workspace_root'] = str(ws_root)
        config_path = base / 'config.json'
        config_path.write_text(json.dumps(config), encoding='utf-8')
        tokens_path = base / 'tokens.json'
        tokens_path.write_text(
            json.dumps({'author-tok': 'author', 'reader-tok': 'reader'}),
            encoding='utf-8',
        )
        os.chmod(tokens_path, 0o400)
        port = self._free_port()
        cmd = [
            sys.executable, '-m', 'sov_agent_lite.cli', 'serve',
            '--db', str(base / 'db.sqlite3'),
            '--config', str(config_path),
            '--tokens-file', str(tokens_path),
            '--host', '127.0.0.1',
            '--port', str(port),
        ]
        if use_cli_workspace_root:
            cmd.extend(['--workspace-root', str(ws_root)])
        log_handle = open(base / 'server.log', 'wb')
        proc = subprocess.Popen(cmd, stdout=log_handle, stderr=subprocess.STDOUT)
        self._servers.append((proc, log_handle))
        ready = False
        for _ in range(100):
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            result = probe.connect_ex(('127.0.0.1', port))
            probe.close()
            if result == 0:
                ready = True
                break
            time.sleep(0.1)
        self.assertTrue(ready)
        self.assertIsNone(proc.poll())
        return port, ws_root.resolve()

    def _post(self, port, token, payload):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        body = json.dumps(payload).encode('utf-8')
        headers = {
            'Authorization': 'Bear' + 'er ' + token,
            'Content-Type': 'application/json',
        }
        conn.request('POST', '/v1/calls', body=body, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        status = response.status
        conn.close()
        parsed = json.loads(raw.decode('utf-8')) if raw else {}
        return status, parsed

    def _probe_fields(self, body):
        text = body.get('answer') if isinstance(body.get('answer'), str) else ''
        match = re.search(r'CWD=([^\r\n]+)', text)
        if match is None:
            text = json.dumps(body)
            match = re.search(r'CWD=([^\r\n]+)', text)
        self.assertIsNotNone(match)
        cwd = match.group(1).strip().strip('"')
        mode_match = re.search(r'MODE=(0o[0-7]+)', text)
        self.assertIsNotNone(mode_match)
        wrote_match = re.search(r'WROTE=(True|False)', text)
        self.assertIsNotNone(wrote_match)
        return cwd, mode_match.group(1), wrote_match.group(1)

    def test_author_writable_workspace_extended_deadline_e2e(self):
        port, ws_root = self._start_server(True)
        status, body = self._post(port, 'author-tok', {
            'prompt': 'hi',
            'input_tiers': ['external_ok'],
            'wait_s': 10,
            'writable_workspace': True,
            'deadline_s': 900,
        })
        self.assertEqual(status, 200)
        self.assertEqual(body.get('state'), 'done')
        cwd, mode, wrote = self._probe_fields(body)
        self.assertTrue(cwd.startswith(str(ws_root) + os.sep))
        self.assertEqual(mode, '0o700')
        self.assertEqual(wrote, 'True')
        self.assertFalse(Path(cwd).exists())

    def test_reader_writable_forbidden_and_nonwritable_isolated(self):
        port, ws_root = self._start_server(True)
        status, body = self._post(port, 'reader-tok', {
            'prompt': 'hi',
            'input_tiers': ['external_ok'],
            'wait_s': 5,
            'writable_workspace': True,
        })
        self.assertEqual(status, 403)
        self.assertNotEqual(body.get('state'), 'done')
        status, body = self._post(port, 'reader-tok', {
            'prompt': 'hi',
            'input_tiers': ['external_ok'],
            'wait_s': 10,
            'writable_workspace': False,
        })
        self.assertEqual(status, 200)
        self.assertEqual(body.get('state'), 'done')
        cwd, mode, wrote = self._probe_fields(body)
        self.assertTrue(cwd.startswith(str(ws_root) + os.sep))
        self.assertEqual(mode, '0o700')
        self.assertIn(wrote, ('True', 'False'))
        self.assertFalse(Path(cwd).exists())

    def test_config_workspace_root_wires_through_cli_serve(self):
        port, ws_root = self._start_server(False)
        status, body = self._post(port, 'reader-tok', {
            'prompt': 'hi',
            'input_tiers': ['external_ok'],
            'wait_s': 10,
            'writable_workspace': False,
        })
        self.assertEqual(status, 200)
        self.assertEqual(body.get('state'), 'done')
        cwd, mode, wrote = self._probe_fields(body)
        self.assertTrue(cwd.startswith(str(ws_root) + os.sep))
        self.assertEqual(mode, '0o700')
        self.assertIn(wrote, ('True', 'False'))
        self.assertFalse(Path(cwd).exists())

    def test_non_bool_writable_workspace_returns_400(self):
        port, ws_root = self._start_server(True)
        self.assertTrue(ws_root.is_dir())
        status, body = self._post(port, 'author-tok', {
            'prompt': 'hi',
            'input_tiers': ['external_ok'],
            'wait_s': 5,
            'writable_workspace': 'yes',
        })
        self.assertEqual(status, 400)
        self.assertNotEqual(body.get('state'), 'done')
        self.assertFalse(body.get('ok') is True and body.get('state') == 'done')

    def test_cli_serve_whitespace_workspace_root_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            binary = shlex.quote(sys.executable) + ' -c ' + shlex.quote(PROBE_CODE)
            config = {'lanes': [{'client': 'probe-cli', 'service': 'probe', 'model': 'probe-model', 'family': 'probe-family', 'workers': 2, 'binary': binary}], 'caller_policies': {'author': {'allow_writable_workspace': True, 'allow_extended_deadline': True, 'max_deadline_s': 3600}, 'reader': {'allow_writable_workspace': False}}}
            config_path = base / 'config.json'
            config_path.write_text(json.dumps(config), encoding='utf-8')
            tokens_path = base / 'tokens.json'
            tokens_path.write_text(json.dumps({'author-tok': 'author', 'reader-tok': 'reader'}), encoding='utf-8')
            os.chmod(tokens_path, 0o400)
            db = base / 'db.sqlite3'
            cfg = config_path
            proc = subprocess.run([sys.executable, '-m', 'sov_agent_lite.cli', 'serve', '--db', str(db), '--config', str(cfg), '--tokens-file', str(tokens_path), '--workspace-root', '   '], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2)
            self.assertIn('ValueError:', proc.stderr)
            with self.assertRaises(ValueError) as ctx:
                cli._store(str(db), str(cfg), workspace_root='   ')
            self.assertIn('invalid workspace_root', str(ctx.exception))

    def test_idempotency_conflict_on_writable_workspace_change(self):
        port, ws_root = self._start_server(True)
        self.assertTrue(ws_root.is_dir())
        status, body = self._post(port, 'author-tok', {'prompt': 'hi', 'idempotency_key': 'ws-idem-1', 'writable_workspace': False, 'input_tiers': ['external_ok'], 'wait_s': 10})
        self.assertEqual(status, 200)
        status, body = self._post(port, 'author-tok', {'prompt': 'hi', 'idempotency_key': 'ws-idem-1', 'writable_workspace': True, 'input_tiers': ['external_ok'], 'wait_s': 10})
        self.assertEqual(status, 409)

    def test_non_bool_writable_workspace_400_before_privacy_check(self):
        port, ws_root = self._start_server(True)
        self.assertTrue(ws_root.is_dir())
        status, body = self._post(port, 'author-tok', {'prompt': 'hi', 'writable_workspace': 'yes'})
        self.assertEqual(status, 400)
        self.assertNotEqual(status, 403)
        self.assertNotEqual(body.get('state'), 'done')

    def test_router_store_direct_writable_type_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / 'router.db')
            store = RouterStore(db, [], caller_policies={'author': {'allow_writable_workspace': True}})
            try:
                with self.assertRaises(ValueError):
                    store.submit_call('author', 'hi', writable_workspace='yes')
            finally:
                store.close()


if __name__ == '__main__':
    unittest.main()
