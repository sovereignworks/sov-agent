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
            if proc.poll() is not None:
                self.fail(f"cli serve exited early with code {proc.returncode}")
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
            import inspect
            from unittest.mock import patch
            self.assertIn('workspace_root', inspect.signature(RouterStore.__init__).parameters)
            self.assertIn('workspace_root', inspect.signature(cli._store).parameters)
            for invalid_root in (123, '   '):
                with self.subTest(workspace_root=invalid_root):
                    with patch.object(cli, 'RouterStore') as constructor:
                        with self.assertRaises(ValueError) as ctx:
                            cli._store(str(db), str(cfg), workspace_root=invalid_root)
                        self.assertIn('invalid workspace_root', str(ctx.exception))
                        constructor.assert_not_called()
            try:
                proc = subprocess.run([sys.executable, '-m', 'sov_agent_lite.cli', 'serve', '--db', str(db), '--config', str(cfg), '--tokens-file', str(tokens_path), '--workspace-root', '   '], capture_output=True, text=True, timeout=3)
            except subprocess.TimeoutExpired:
                self.fail('cli serve must reject whitespace workspace_root instead of starting')
            self.assertEqual(proc.returncode, 2)
            self.assertIn('ValueError:', proc.stderr)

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
        import inspect
        self.assertIn('workspace_root', inspect.signature(RouterStore.__init__).parameters)
        self.assertIn('writable_workspace', inspect.signature(RouterStore.submit_call).parameters)
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / 'router.db')
            store = RouterStore(db, [], caller_policies={'author': {'allow_writable_workspace': True}}, workspace_root=tmp)
            try:
                try:
                    store.submit_call('author', 'hi', writable_workspace='yes')
                except ValueError as exc:
                    self.assertIn('invalid writable_workspace', str(exc))
                except Exception as exc:
                    self.fail(f'expected ValueError, got {type(exc).__name__}: {exc}')
                else:
                    self.fail('expected ValueError for non-bool writable_workspace')
            finally:
                store.close()

    def test_direct_deadline_policy_depends_on_workspace_configuration(self):
        import inspect
        from sov_agent_lite.router import LaneSpec
        self.assertIn('workspace_root', inspect.signature(RouterStore.__init__).parameters)

        def executor(lane, prompt, timeout_s, on_spawn):
            return {'ok': True, 'answer': 'DEADLINE_OK'}

        lane = LaneSpec(client='probe-cli', service='probe', model='probe-model', family='probe-family')
        with tempfile.TemporaryDirectory() as tmp:
            store = RouterStore(str(Path(tmp) / 'unconfigured.db'), [lane], executor=executor, caller_policies=None, workspace_root=None)
            try:
                try:
                    status, body = store.submit_call('author', 'hi', input_tiers=('external_ok',), timeout_s=7200.0, wait_s=5.0)
                except Exception as exc:
                    self.fail(f'unconfigured store must allow a 7200-second deadline: {type(exc).__name__}: {exc}')
                self.assertEqual(status, 200)
                self.assertEqual(body.get('state'), 'done')
                self.assertEqual(body.get('answer'), 'DEADLINE_OK')
            finally:
                store.close()
            store = RouterStore(str(Path(tmp) / 'configured.db'), [lane], executor=executor, caller_policies=None, workspace_root=tmp)
            try:
                with self.assertRaises(PermissionError) as ctx:
                    store.submit_call('author', 'hi', input_tiers=('external_ok',), timeout_s=7200.0, wait_s=5.0)
                self.assertIn('extended_deadline_forbidden', str(ctx.exception))
            finally:
                store.close()

    def test_direct_idempotency_conflict_on_writable_workspace_change(self):
        import inspect
        from sov_agent_lite.router import LaneSpec
        self.assertIn('workspace_root', inspect.signature(RouterStore.__init__).parameters)
        self.assertIn('writable_workspace', inspect.signature(RouterStore.submit_call).parameters)

        def executor(lane, prompt, timeout_s, on_spawn):
            return {'ok': True, 'answer': 'IDEMPOTENCY_OK'}

        lane = LaneSpec(client='probe-cli', service='probe', model='probe-model', family='probe-family')
        with tempfile.TemporaryDirectory() as tmp:
            import hashlib
            import sqlite3

            db = str(Path(tmp) / 'router.db')
            store = RouterStore(db, [lane], executor=executor, caller_policies={'author': {'allow_writable_workspace': True}}, workspace_root=tmp)
            try:
                store.submit_call('author', 'hi', input_tiers=('external_ok',), timeout_s=60.0, wait_s=5.0, writable_workspace=False)
                conn = sqlite3.connect(db)
                try:
                    rows = conn.execute('SELECT id FROM runs').fetchall()
                    self.assertEqual(len(rows), 1)
                    row = conn.execute('SELECT request_hash FROM runs WHERE id=?', (rows[0][0],)).fetchone()
                    self.assertIsNotNone(row)
                    expected_hash = hashlib.sha256(json.dumps(['hi', None, 'external_ok', None, 60.0, None], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                    self.assertEqual(row[0], expected_hash)
                finally:
                    conn.close()
            except BaseException:
                store.close()
                raise
            try:
                status, body = store.submit_call('author', 'hi', input_tiers=('external_ok',), idempotency_key='k1', writable_workspace=False, wait_s=5.0)
                self.assertEqual(status, 200)
                self.assertEqual(body.get('state'), 'done')
                self.assertEqual(body.get('answer'), 'IDEMPOTENCY_OK')
                with self.assertRaises(RuntimeError) as ctx:
                    store.submit_call('author', 'hi', input_tiers=('external_ok',), idempotency_key='k1', writable_workspace=True, wait_s=5.0)
                self.assertEqual(str(ctx.exception), 'idempotency_conflict')
            finally:
                store.close()

    def test_default_executor_returns_vendor_result_and_forwards_workspace(self):
        import inspect
        from unittest.mock import patch
        from sov_agent_lite import router
        self.assertIn('workspace_dir', inspect.signature(router._default_executor).parameters)
        lane = router.LaneSpec(client='codex', service='openai-sub', model='gpt-6-astra', family='openai')
        expected = {'ok': True, 'answer': 'VENDOR_OK'}
        on_spawn = lambda *args: None
        with patch.object(router, 'execute_vendor_lane', return_value=expected) as vendor:
            with patch.object(router, 'run_subprocess_adapter', return_value={'ok': False, 'answer': 'UNEXPECTED_FALLTHROUGH'}) as subprocess_adapter:
                result = router._default_executor(lane, 'hi', 10.0, on_spawn, workspace_dir='/tmp/fake-ws')
        self.assertEqual(result, expected)
        vendor.assert_called_once_with(lane, 'hi', timeout_s=10.0, resume_session_id=None, on_spawn=on_spawn, on_cancel_hook=None, cwd='/tmp/fake-ws')
        subprocess_adapter.assert_not_called()

    def test_direct_executor_dispatch_preserves_supported_arguments(self):
        import inspect
        from sov_agent_lite.router import LaneSpec
        self.assertIn('workspace_root', inspect.signature(RouterStore.__init__).parameters)
        self.assertIn('resume_session_id', inspect.signature(RouterStore.submit_call).parameters)
        seen = {}

        def legacy(lane, prompt):
            return {'ok': True, 'answer': 'LEGACY_OK'}

        def four_args(lane, prompt, timeout_s, on_spawn):
            return {'ok': True, 'answer': 'FOUR_ARGS_OK'}

        def cancel_hook(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None):
            seen['cancel_hook'] = on_cancel_hook
            return {'ok': True, 'answer': 'CANCEL_OK'}

        def resume(lane, prompt, timeout_s, on_spawn, resume_session_id=None):
            seen['resume'] = resume_session_id
            if prompt == 'seed':
                return {'ok': True, 'answer': 'SEED', 'session_id': 'sess-123'}
            return {'ok': True, 'answer': 'RESUME_OK'}

        lane = LaneSpec(client='probe-cli', service='probe', model='probe-model', family='probe-family')
        cases = (
            ('legacy', legacy, 'LEGACY_OK', None),
            ('four_args', four_args, 'FOUR_ARGS_OK', None),
            ('cancel_hook', cancel_hook, 'CANCEL_OK', None),
            ('resume', resume, 'RESUME_OK', 'sess-123'),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for name, executor, answer, session_id in cases:
                with self.subTest(executor=name):
                    seen.clear()
                    store = RouterStore(str(Path(tmp) / (name + '.db')), [lane], executor=executor, workspace_root=tmp)
                    try:
                        if name == 'resume':
                            # Register session ownership through a completed call before resuming.
                            seed_status, seed_body = store.submit_call('author', 'seed', input_tiers=('external_ok',), wait_s=5.0)
                            self.assertEqual(seed_status, 200)
                            self.assertEqual(seed_body.get('state'), 'done')
                            self.assertEqual(seed_body.get('answer'), 'SEED')
                            seen.clear()
                        try:
                            status, body = store.submit_call('author', 'hi', input_tiers=('external_ok',), wait_s=5.0, resume_session_id=session_id)
                        except Exception as exc:
                            self.fail(f'{name} executor must succeed: {type(exc).__name__}: {exc}')
                        self.assertEqual(status, 200)
                        self.assertEqual(body.get('state'), 'done')
                        self.assertEqual(body.get('answer'), answer)
                        if name == 'cancel_hook':
                            self.assertTrue(callable(seen.get('cancel_hook')))
                        if name == 'resume':
                            self.assertEqual(seen['resume'], 'sess-123')
                    finally:
                        store.close()


if __name__ == '__main__':
    unittest.main()
