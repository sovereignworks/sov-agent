import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return int(sock.getsockname()[1])


def _request(port, method, path, token, payload=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    headers = {}
    body = None
    if token is not None:
        headers['Authorization'] = 'Bear' + 'er ' + token
    if payload is not None:
        body = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    status = resp.status
    conn.close()
    return status, raw.decode('utf-8')


def _wait_ready(port, proc):
    for _ in range(100):
        if proc.poll() is not None:
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(('127.0.0.1', port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)
    if proc.stdout is not None:
        proc.stdout.close()
    if proc.stderr is not None:
        proc.stderr.close()


def _start(tmp, lanes):
    config = {
        'caller_policies': {
            'ops': {'role': 'operator'},
            'normal': {'role': 'caller'},
        },
        'lanes': lanes,
    }
    cfg = tmp / 'config.json'
    cfg.write_text(json.dumps(config), encoding='utf-8')
    tokens = tmp / 'tokens.txt'
    tokens.write_text(
        json.dumps({"ops-token": "ops", "normal-token": "normal", "unlisted-token": "unlisted"}),
        encoding='utf-8',
    )
    os.chmod(tokens, 0o400)
    port = _free_port()
    proc = subprocess.Popen(
        [
            sys.executable, '-m', 'sov_agent_lite.cli', 'serve',
            '--db', str(tmp / 'router.db'),
            '--config', str(cfg),
            '--tokens-file', str(tokens),
            '--host', '127.0.0.1', '--port', str(port),
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return proc, port


def _row_held(row):
    if not isinstance(row, dict):
        raise AssertionError('capacity lane row is not an object: %r' % (row,))
    if 'held' not in row or not isinstance(row.get('held'), bool):
        raise AssertionError('capacity lane row has no boolean held field: %r' % (row,))
    return row['held']


def _held(capacity_text, key):
    data = json.loads(capacity_text)
    if not isinstance(data, dict) or 'lanes' not in data:
        raise AssertionError('capacity payload has no lanes: %r' % (data,))
    lanes = data.get('lanes')
    if isinstance(lanes, dict):
        if key in lanes:
            return _row_held(lanes.get(key))
        for row in lanes.values():
            if isinstance(row, dict) and row.get('key') == key:
                return _row_held(row)
        raise KeyError(key)
    if isinstance(lanes, list):
        for row in lanes:
            if isinstance(row, dict) and row.get('key') == key:
                return _row_held(row)
        raise KeyError(key)
    raise AssertionError('capacity lanes payload is malformed: %r' % (lanes,))


class ProbesE2EAttackTest(unittest.TestCase):
    def test_operator_only_and_probe_outcomes(self):
        py = sys.executable
        lanes = [
            {'client': 'pass', 'service': 's', 'model': 'm', 'family': 'test', 'binary': py + ' -c "print(\'PROBE_OK\')"', 'workers': 1},
            {'client': 'fail', 'service': 's', 'model': 'm', 'family': 'test', 'binary': py + ' -c "import sys; sys.exit(1)"', 'workers': 1},
            {
                'client': 'metered', 'service': 's', 'model': 'm', 'family': 'test',
                'binary': py + ' -c "import sys; sys.exit(1)"',
                'workers': 1, 'cost_mode': 'metered', 'cost_per_call_micros': 100,
            },
        ]
        with tempfile.TemporaryDirectory() as tmp_text:
            proc, port = _start(Path(tmp_text), lanes)
            try:
                self.assertTrue(_wait_ready(port, proc))
                status, body = _request(port, 'POST', '/v1/probes/run', 'normal-token', {})
                self.assertEqual(status, 403)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'forbidden')
                status, cap = _request(port, 'GET', '/v1/capacity', 'normal-token')
                self.assertEqual(status, 200)
                self.assertFalse(_held(cap, 'fail/s/m'))
                status, body = _request(port, 'POST', '/v1/probes/run', 'unlisted-token', {})
                self.assertEqual(status, 403)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'forbidden')
                status, cap = _request(port, 'GET', '/v1/capacity', 'unlisted-token')
                self.assertEqual(status, 200)
                self.assertFalse(_held(cap, 'fail/s/m'))
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {"unknown": 1})
                self.assertEqual(status, 400)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'invalid_probe_request')
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {"timeout_s": -1})
                self.assertEqual(status, 400)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'invalid_probe_timeout')
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {"lane_keys": ["no/such/lane"]})
                self.assertEqual(status, 400)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'unknown_probe_lane')
                status, cap = _request(port, 'GET', '/v1/capacity', 'ops-token')
                self.assertEqual(status, 200)
                self.assertFalse(_held(cap, 'fail/s/m'))
                self.assertFalse(_held(cap, 'pass/s/m'))
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {"lane_keys": ["pass/s/m"], "timeout_s": 5})
                self.assertEqual(status, 200)
                parsed = json.loads(body)
                self.assertIn('pass/s/m', parsed)
                self.assertNotIn('fail/s/m', parsed)
                self.assertNotIn('metered/s/m', parsed)
                self.assertEqual(set(parsed.keys()), {'pass/s/m'})
                self.assertIs(parsed['pass/s/m']['healthy'], True)
                self.assertEqual(parsed['pass/s/m']['action'], 'healthy')
                status, cap = _request(port, 'GET', '/v1/capacity', 'ops-token')
                self.assertEqual(status, 200)
                self.assertFalse(_held(cap, 'fail/s/m'))
                self.assertFalse(_held(cap, 'pass/s/m'))
                self.assertFalse(_held(cap, 'metered/s/m'))
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {})
                self.assertEqual(status, 200)
                self.assertIn('held', body)
                self.assertIn('skipped', body)
                parsed = json.loads(body)
                self.assertIs(parsed['pass/s/m']['healthy'], True)
                self.assertEqual(parsed['pass/s/m']['action'], 'healthy')
                self.assertEqual(parsed['fail/s/m']['action'], 'held')
                self.assertEqual(parsed['metered/s/m']['action'], 'skipped')
                status, cap = _request(port, 'GET', '/v1/capacity', 'ops-token')
                self.assertEqual(status, 200)
                self.assertTrue(_held(cap, 'fail/s/m'))
                self.assertFalse(_held(cap, 'pass/s/m'))
                self.assertFalse(_held(cap, 'metered/s/m'))
            finally:
                _stop(proc)

    def test_probe_holds_then_reports_healthy_hold_retained_until_ttl(self):
        with tempfile.TemporaryDirectory() as tmp_text:
            tmp = Path(tmp_text)
            sentinel = tmp / 'sentinel.txt'
            script = tmp / 'sentinel_lane.py'
            script.write_text(
                'import sys\nfrom pathlib import Path\n'
                'if Path(sys.argv[1]).exists():\n    print(\'PROBE_OK\')\n'
                'else:\n    sys.exit(1)\n',
                encoding='utf-8',
            )
            lanes = [
                {
                    'client': 'flaky', 'service': 's', 'model': 'm', 'family': 'test',
                    'binary': sys.executable + ' ' + str(script) + ' ' + str(sentinel),
                    'workers': 1,
                },
            ]
            proc, port = _start(tmp, lanes)
            try:
                self.assertTrue(_wait_ready(port, proc))
                status, body = _request(port, 'POST', '/v1/probes/run', 'normal-token', {})
                self.assertEqual(status, 403)
                self.assertIs(json.loads(body).get('ok'), False)
                self.assertEqual(json.loads(body).get('error'), 'forbidden')
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {})
                self.assertEqual(status, 200)
                self.assertIn('held', body)
                status, cap = _request(port, 'GET', '/v1/capacity', 'ops-token')
                self.assertEqual(status, 200)
                self.assertTrue(_held(cap, 'flaky/s/m'))
                sentinel.write_text('ready\n', encoding='utf-8')
                self.assertTrue(sentinel.exists())
                status, body = _request(port, 'POST', '/v1/probes/run', 'ops-token', {})
                self.assertEqual(status, 200)
                parsed = json.loads(body)
                self.assertIs(parsed['flaky/s/m']['healthy'], True)
                self.assertEqual(parsed['flaky/s/m']['action'], 'hold_retained')
                status, cap = _request(port, 'GET', '/v1/capacity', 'ops-token')
                self.assertEqual(status, 200)
                self.assertTrue(_held(cap, 'flaky/s/m'))
            finally:
                _stop(proc)

    def test_run_probes_rejects_invalid_timeout_direct(self):
        import importlib
        import pkgutil
        import sov_agent_lite
        RouterStore = None
        _available = {info.name for info in pkgutil.iter_modules(sov_agent_lite.__path__)}
        for _short in sorted(_available):
            if 'router' not in _short and 'store' not in _short and _short != 'server':
                continue
            _mod = importlib.import_module('sov_agent_lite.' + _short)
            if RouterStore is None and hasattr(_mod, 'RouterStore'):
                RouterStore = getattr(_mod, 'RouterStore')
        self.assertIsNotNone(RouterStore)
        store = RouterStore.__new__(RouterStore)
        store.lanes = []
        try:
            self.assertTrue(hasattr(store, 'run_probes'))
            for bad in (0, -1, True, float('inf'), float('nan'), '15'):
                with self.subTest(timeout_s=repr(bad)):
                    with self.assertRaises(ValueError):
                        store.run_probes(timeout_s=bad)
        finally:
            pass

    def test_run_probes_rejects_invalid_lane_keys_direct(self):
        import importlib
        import pkgutil
        import sov_agent_lite
        RouterStore = None
        _available = {info.name for info in pkgutil.iter_modules(sov_agent_lite.__path__)}
        for _short in sorted(_available):
            if 'router' not in _short and 'store' not in _short and _short != 'server':
                continue
            _mod = importlib.import_module('sov_agent_lite.' + _short)
            if RouterStore is None and hasattr(_mod, 'RouterStore'):
                RouterStore = getattr(_mod, 'RouterStore')
        self.assertIsNotNone(RouterStore)
        store = RouterStore.__new__(RouterStore)
        store.lanes = []
        try:
            self.assertTrue(hasattr(store, 'run_probes'))
            for bad in ('pass/s/m', [''], ['   '], [123]):
                with self.subTest(lane_keys=repr(bad)):
                    with self.assertRaises(ValueError) as ctx:
                        store.run_probes(lane_keys=bad)
                    self.assertEqual(str(ctx.exception), 'invalid_probe_lane_keys')
        finally:
            pass

    def test_run_probes_legacy_two_arg_executor(self):
        import importlib
        import inspect
        import pkgutil
        import tempfile
        import sov_agent_lite
        RouterStore = None
        LaneSpec = None
        _available = {info.name for info in pkgutil.iter_modules(sov_agent_lite.__path__)}
        for _short in sorted(_available):
            if 'router' not in _short and 'store' not in _short and _short != 'server':
                continue
            _mod = importlib.import_module('sov_agent_lite.' + _short)
            if RouterStore is None and hasattr(_mod, 'RouterStore'):
                RouterStore = getattr(_mod, 'RouterStore')
            if LaneSpec is None and hasattr(_mod, 'LaneSpec'):
                LaneSpec = getattr(_mod, 'LaneSpec')
        self.assertIsNotNone(RouterStore)
        self.assertIsNotNone(LaneSpec)
        _lane_values = ['leg', 's', 'm']
        _lane_kwargs = {}
        _lane_positional = []
        for _idx, (_pname, _param) in enumerate(inspect.signature(LaneSpec).parameters.items()):
            if _param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                continue
            _value = _lane_values[_idx] if _idx < len(_lane_values) else 'leg'
            if _param.kind == inspect.Parameter.POSITIONAL_ONLY:
                _lane_positional.append(_value)
            elif _idx < len(_lane_values) or _param.default is inspect.Parameter.empty:
                _lane_kwargs[_pname] = _value
        lane = LaneSpec(*_lane_positional, **_lane_kwargs)
        with tempfile.TemporaryDirectory() as tmp_dir:
            _kwargs = {}
            for _pname, _param in inspect.signature(RouterStore).parameters.items():
                if 'lane' in _pname or _pname in ('specs',):
                    _kwargs[_pname] = [lane]
                elif 'executor' in _pname or 'probe' in _pname or 'runner' in _pname:
                    _kwargs[_pname] = lambda lane, prompt: {'ok': True, 'answer': 'PROBE_OK'}
                elif 'db' in _pname or 'path' in _pname or 'file' in _pname:
                    _kwargs[_pname] = str(Path(tmp_dir) / 'router.db')
                elif _param.default is inspect.Parameter.empty:
                    _kwargs[_pname] = None
            store = RouterStore(**_kwargs)
            try:
                self.assertTrue(hasattr(store, 'run_probes'))
                res = store.run_probes()
                self.assertIs(res['leg/s/m']['healthy'], True)
                self.assertEqual(res['leg/s/m']['action'], 'healthy')
            finally:
                store.close()

    def test_probes_endpoint_validates_before_calling_store(self):
        import importlib
        import inspect
        import pkgutil
        import threading
        import sov_agent_lite
        RouterStore = None
        create_server = None
        _available = {info.name for info in pkgutil.iter_modules(sov_agent_lite.__path__)}
        for _short in sorted(_available):
            if 'router' not in _short and 'store' not in _short and _short != 'server':
                continue
            _mod = importlib.import_module('sov_agent_lite.' + _short)
            if RouterStore is None and hasattr(_mod, 'RouterStore'):
                RouterStore = getattr(_mod, 'RouterStore')
            if create_server is None and hasattr(_mod, 'create_server'):
                create_server = getattr(_mod, 'create_server')
        self.assertIsNotNone(RouterStore)
        self.assertIsNotNone(create_server)
        store = RouterStore.__new__(RouterStore)
        store.lanes = []
        store.caller_policies = {'ops': {'role': 'operator'}}
        probe_calls = []
        def _spy(*args, **kwargs):
            probe_calls.append((args, kwargs))
            return {}
        store.run_probes = _spy
        with tempfile.TemporaryDirectory() as tmp_dir:
            try:
                _kwargs = {}
                for _pname, _param in inspect.signature(create_server).parameters.items():
                    if _pname in ('store', 'router', 'router_store', 'store_obj'):
                        _kwargs[_pname] = store
                    elif _pname == 'host':
                        _kwargs[_pname] = '127.0.0.1'
                    elif _pname == 'port':
                        _kwargs[_pname] = 0
                    elif _pname in ('address', 'server_address'):
                        _kwargs[_pname] = ('127.0.0.1', 0)
                    elif 'token' in _pname and 'file' not in _pname and 'path' not in _pname:
                        _kwargs[_pname] = {'ops-token': 'ops'}
                    elif 'file' in _pname or 'path' in _pname:
                        _token_path = Path(tmp_dir) / 'tokens.json'
                        _token_path.write_text(json.dumps({'ops-token': 'ops'}), encoding='utf-8')
                        _kwargs[_pname] = str(_token_path)
                    elif 'max_body' in _pname:
                        _kwargs[_pname] = 1048576
                    elif _param.default is inspect.Parameter.empty:
                        _kwargs[_pname] = None
                server = create_server(**_kwargs)
                if isinstance(server, tuple):
                    server = server[0]
                _thread = threading.Thread(target=server.serve_forever, daemon=True)
                _thread.start()
                try:
                    _port = int(server.server_address[1])
                    for _payload, expected_error in (
                        ({'lane_keys': 'bad'}, 'invalid_probe_lane_keys'),
                        ({'lane_keys': ['']}, 'invalid_probe_lane_keys'),
                        ({'timeout_s': 0}, 'invalid_probe_timeout'),
                        ({'timeout_s': True}, 'invalid_probe_timeout'),
                    ):
                        probe_calls.clear()
                        status, _body = _request(_port, 'POST', '/v1/probes/run', 'ops-token', _payload)
                        self.assertEqual(status, 400)
                        parsed = json.loads(_body)
                        self.assertIs(parsed.get('ok'), False)
                        self.assertEqual(parsed.get('error'), expected_error)
                        self.assertEqual(len(probe_calls), 0)
                finally:
                    server.shutdown()
                    server.server_close()
                    _thread.join(timeout=5)
            finally:
                pass

    def test_probes_endpoint_accepts_empty_and_no_content_length_body(self):
        import importlib
        import inspect
        import pkgutil
        import socket
        import threading
        import sov_agent_lite
        RouterStore = None
        create_server = None
        _available = {info.name for info in pkgutil.iter_modules(sov_agent_lite.__path__)}
        for _short in sorted(_available):
            if 'router' not in _short and 'store' not in _short and _short != 'server':
                continue
            _mod = importlib.import_module('sov_agent_lite.' + _short)
            if RouterStore is None and hasattr(_mod, 'RouterStore'):
                RouterStore = getattr(_mod, 'RouterStore')
            if create_server is None and hasattr(_mod, 'create_server'):
                create_server = getattr(_mod, 'create_server')
        self.assertIsNotNone(RouterStore)
        self.assertIsNotNone(create_server)
        store = RouterStore.__new__(RouterStore)
        store.lanes = []
        store.caller_policies = {'ops': {'role': 'operator'}}
        calls = []
        def _spy(*args, **kwargs):
            calls.append((args, kwargs))
            return {}
        store.run_probes = _spy
        with tempfile.TemporaryDirectory() as tmp_dir:
            try:
                _kwargs = {}
                for _pname, _param in inspect.signature(create_server).parameters.items():
                    if _pname in ('store', 'router', 'router_store', 'store_obj'):
                        _kwargs[_pname] = store
                    elif _pname == 'host':
                        _kwargs[_pname] = '127.0.0.1'
                    elif _pname == 'port':
                        _kwargs[_pname] = 0
                    elif _pname in ('address', 'server_address'):
                        _kwargs[_pname] = ('127.0.0.1', 0)
                    elif 'token' in _pname and 'file' not in _pname and 'path' not in _pname:
                        _kwargs[_pname] = {'ops-token': 'ops'}
                    elif 'file' in _pname or 'path' in _pname:
                        _token_path = Path(tmp_dir) / 'tokens.json'
                        _token_path.write_text(json.dumps({'ops-token': 'ops'}), encoding='utf-8')
                        _kwargs[_pname] = str(_token_path)
                    elif 'max_body' in _pname:
                        _kwargs[_pname] = 1048576
                    elif _param.default is inspect.Parameter.empty:
                        _kwargs[_pname] = None
                server = create_server(**_kwargs)
                if isinstance(server, tuple):
                    server = server[0]
                _thread = threading.Thread(target=server.serve_forever, daemon=True)
                _thread.start()
                try:
                    _port = int(server.server_address[1])
                    _auth = 'Bear' + 'er ops-token'
                    calls.clear()
                    _req_a = ('POST /v1/probes/run HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: ' + _auth + '\r\nConnection: close\r\n\r\n').encode('utf-8')
                    with socket.create_connection(('127.0.0.1', _port), timeout=5) as _sock_a:
                        _sock_a.sendall(_req_a)
                        _resp_a = _sock_a.recv(4096).decode('utf-8', 'replace')
                    _status_a = int(_resp_a.splitlines()[0].split()[1])
                    self.assertEqual(_status_a, 200)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][1], {})
                    self.assertEqual(calls, [((), {})])
                    calls.clear()
                    _req_b = ('POST /v1/probes/run HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: ' + _auth + '\r\nContent-Length: 0\r\nConnection: close\r\n\r\n').encode('utf-8')
                    with socket.create_connection(('127.0.0.1', _port), timeout=5) as _sock_b:
                        _sock_b.sendall(_req_b)
                        _resp_b = _sock_b.recv(4096).decode('utf-8', 'replace')
                    _status_b = int(_resp_b.splitlines()[0].split()[1])
                    self.assertEqual(_status_b, 200)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(calls[0][1], {})
                    self.assertEqual(calls, [((), {})])
                finally:
                    server.shutdown()
                    server.server_close()
                    _thread.join(timeout=5)
            finally:
                pass


if __name__ == '__main__':
    unittest.main()
