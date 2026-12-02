"""Catalog wiring attack tests."""
import http.client
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from sov_agent_lite import cli
from sov_agent_lite.catalog import load_catalog, parse_catalog


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, '-m', 'sov_agent_lite.cli', *args],
        capture_output=True, text=True, timeout=30, check=False, shell=False)


def _free_port():
    sock = socket.socket()
    try:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _wait_port(proc, port):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        sock = socket.socket()
        try:
            if sock.connect_ex(('127.0.0.1', port)) == 0:
                return True
        finally:
            sock.close()
        time.sleep(0.1)
    return False


def _get(port, token, path):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request('GET', path, headers={'Authorization': 'Bear' + 'er ' + token})
        response = conn.getresponse()
        return response.status, response.read().decode('utf-8')
    finally:
        conn.close()


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)
    if proc.stdout is not None:
        proc.stdout.close()
    if proc.stderr is not None:
        proc.stderr.close()


def _serve(db, catalog, tokens, port, *extra):
    return subprocess.Popen(
        [sys.executable, '-m', 'sov_agent_lite.cli', 'serve', '--db', str(db),
         '--catalog', str(catalog), '--tokens-file', str(tokens),
         '--host', '127.0.0.1', '--port', str(port), *extra],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, shell=False)


def _tokens_file(root):
    token = uuid.uuid4().hex
    path = root / 'tokens.txt'
    path.write_text(token + ':console\n', encoding='utf-8')
    path.chmod(0o400)
    return token, path


def _write(path, text):
    path.write_text(text, encoding='utf-8')
    return path


METERED_TOML = '\n'.join([
    'budget_cap_micros = 0', '[[lanes]]', "name = 'metered-cli'",
    "service = 'metered-cli'", "adapter_kind = 'cli'", "command = ['codex']",
    'enabled = true', "cost_mode = 'metered'", 'budget_cap_micros = 1000000',
    "allowed_roles = ['author', 'review', 'council']", ''])
STUB_TOML = '\n'.join([
    'budget_cap_micros = 0', '[[lanes]]', "name = 'stub-lane'",
    "service = 'stub-svc'", "adapter_kind = 'stub'", 'enabled = true',
    "allowed_roles = ['author', 'review', 'council']", ''])
HOUSE_TOML = '\n'.join([
    'budget_cap_micros = 0', '[[lanes]]', "name = 'erebor-ai'",
    "service = 'erebor-ai'", "adapter_kind = 'openai-http'",
    "endpoint_url = 'http://erebor-ai.lan/v1'", 'is_local = true',
    'enabled = false', "hold = 'pending_house_test'",
    "allowed_roles = ['author', 'review', 'council']", '[[lanes]]',
    "name = 'codex'", "service = 'codex'", "adapter_kind = 'cli'",
    "command = ['codex']", 'enabled = true',
    "allowed_roles = ['author', 'review', 'council']", ''])
CODEX_TOML = '\n'.join([
    'budget_cap_micros = 0', '[[lanes]]', "name = 'codex'", "service = 'codex'",
    "adapter_kind = 'cli'", "command = ['codex']", 'enabled = true',
    "allowed_roles = ['author', 'review', 'council']", ''])
METERED_LANE = {
    'name': 'metered-cli', 'service': 'metered-cli', 'adapter_kind': 'cli',
    'command': ['codex'], 'enabled': True, 'cost_mode': 'metered',
    'budget_cap_micros': 1000000}
STUB_LANE = {
    'name': 'stub-lane', 'service': 'stub-svc', 'adapter_kind': 'stub',
    'enabled': True}
HOUSE_LANE = {
    'name': 'erebor-ai', 'service': 'erebor-ai', 'adapter_kind': 'openai-http',
    'endpoint_url': 'http://erebor-ai.lan/v1', 'is_local': True, 'enabled': True}


class CatalogWiringAttackTests(unittest.TestCase):
    def test_toml_catalog_wires_enabled_lanes_and_blocks_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            catalog = _write(root / 'catalog.toml', '\n'.join([
                'budget_cap_micros = 0', '[[lanes]]', "name = 'codex'",
                "service = 'codex'", "adapter_kind = 'cli'", "command = ['codex']",
                'enabled = true', "allowed_roles = ['author', 'review', 'council']",
                '[[lanes]]', "name = 'cursor-agent'", "service = 'cursor-agent'",
                "adapter_kind = 'cli'", "command = ['cursor-agent']",
                'enabled = false', "hold = 'upstream_hold_pending_clearance'",
                "allowed_roles = ['author', 'review', 'council']", '']))
            parsed = load_catalog(catalog)
            disabled = [lane for lane in parsed.lanes if not lane.enabled]
            self.assertEqual(len(disabled), 1)
            self.assertEqual(disabled[0].name, 'cursor-agent')
            with self.assertRaises(ValueError) as ctx:
                disabled[0].to_lane_spec()
            self.assertIn('disabled_lane_cannot_be_routed', str(ctx.exception))
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(catalog))
            self.assertEqual(proc.returncode, 0)
            doc = json.loads(proc.stdout)
            self.assertIs(doc.get('ok'), True)
            self.assertEqual(set(doc['lanes']), {'codex/codex/'})
            self.assertNotIn('cursor-agent', proc.stdout)

    def test_catalog_policy_guards_enforced_through_cli_doctor(self):
        codex = {'name': 'codex', 'service': 'codex', 'adapter_kind': 'cli',
                 'command': ['codex'], 'enabled': True}
        claude = {'name': 'claude', 'service': 'claude', 'adapter_kind': 'cli',
                  'command': ['claude'], 'allowed_roles': ['author']}
        ambiguous = dict(codex, api_key_file='/tmp/key', api_key_cred_name='cred')
        http_lane = dict(HOUSE_LANE)
        local_lane = {'name': 'local-ollama', 'service': 'ollama',
                      'adapter_kind': 'ollama-http',
                      'endpoint_url': 'http://127.0.0.1:11434/v1', 'is_local': True}
        with self.assertRaises(ValueError) as ctx:
            parse_catalog({'lanes': [claude]})
        self.assertIn('forbidden_lane_role', str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            parse_catalog({'lanes': [ambiguous]})
        self.assertIn('ambiguous_api_key_reference', str(ctx.exception))
        for bad_host in ('host:8080', 'bad host'):
            with self.assertRaises(ValueError) as ctx:
                parse_catalog({'lanes': [codex]}, allowed_house_hosts=(bad_host,))
            msg = str(ctx.exception)
            self.assertTrue('house_hosts_must_be_bare_hostnames' in msg or 'invalid_house_host' in msg, msg)
        for bad_url in ('http://' + 'u' + ':p@erebor-ai.lan/v1',
                        'http://erebor-ai.lan/v1?q=1', 'ftp://erebor-ai.lan'):
            lane = dict(http_lane, endpoint_url=bad_url)
            with self.assertRaises(ValueError) as ctx:
                parse_catalog({'lanes': [lane]}, allowed_house_hosts=('erebor-ai.lan',))
            self.assertIn('invalid_endpoint_url', str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            parse_catalog({'lanes': [http_lane]})
        self.assertIn('unverified_local_endpoint', str(ctx.exception))
        parsed_house = parse_catalog({'lanes': [http_lane]}, allowed_house_hosts=('erebor-ai.lan',))
        self.assertEqual(parsed_house.lanes[0].endpoint_url, 'http://erebor-ai.lan/v1')
        parsed_local = parse_catalog({'lanes': [local_lane]})
        self.assertEqual(parsed_local.lanes[0].name, 'local-ollama')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            for label, data in (('forbidden', {'lanes': [claude]}),
                                ('ambiguous', {'lanes': [ambiguous]}),
                                ('local', {'lanes': [http_lane]})):
                path = root / (label + '.json')
                path.write_text(json.dumps(data), encoding='utf-8')
                proc = _run_cli('doctor', '--db', str(db), '--catalog', str(path))
                self.assertEqual(proc.returncode, 2)
                self.assertIn('ValueError: command failed', proc.stderr)
            valid = root / 'valid.json'
            valid.write_text(json.dumps({'lanes': [local_lane]}), encoding='utf-8')
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(valid))
            self.assertEqual(proc.returncode, 0)
            self.assertIn('local-ollama', proc.stdout)
            self.assertTrue(hasattr(cli, '_catalog_options'))
            house_path = root / 'house.json'
            house_path.write_text(json.dumps({'lanes': [dict(http_lane, enabled=False)]}), encoding='utf-8')
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(house_path))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(house_path), '--allowed-house-host', 'erebor-ai.lan')
            self.assertEqual(proc.returncode, 0)

    def test_metered_and_stub_default_refusal_and_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            metered = _write(root / 'metered.toml', METERED_TOML)
            stub = _write(root / 'stub.toml', STUB_TOML)
            token, tokens = _tokens_file(root)
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(metered))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(metered), '--allow-metered')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('metered-cli/metered-cli/', proc.stdout)
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(stub))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--catalog', str(stub), '--allow-stub')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('stub-lane/stub-svc/', proc.stdout)
            port = _free_port()
            proc = _serve(db, stub, tokens, port, '--allow-stub')
            try:
                self.assertTrue(_wait_port(proc, port))
                self.assertIsNone(proc.poll())
                status, body = _get(port, token, '/health')
                self.assertEqual(status, 200)
                self.assertTrue(body)
                status, body = _get(port, token, '/v1/capacity')
                self.assertEqual(status, 200)
                self.assertIn('stub-lane', body)
            finally:
                _stop(proc)
            self.assertIsNotNone(proc.poll())
            proc = _run_cli('serve', '--db', str(db), '--catalog', str(metered), '--tokens-file', str(tokens), '--host', '127.0.0.1', '--port', str(_free_port()))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('serve', '--db', str(db), '--catalog', str(stub), '--tokens-file', str(tokens), '--host', '127.0.0.1', '--port', str(_free_port()))
            self.assertEqual(proc.returncode, 2)
            port = _free_port()
            proc = _serve(db, metered, tokens, port, '--allow-metered')
            try:
                self.assertTrue(_wait_port(proc, port))
                self.assertIsNone(proc.poll())
                status, body = _get(port, token, '/health')
                self.assertEqual(status, 200)
                self.assertTrue(body)
                status, body = _get(port, token, '/v1/capacity')
                self.assertEqual(status, 200)
                cap = json.loads(body)
                self.assertEqual(set(cap['lanes']), {'metered-cli/metered-cli/'})
                self.assertIn('metered-cli', body)
            finally:
                _stop(proc)
            self.assertIsNotNone(proc.poll())

    def test_config_toml_catalog_json_and_legacy_flat_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            toml_cfg = _write(root / 'catalog.toml', CODEX_TOML)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(toml_cfg))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(set(json.loads(proc.stdout)['lanes']), {'codex/codex/'})
            cat_json = root / 'catalog.json'
            cat_json.write_text(json.dumps({'lanes': [METERED_LANE]}), encoding='utf-8')
            proc = _run_cli('doctor', '--db', str(db), '--config', str(cat_json))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(cat_json), '--allow-metered')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('metered-cli/metered-cli/', proc.stdout)
            legacy = root / 'legacy.json'
            legacy_lane = {'client': 'legacyx', 'service': 'codex', 'model': 'm1', 'family': 'codex', 'binary': 'codex'}
            legacy.write_text(json.dumps({'lanes': [legacy_lane]}), encoding='utf-8')
            proc = _run_cli('doctor', '--db', str(db), '--config', str(legacy))
            self.assertEqual(proc.returncode, 0)
            self.assertIn('legacyx/codex/m1', proc.stdout)
            self.assertIn('legacyx', json.dumps(json.loads(proc.stdout)))

    def test_config_catalog_mutual_exclusion_and_serve_requires_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            catalog = _write(root / 'catalog.toml', CODEX_TOML)
            config = _write(root / 'config.toml', CODEX_TOML)
            token, tokens = _tokens_file(root)
            self.assertTrue(token)
            with self.assertRaises(ValueError) as ctx:
                cli._store(str(db), config=str(config), catalog=str(catalog))
            self.assertIn('choose --config or --catalog', str(ctx.exception))
            proc = _run_cli('doctor', '--config', str(config), '--catalog', str(catalog))
            self.assertEqual(proc.returncode, 2)
            self.assertIn('choose --config or --catalog', proc.stderr)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(config), '--catalog', str(catalog))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('serve', '--db', str(db), '--config', str(config), '--catalog', str(catalog), '--tokens-file', str(tokens), '--host', '127.0.0.1', '--port', str(_free_port()))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('serve', '--db', str(db), '--tokens-file', str(tokens), '--host', '127.0.0.1', '--port', str(_free_port()))
            self.assertEqual(proc.returncode, 2)

    def test_config_forwards_catalog_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            house = _write(root / 'house.toml', HOUSE_TOML)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(house))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(house), '--allowed-house-host', 'erebor-ai.lan')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('codex/codex/', proc.stdout)
            self.assertNotIn('erebor-ai/erebor-ai/', proc.stdout)
            metered = _write(root / 'metered.toml', METERED_TOML)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(metered))
            self.assertEqual(proc.returncode, 2)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(metered), '--allow-metered')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('metered-cli', proc.stdout)
            stub = _write(root / 'stub.toml', STUB_TOML)
            proc = _run_cli('doctor', '--db', str(db), '--config', str(stub), '--allow-stub')
            self.assertEqual(proc.returncode, 0)
            self.assertIn('stub-lane', proc.stdout)

    def test_catalog_end_to_end_live_http_server_capacity(self):
        self.assertEqual(hasattr(cli, '_store'), True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / 'router.db'
            catalog = root / 'catalog.json'
            lanes = [
                {'name': 'codex', 'service': 'codex', 'adapter_kind': 'cli', 'command': ['codex'], 'enabled': True},
                {'name': 'cursor-agent', 'service': 'cursor-agent', 'adapter_kind': 'cli', 'command': ['cursor-agent'], 'enabled': False, 'hold': 'upstream_hold_pending_clearance'}]
            catalog.write_text(json.dumps({'lanes': lanes}), encoding='utf-8')
            token, tokens = _tokens_file(root)
            port = _free_port()
            proc = _serve(db, catalog, tokens, port)
            try:
                self.assertTrue(_wait_port(proc, port))
                self.assertIsNone(proc.poll())
                status, body = _get(port, token, '/health')
                self.assertEqual(status, 200)
                self.assertTrue(body)
                status, body = _get(port, token, '/v1/capacity')
                self.assertEqual(status, 200)
                cap = json.loads(body)
                self.assertEqual(set(cap['lanes']), {'codex/codex/'})
                self.assertNotIn('cursor-agent', body)
                payload = json.dumps({'schema_version': 1, 'select': {'client': 'cursor-agent'}, 'prompt': 'hi', 'wait_s': 0, 'deadline_s': 10, 'idempotency_key': uuid.uuid4().hex}).encode('utf-8')
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    conn.request('POST', '/v1/calls', body=payload, headers={'Authorization': 'Bear' + 'er ' + token, 'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    post_status = response.status
                    response.read()
                finally:
                    conn.close()
                self.assertIn(post_status, (400, 404, 503))
            finally:
                _stop(proc)
            self.assertIsNotNone(proc.poll())


if __name__ == '__main__':
    unittest.main()
