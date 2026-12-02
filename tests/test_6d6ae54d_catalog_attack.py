'''Attack tests for the fail-closed provider catalog (story 6d6ae54d).'''

import json
import tempfile
import unittest
from pathlib import Path

from sov_agent_lite.catalog import (
    default_gen5_catalog_data,
    load_catalog,
    parse_catalog,
)


def _cli_lane(name='codex', **overrides):
    '''Build one minimal valid CLI lane mapping.'''
    lane = {
        'name': name,
        'service': name,
        'adapter_kind': 'cli',
        'command': [name],
        'enabled': True,
        'allowed_roles': ['author', 'review', 'council'],
        'is_local': False,
        'cost_mode': 'unmetered',
        'budget_cap_micros': 0,
    }
    lane.update(overrides)
    return lane


def _http_lane(name, endpoint, **overrides):
    '''Build one minimal valid HTTP lane mapping.'''
    lane = {
        'name': name,
        'service': name,
        'adapter_kind': 'openai-http',
        'endpoint_url': endpoint,
        'enabled': True,
        'allowed_roles': ['author', 'review', 'council'],
        'is_local': False,
        'cost_mode': 'unmetered',
        'budget_cap_micros': 0,
    }
    lane.update(overrides)
    return lane


def _catalog(lanes, **overrides):
    '''Build one minimal valid catalog mapping.'''
    data = {
        'lanes': lanes,
        'aliases': {},
        'budget_cap_micros': 0,
        'caller_policies': {},
    }
    data.update(overrides)
    return data


class CatalogAttackTests(unittest.TestCase):
    '''Fail-closed catalog behaviour required by story 6d6ae54d.'''

    def test_default_catalog_contains_all_eight_clis(self):
        data = default_gen5_catalog_data()
        lanes = {lane['name']: lane for lane in data['lanes']}
        expected = {
            'codex', 'claude', 'agy', 'muse',
            'grok', 'grok-build', 'opencode', 'cursor-agent',
        }
        self.assertTrue(expected.issubset(lanes))
        self.assertIn('cursor-agent', lanes)
        self.assertEqual(
            lanes['cursor-agent'].get('hold'),
            'upstream_hold_pending_clearance',
        )

    def test_default_catalog_house_openrouter_and_claude(self):
        data = default_gen5_catalog_data()
        lanes = {lane['name']: lane for lane in data['lanes']}
        self.assertNotIn('author', lanes['claude']['allowed_roles'])
        self.assertEqual(lanes['claude']['allowed_roles'], ['review', 'council'])
        for name in ('erebor-ai', 'aule-llama-swap'):
            self.assertIn(name, lanes)
            self.assertTrue(lanes[name]['is_local'])
            self.assertIn(name, lanes[name]['endpoint_url'])
        self.assertIn('openrouter', lanes)
        self.assertFalse(lanes['openrouter']['enabled'])
        self.assertEqual(lanes['openrouter']['service'], 'openrouter')
        self.assertEqual(lanes['openrouter']['cost_mode'], 'metered')

    def test_inline_secret_keys_rejected_anywhere(self):
        for key in ('api_key', 'token', 'secret', 'password'):
            with self.subTest(key=key):
                lane = _cli_lane(metadata={key: 'test-only-value'})
                with self.assertRaises(ValueError):
                    parse_catalog(_catalog([lane]))
            with self.subTest(key=key, location='caller_policies'):
                data = _catalog(
                    [_cli_lane()],
                    caller_policies={'caller': {key: 'test-only-value'}},
                )
                with self.assertRaises(ValueError):
                    parse_catalog(data)

    def test_stub_refused_by_default_and_allowed_with_opt_in(self):
        lane = {
            'name': 'stub-lane',
            'service': 'stub-service',
            'adapter_kind': 'stub',
            'enabled': True,
        }
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([lane]))
        config = parse_catalog(_catalog([lane]), allow_stub=True)
        self.assertEqual(config.lanes[0].adapter_kind, 'stub')

    def test_unknown_adapter_kind_rejected(self):
        lane = _cli_lane(adapter_kind='unknown-kind')
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([lane]))

    def test_is_local_public_or_missing_url_refused(self):
        public = _http_lane(
            'remote-model', 'https://example.com/v1', is_local=True,
        )
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([public]))
        missing = _cli_lane(is_local=True)
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([missing]))

    def test_is_local_loopback_and_allowlisted_house_accepted(self):
        loopback = _http_lane(
            'local-model',
            'http://127.0.0.1:11434/v1',
            adapter_kind='ollama-http',
            is_local=True,
        )
        config = parse_catalog(_catalog([loopback]))
        self.assertTrue(config.lanes[0].is_local)
        house = _http_lane('erebor-ai', 'http://erebor-ai/v1', is_local=True)
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([house]))
        config = parse_catalog(
            _catalog([house]), allowed_house_hosts=('erebor-ai',),
        )
        self.assertEqual(config.lanes[0].name, 'erebor-ai')

    def test_metered_openrouter_refused_without_full_opt_in(self):
        lane = _http_lane(
            'openrouter',
            'https://openrouter.ai/api/v1',
            service='openrouter',
            cost_mode='metered',
            budget_cap_micros=1000000,
        )
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([lane]))
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([dict(lane, enabled=False)]), allow_metered=True)
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([dict(lane, budget_cap_micros=0)]), allow_metered=True)

    def test_metered_openrouter_cap_limit_and_acceptance(self):
        lane = _http_lane(
            'openrouter',
            'https://openrouter.ai/api/v1',
            service='openrouter',
            cost_mode='metered',
            budget_cap_micros=20000001,
        )
        with self.assertRaises(ValueError):
            parse_catalog(_catalog([lane]), allow_metered=True)
        accepted = dict(lane, budget_cap_micros=20000000)
        config = parse_catalog(_catalog([accepted]), allow_metered=True)
        self.assertEqual(config.lanes[0].budget_cap_micros, 20000000)
        self.assertEqual(config.lanes[0].service, 'openrouter')

    def test_json_load_catalog_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'catalog.json'
            path.write_text(json.dumps(_catalog([_cli_lane()])), encoding='utf-8')
            config = load_catalog(path)
        self.assertEqual(config.lanes[0].name, 'codex')
        self.assertEqual(config.lanes[0].adapter_kind, 'cli')

    def test_toml_load_catalog_round_trip(self):
        lines = [
            'budget_cap_micros = 0',
            '',
            '[[lanes]]',
            'name = "codex"',
            'service = "codex"',
            'adapter_kind = "cli"',
            'command = ["codex"]',
            'enabled = true',
            'allowed_roles = ["author", "review", "council"]',
            'is_local = false',
            'cost_mode = "unmetered"',
            'budget_cap_micros = 0',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'catalog.toml'
            path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
            config = load_catalog(path)
        self.assertEqual(config.lanes[0].name, 'codex')
        self.assertEqual(config.lanes[0].command, ('codex',))

    def test_to_lane_spec_integrates_with_lane_spec(self):
        from sov_agent_lite.router import LaneSpec
        lane = parse_catalog(_catalog([_cli_lane()])).lanes[0]
        spec = lane.to_lane_spec()
        self.assertIsInstance(spec, LaneSpec)
        identity = getattr(spec, 'lane_id', getattr(spec, 'name', None))
        if identity is not None:
            self.assertEqual(identity, 'codex')
        if hasattr(spec, 'enabled'):
            self.assertTrue(spec.enabled)


if __name__ == '__main__':
    unittest.main()
