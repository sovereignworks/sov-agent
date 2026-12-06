import tempfile
import unittest
from pathlib import Path

from sov_agent_lite import privacy
from sov_agent_lite.router import LaneSpec, RouterStore


LOOPBACK_HOSTS_LINE = '_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})'


class IPv6LoopbackPrivacyTests(unittest.TestCase):
    def test_loopback_host_set_is_not_sensitive(self):
        line = LOOPBACK_HOSTS_LINE
        self.assertIs(privacy.contains_sensitive_data(line), False)
        self.assertEqual(privacy.redact_text(line), line)
        self.assertEqual(privacy.detect_suspected_secrets(line), [])

        mixed = 'loopback ::1 and ULA fd00::1'
        self.assertEqual(
            privacy.redact_text(mixed), f'loopback ::1 and ULA {privacy._MASK}',
        )
        findings = privacy.detect_suspected_secrets(mixed)
        self.assertEqual(
            [(item['kind'], item['offset']) for item in findings],
            [('private_ipv6', mixed.index('fd00::1'))],
        )

    def test_ipv6_redaction_and_detection(self):
        exempt_addresses = (
            '::1',
            '0:0:0:0:0:0:0:1',
            '::1%lo',
            '::',
            '0:0:0:0:0:0:0:0',
        )
        for address in exempt_addresses:
            with self.subTest(address=address):
                self.assertEqual(privacy.redact_text(address), address)
                self.assertEqual(privacy.detect_suspected_secrets(address), [])

        for address in ('fd00::1', 'fc00::1', 'fe80::1', 'fe80::1%eth0'):
            with self.subTest(address=address):
                self.assertEqual(privacy.redact_text(address), privacy._MASK)
                findings = privacy.detect_suspected_secrets(address)
                self.assertEqual(
                    [(item['kind'], item['offset']) for item in findings],
                    [('private_ipv6', 0)],
                )

    def test_external_router_accepts_loopback_and_rejects_ula(self):
        line = LOOPBACK_HOSTS_LINE
        lane = LaneSpec(
            client='fake', service='fake-sub', model='fake-1',
            family='anthropic', is_local=False,
        )
        with tempfile.TemporaryDirectory() as directory:
            store = RouterStore(
                Path(directory) / 'router.sqlite3',
                lanes=[lane],
                executor=lambda *args, **kwargs: {'answer': 'ok'},
            )
            try:
                try:
                    status, _ = store.submit_call(
                        'tester', line, input_tiers=('external_ok',), wait_s=5.0,
                    )
                except PermissionError as exc:
                    self.fail(f'IPv6 loopback prompt unexpectedly refused: {exc}')
                self.assertIn(status, (200, 202))
                with self.assertRaisesRegex(
                    PermissionError, '^sensitive_prompt_external_forbidden$',
                ):
                    store.submit_call(
                        'tester', 'Host is fd00::1',
                        input_tiers=('external_ok',), wait_s=0.0,
                    )
            finally:
                store.close()
