import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from sov_agent_lite import autopsy, privacy, secrets_loader
from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server

_MASK = "[" + "REDACTED" + "]"
_TOKEN = "tok" + "-owner"


def _executor_returning(answer):
    def _executor(*args, **kwargs):
        return {"ok": True, "state": "done", "answer": answer, "error": "", "returncode": 0, "cost_micros": 1}
    return _executor


def _request(port, method, path, body=None):
    payload = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Authorization": "Bear" + "er " + _TOKEN, "Content-Type": "application/json"}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=payload, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    status = response.status
    conn.close()
    return status, json.loads(raw.decode("utf-8"))


class SuspectedSecretFlagAndExactLogRedactionTests(unittest.TestCase):
    def _fetch_run_and_attestation(self, answer):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        lane = LaneSpec(client='ext', service='ext', model='gpt-test', family='openai', is_local=False, workers=1, review_tier='top')
        store = RouterStore(str(Path(tmp.name) / 'router.db'), [lane], executor=_executor_returning(answer), budget_cap_micros=1000)
        self.addCleanup(store.close)
        server = create_server(store, {_TOKEN: 'owner'}, host='127.0.0.1', port=0)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        status, created = _request(port, "POST", "/v1/calls", body={"prompt": "implement feature", "select": {"client": "ext"}, "input_tiers": ["external_ok"], "wait_s": 5, "target_repo": "sovereignworks/sov-agent", "target_branch": "sovworks/18faa443", "story_id": "18faa443"})
        self.assertIn(status, (200, 201))
        call_id = created["id"]
        status, run = _request(port, "GET", "/v1/calls/" + str(call_id))
        self.assertEqual(status, 200)
        status, attestation = _request(port, "GET", "/v1/calls/" + str(call_id) + "/attestation")
        self.assertEqual(status, 200)
        return run, attestation

    def test_external_ok_done_answer_byte_identical_all_five_shapes_and_flags_call_and_attestation(self):
        bearer = "Bear" + "er " + "fixture-token-9999"
        sk = "sk" + "-" + "FixtureKey1234567890"
        ip = ".".join(("192", "168", "42", "7"))
        ts_host = "node1.example." + "ts" + ".net"
        pem = "-" * 5 + "BEGIN RSA KEY" + "-" * 5 + "\nMIIFAKEKEYDATA\n" + "-" * 5 + "END RSA KEY" + "-" * 5
        payload = bearer + " " + sk + " " + ip + " " + ts_host + "\n" + pem
        run, attestation = self._fetch_run_and_attestation(payload)
        self.assertEqual(run["answer"], payload)
        self.assertNotIn(_MASK, run["answer"])
        self.assertIs(run.get("suspected_secret"), True)
        self.assertIsInstance(run.get("suspected_secrets"), list)
        findings = run["suspected_secrets"]
        kinds = {item["kind"] for item in findings}
        self.assertIn("token", kinds)
        self.assertIn("private_ipv4", kinds)
        self.assertIn("tailscale_host", kinds)
        self.assertIn("pem", kinds)
        pairs = {(item["kind"], item["offset"]) for item in findings}
        self.assertIn(("token", payload.index(bearer)), pairs)
        self.assertIn(("token", payload.index(sk)), pairs)
        self.assertIn(("private_ipv4", payload.index(ip)), pairs)
        self.assertIn(("tailscale_host", payload.index(ts_host)), pairs)
        self.assertIn(("pem", payload.index(pem)), pairs)
        for item in findings:
            self.assertEqual(set(item.keys()), {"kind", "offset"})
            self.assertIsInstance(item["kind"], str)
            self.assertIs(type(item["offset"]), int)
        dumped_findings = json.dumps(findings)
        self.assertEqual(dumped_findings, json.dumps(run["suspected_secrets"]))
        for value in (bearer, sk, ip, ts_host, pem):
            self.assertNotIn(value, dumped_findings)
        self.assertIs(attestation.get("suspected_secret"), True)
        self.assertEqual(attestation.get("suspected_secrets"), run["suspected_secrets"])
        self.assertNotIn("answer", attestation)
        dumped_attestation = json.dumps(attestation)
        for value in (bearer, sk, ip, ts_host, pem):
            self.assertNotIn(value, dumped_attestation)
        def _decoded_strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for _k, _v in value.items():
                    yield from _decoded_strings(_k)
                    yield from _decoded_strings(_v)
            elif isinstance(value, (list, tuple)):
                for _v in value:
                    yield from _decoded_strings(_v)
        for forbidden in ("MIIFAKEKEYDATA", "fixture-token-9999", sk, ip, ts_host):
            self.assertNotIn(forbidden, json.dumps(run["suspected_secrets"]))
            self.assertNotIn(forbidden, dumped_attestation)
            for _s in _decoded_strings(attestation):
                self.assertNotIn(forbidden, _s)

    def test_clean_answer_sets_suspected_secret_false_and_preserves_attestation_keys(self):
        run, attestation = self._fetch_run_and_attestation("clean output without secrets")
        self.assertEqual(run["answer"], "clean output without secrets")
        self.assertIs(run.get("suspected_secret"), False)
        self.assertEqual(run.get("suspected_secrets"), [])
        self.assertNotIn("suspected_secret", attestation)
        self.assertNotIn("suspected_secrets", attestation)

    def test_exact_value_process_secret_redacted_in_logs_errors_and_autopsy_without_regex_rewriting(self):
        opaque = "opaquesecretvalue_" + "XYZ987654321"
        bearer = "Bear" + "er " + "fixture-token-9999"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        secret_path = Path(tmp.name) / "secret.txt"
        secret_path.write_text(opaque, encoding="utf-8")
        os.chmod(secret_path, 0o600)
        loaded = secrets_loader.load_secret_file('TEST_OPAQUE_SECRET', file_path=str(secret_path))
        self.assertEqual(loaded, opaque)

        def _unregister():
            if hasattr(privacy, "unregister_process_secrets"):
                privacy.unregister_process_secrets((opaque,))
        self.addCleanup(_unregister)
        self.assertTrue(hasattr(privacy, "redact_known_secrets"))
        self.assertTrue(hasattr(privacy, "redact_log_text"))
        mask = _MASK
        fake_bearer = bearer
        redacted = privacy.redact_known_secrets("tok=" + opaque + " hdr=" + fake_bearer)
        self.assertEqual(redacted, "tok=" + mask + " hdr=" + fake_bearer)
        self.assertNotIn(opaque, redacted)
        code = "import sys; sys.stderr.write(" + repr("subprocess-ctx " + opaque) + "); sys.exit(1)"
        result = run_subprocess_adapter([sys.executable, '-c', code], '', timeout_s=10.0)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertIn("subprocess-ctx " + mask, result["stderr"])
        self.assertNotIn(opaque, result["stderr"])
        self.assertIn("subprocess-ctx " + mask, result["error"])
        self.assertNotIn(opaque, result["error"])
        verdict = autopsy.classify_failure(1, "boom-ctx " + opaque)
        summary = verdict.summary
        self.assertIn("boom-ctx " + mask, summary)
        self.assertNotIn(opaque, summary)
        log_redacted = privacy.redact_log_text("log-ctx " + opaque + " " + fake_bearer)
        self.assertTrue(log_redacted.startswith("log-ctx "))
        self.assertIn("log-ctx ", log_redacted)
        self.assertNotIn(opaque, log_redacted)
        self.assertNotIn(fake_bearer, log_redacted)
        self.assertNotIn("fixture-token-9999", log_redacted)
        self.assertIn(mask, log_redacted)

    def test_detect_suspected_secrets_non_mutating_and_deduplicated(self):
        self.assertTrue(hasattr(privacy, "detect_suspected_secrets"))
        pem = "-" * 5 + "BEGIN RSA KEY" + "-" * 5 + "\nMIIFAKEKEYDATA\n" + "-" * 5 + "END RSA KEY" + "-" * 5
        bearer = "Bear" + "er " + "fixture-token-9999"
        ts_host = "node1.example." + "ts" + ".net"
        ip = ".".join(("192", "168", "42", "7"))
        ip6 = "fd00" + ":" * 2 + "1"
        self.assertEqual(privacy.detect_suspected_secrets(":" * 2 + "1"), [])
        text = pem + " " + bearer + " " + ts_host + " " + ip + " " + ip6
        original = text[:]
        findings = privacy.detect_suspected_secrets(text)
        self.assertEqual(text, original)
        self.assertIsInstance(findings, list)
        pairs = {(item["kind"], item["offset"]) for item in findings}
        self.assertIn(("pem", text.index(pem)), pairs)
        self.assertIn(("token", text.index(bearer)), pairs)
        self.assertIn(("tailscale_host", text.index(ts_host)), pairs)
        self.assertIn(("private_ipv4", text.index(ip)), pairs)
        self.assertIn(("private_ipv6", text.index(ip6)), pairs)
        kinds = {item["kind"] for item in findings}
        self.assertEqual(kinds, {"pem", "token", "tailscale_host", "private_ipv4", "private_ipv6"})
        self.assertEqual(findings, sorted(findings, key=lambda item: (item["offset"], item["kind"])))
        self.assertEqual(len(findings), len(pairs))
        for item in findings:
            self.assertEqual(set(item.keys()), {"kind", "offset"})
        dumped = json.dumps(findings)
        for value in (pem, bearer, ts_host, ip, ip6):
            self.assertNotIn(value, dumped)
        capped = privacy.detect_suspected_secrets(text, max_findings=2)
        self.assertEqual(len(capped), 2)
        self.assertEqual(capped, findings[:2])
        self.assertEqual(text, original)


if __name__ == "__main__":
    unittest.main()
