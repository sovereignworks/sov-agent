"""Tests for narrow output filtering, redacted count reporting, and caller-scoped lookups."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from sov_agent_lite.privacy import redact_with_count
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


def _http_json(url: str, *, token: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        payload = json.loads(exc.read().decode("utf-8"))
        exc.close()
        return int(exc.code), payload


class CallLookupAndHygieneTests(unittest.TestCase):
    def test_ordinary_code_names_preserved_and_real_shapes_filtered(self) -> None:
        keep_lines = (
            "def sk_make_list_of_things(x): return x",
            "task-sk-learning-rate-scheduler",
            "import ghp_helper_functions",
            "sk-2026-12-25-release-candidate-1",
            "Bearer of bad news",
        )
        for text in keep_lines:
            with self.subTest(keep=text):
                self.assertEqual(redact_with_count(text), (text, 0))

        gh36 = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        gho36 = "gho_" + "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2"
        pat = "github_pat_" + ("A1" * 11) + "_" + ("b2" * 29) + "C"
        sk_real = "sk-" + "9xK2mP7qR4tV8wY1zB5n"
        sk_proj = "sk-proj-" + "A9b8C7d6E5f4G3h2J1k0L"
        sk_ant = "sk-ant-" + "api03-Z1y2X3w4V5u6T7s8R9q0"
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.AbCdEfGhIjKlMnOpQrStUvWxYz"
        akia = "AKIA" + "0123456789ABCDEF"
        xox = "xoxb-" + "1234567890-abcdef1234"
        for tok in (gh36, gho36, pat, sk_real, sk_proj, sk_ant, jwt_tok, akia, xox):
            with self.subTest(shape=tok[:10]):
                cleaned, cnt = redact_with_count(f"val={tok}")
                self.assertEqual(cleaned, "val=[REDACTED]")
                self.assertEqual(cnt, 1)

    def test_http_response_reports_redacted_count_and_preserves_code(self) -> None:
        gh36 = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        lanes = [LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna")]
        store = RouterStore(
            ":memory:",
            lanes,
            executor=lambda *_a, **_kw: {
                "ok": True, "state": "done",
                "answer": f"def sk_make_list_of_things(x): pass\nval={gh36}", "error": "",
            },
            caller_policies={"owner": {}, "other": {}, "reviewer": {"allow_attestation_read": True}},
        )
        srv = create_server(store, {"tok-owner": "owner", "tok-other": "other", "tok-rev": "reviewer"})
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            st, created = _http_json(
                f"{base}/v1/calls", token="tok-owner", method="POST",
                body={"prompt": "hi", "select": {"client": "codex"}, "wait_s": 5.0},
            )
            self.assertEqual(st, 200)
            self.assertIn("def sk_make_list_of_things(x)", created["answer"])
            self.assertNotIn(gh36, created["answer"])
            self.assertEqual(created["redacted"], 1)

            cid = created["id"]
            not_found = (404, {"ok": False, "error": "not_found"})
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-other"), not_found)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-rev")[0], 200)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
