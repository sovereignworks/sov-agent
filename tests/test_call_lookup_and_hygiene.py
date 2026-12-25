"""Tests for caller-scoped call-record lookups and answer output filtering."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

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
    def test_all_call_id_paths_scoped_and_answer_filtered(self) -> None:
        sample_a = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
        sample_b = "sk-" + "abcdefghijklmnopqrstuvwxyz0123456789"
        sample_c = "Bearer " + "opaque_token_value_123456"
        sample_d = "AKIA" + "0123456789ABCDEF"
        sample_e = "xoxb-" + "1234567890-abcdef1234"
        lanes = [LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna")]

        def _exec(lane, prompt, timeout_s, on_spawn, **kw):
            return {
                "ok": True,
                "state": "done",
                "answer": f"ok {sample_a} {sample_b} {sample_c} {sample_d} {sample_e} keep_plain_text",
                "error": "",
            }

        store = RouterStore(
            ":memory:", lanes, executor=_exec,
            caller_policies={"owner": {}, "other": {}, "reviewer": {"allow_attestation_read": True}},
        )
        srv = create_server(store, {"tok-owner": "owner", "tok-other": "other", "tok-rev": "reviewer"})
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            st, created = _http_json(
                f"{base}/v1/calls", token="tok-owner", method="POST",
                body={"prompt": "hi", "select": {"client": "codex"}, "wait_s": 5.0},
            )
            self.assertEqual(st, 200)
            cid = created["id"]
            ans = created["answer"]
            self.assertIn("keep_plain_text", ans)
            for raw in (sample_a, sample_b, sample_d, sample_e, "opaque_token_value_123456"):
                self.assertNotIn(raw, ans)
            self.assertIn("[REDACTED]", ans)

            # Stored DB row itself is already filtered.
            raw_db_ans = store._conn.execute("SELECT answer FROM runs WHERE id=?", (cid,)).fetchone()["answer"]
            for raw in (sample_a, sample_b, sample_d, sample_e, "opaque_token_value_123456"):
                self.assertNotIn(raw, raw_db_ans)

            # Owner gets 200 on GET and GET /attestation.
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-owner")[0], 200)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-owner")[0], 200)

            # Regular non-owner gets identical 404 on every call-id path.
            expected_404 = (404, {"ok": False, "error": "not_found"})
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-other"), expected_404)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-other"), expected_404)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-other", method="DELETE"), expected_404)

            # Explicit review caller reads attestation only (never call body or cancel).
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-rev")[0], 200)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-rev"), expected_404)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-rev", method="DELETE"), expected_404)

            # Pre-existing unfiltered DB row is also filtered on read.
            store._conn.execute("UPDATE runs SET answer=? WHERE id=?", (f"legacy {sample_a}", cid))
            _, read_back = _http_json(f"{base}/v1/calls/{cid}", token="tok-owner")
            self.assertNotIn(sample_a, read_back["answer"])
            self.assertIn("[REDACTED]", read_back["answer"])
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
