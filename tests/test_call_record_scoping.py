"""Tests for caller-scoped call-record lookups across all call-id HTTP paths."""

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


class CallRecordScopingTests(unittest.TestCase):
    def test_all_call_id_paths_enforce_caller_scope(self) -> None:
        lanes = [LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna")]
        store = RouterStore(
            ":memory:", lanes,
            executor=lambda *_a, **_kw: {"ok": True, "state": "done", "answer": "ok", "error": ""},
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
            cid = created["id"]
            not_found = (404, {"ok": False, "error": "not_found"})
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-owner")[0], 200)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-owner")[0], 200)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-other"), not_found)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-other"), not_found)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-other", method="DELETE"), not_found)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}/attestation", token="tok-rev")[0], 200)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-rev"), not_found)
            self.assertEqual(_http_json(f"{base}/v1/calls/{cid}", token="tok-rev", method="DELETE"), not_found)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
