"""Real-boundary tests for local OpenAI-compatible HTTP lane (text, vision, failover, guards)."""
from __future__ import annotations

import base64
import json
import struct
import threading
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sov_agent_lite.resilience import LOCAL_UNAVAIL_BACKOFF_S, classify_quota_backoff_s
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane


def _png_1x1() -> bytes:
    def _chk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + _chk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + _chk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + _chk(b"IEND", b"")


class LocalHttpLaneTests(unittest.TestCase):
    def test_lane_spec_validation_and_guards(self) -> None:
        lane = LaneSpec(client="local", service="aule", model="qwen4-35b-a3b", endpoint="http://127.0.0.1:8070/v1")
        self.assertEqual(lane.family, "local")
        for bad in ("", "ftp://127.0.0.1:8070", "http://user:pass@127.0.0.1:8070/v1", "not-a-url"):
            with self.assertRaises(ValueError):
                LaneSpec(client="local", service="aule", model="qwen4", endpoint=bad)
        with self.assertRaises(ValueError):
            LaneSpec(client="codex", service="sub", model="gpt-6.2-sol", endpoint="http://127.0.0.1:8070/v1")
        with self.assertRaises(ValueError):
            build_vendor_argv("local", "qwen4")
        res = execute_vendor_lane(lane, "hi", resume_session_id="sess_12345678")
        self.assertFalse(res["ok"])
        self.assertIn("local_lane_stateless_only", res["error"])

    def test_real_http_vision_redirect_refusal_and_failover(self) -> None:
        state = {"mode": "ok", "seen": []}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args) -> None:
                pass

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
                state["seen"].append((self.path, body))
                if state["mode"] == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:9/evil")
                    self.end_headers()
                    return
                if state["mode"] == "drop":
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(b"a\r\n{")
                    return
                if state["mode"] == "503":
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b"loading model")
                    return
                resp = json.dumps({"choices": [{"message": {"content": "Red left, blue right."}}], "usage": {"prompt_tokens": 55, "completion_tokens": 22}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(resp)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ep = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            local_lane = LaneSpec(client="local", service="aule", model="qwen4-35b-a3b", endpoint=ep, review_tier="standard")
            codex_lane = LaneSpec(client="codex", service="sub", model="gpt-6.2-sol", review_tier="top")
            att = [{"mime": "image/png", "data_b64": base64.b64encode(_png_1x1()).decode()}]

            def exec_hybrid(lane, prompt, timeout_s, on_spawn, **kw):
                if lane.client == "local":
                    return execute_vendor_lane(lane, prompt, timeout_s=timeout_s, attachments=kw.get("attachments") or ())
                return {"ok": True, "state": "done", "answer": "codex-fallback"}

            store = RouterStore(
                ":memory:", [local_lane, codex_lane], executor=exec_hybrid,
                caller_policies={"publishing": {"allowed_clients": ["local", "codex"], "allow_workspace": False}},
                aliases={"publishing_alt_text": [{"client": "local", "model": "qwen4-35b-a3b"}, {"client": "codex", "model": "gpt-6.2-sol"}]},
            )
            try:
                st, r1 = store.submit_call("publishing", "Describe colors", select={"alias": "publishing_alt_text"}, attachments=att, wait_s=5.0)
                self.assertEqual((st, r1["state"], r1["family"], r1["answer"], r1["input_tokens"], r1["output_tokens"]), (200, "done", "local", "Red left, blue right.", 55, 22))
                path, sent = state["seen"][0]
                self.assertEqual(path, "/v1/chat/completions")
                self.assertTrue(sent["messages"][0]["content"][1]["image_url"]["url"].startswith("data:image/png;base64,"))

                state["mode"] = "redirect"
                r_redir = execute_vendor_lane(local_lane, "hi")
                self.assertFalse(r_redir["ok"])
                self.assertIn("http_302", r_redir["error"])

                state["mode"] = "drop"
                r_drop = execute_vendor_lane(local_lane, "hi")
                self.assertFalse(r_drop["ok"])
                self.assertIn("local_http_error", r_drop["error"])

                state["mode"] = "503"
                _, r2 = store.submit_call("publishing", "Describe again", select={"alias": "publishing_alt_text"}, attachments=att, wait_s=5.0)
                self.assertEqual((r2["state"], r2["family"]), ("failed", "local"))
                self.assertEqual(classify_quota_backoff_s(r2["error"]), LOCAL_UNAVAIL_BACKOFF_S)
                self.assertIsNotNone(store.capacity_snapshot()["lanes"][local_lane.key]["paused_until"])

                _, r3 = store.submit_call("publishing", "Describe failover", select={"alias": "publishing_alt_text"}, attachments=att, wait_s=5.0)
                self.assertEqual((r3["state"], r3["family"], r3["answer"]), ("done", "openai", "codex-fallback"))
            finally:
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
