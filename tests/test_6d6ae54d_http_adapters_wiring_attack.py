"""HTTP adapter wiring attack tests."""
import contextlib
import http.client
import inspect
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from sov_agent_lite.http_adapters import run_openai_http_adapter
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server

class _StubHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.path == "/v1/chat/completions":
            payload = {"choices": [{"message": {"content": "openai-ok"}}]}
        elif self.path == "/api/chat":
            payload = {"message": {"content": "ollama-ok"}, "done": True}
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args): return

def _post_call(port, token, payload):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(
            "POST",
            "/v1/calls",
            body=json.dumps(payload),
            headers={
                "Authorization": "Bear" + "er " + token,
                "Content-Type": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
        return status, json.loads(raw.decode()) if raw else {}
    finally:
        conn.close()

class HttpAdaptersWiringAttackTests(unittest.TestCase):
    def test_openai_and_ollama_http_lanes_route_through_http_adapters_end_to_end(self):
        self.assertIn("adapter_kind", inspect.signature(LaneSpec).parameters)
        self.assertIn("allowed_hosts", inspect.signature(LaneSpec).parameters)
        with contextlib.ExitStack() as stack:
            tmp = stack.enter_context(tempfile.TemporaryDirectory())
            stub = HTTPServer(("127.0.0.1", 0), _StubHandler)
            stack.callback(stub.server_close)
            stub_port = stub.server_address[1]
            stub_thread = threading.Thread(target=stub.serve_forever, daemon=True)
            stub_thread.start()
            stack.callback(stub_thread.join)
            stack.callback(stub.shutdown)
            endpoint = f"http://127.0.0.1:{stub_port}"
            lanes = [
                LaneSpec(
                    client="openai-client",
                    service="openai-svc",
                    model="m-openai",
                    family="gpt",
                    is_local=True,
                    endpoint_url=endpoint,
                    adapter_kind="openai-http",
                ),
                LaneSpec(
                    client="ollama-client",
                    service="ollama-svc",
                    model="m-ollama",
                    family="llama",
                    is_local=True,
                    endpoint_url=endpoint,
                    adapter_kind="ollama-http",
                ),
            ]
            store = RouterStore(str(Path(tmp) / "router.db"), lanes)
            stack.callback(store.close)
            server = create_server(store, {"attack-token": "alice"}, "127.0.0.1", 0)
            stack.callback(server.server_close)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            status, run = _post_call(
                port,
                "attack-token",
                {
                    "prompt": "hello openai",
                    "select": {"client": "openai-client"},
                    "wait_s": 15.0,
                    "timeout_s": 15.0,
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(run.get("state"), "done")
            self.assertEqual(run.get("answer"), "openai-ok")
            status, run = _post_call(
                port,
                "attack-token",
                {
                    "prompt": "hello ollama",
                    "select": {"client": "ollama-client"},
                    "wait_s": 15.0,
                    "timeout_s": 15.0,
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(run.get("state"), "done")
            self.assertEqual(run.get("answer"), "ollama-ok")

    def test_unallowlisted_house_host_refused_and_extra_headers_auth_redacted(self):
        self.assertIn("adapter_kind", inspect.signature(LaneSpec).parameters)
        self.assertIn("allowed_hosts", inspect.signature(LaneSpec).parameters)
        with self.assertRaises(PermissionError):
            LaneSpec(
                client="c1",
                service="s1",
                model="m1",
                family="f1",
                is_local=True,
                endpoint_url="http://erebor-ai.lan/v1",
                adapter_kind="openai-http",
                allowed_hosts=(),
            )
        allowed = LaneSpec(
            client="c1",
            service="s1",
            model="m1",
            family="f1",
            is_local=True,
            endpoint_url="http://erebor-ai.lan/v1",
            adapter_kind="openai-http",
            allowed_hosts=("erebor-ai.lan",),
        )
        self.assertEqual(allowed.allowed_hosts, ("erebor-ai.lan",))
        with self.assertRaises(ValueError):
            LaneSpec(
                client="c1",
                service="s1",
                model="m1",
                family="f1",
                is_local=True,
                endpoint_url="http://erebor-ai.lan/v1",
                adapter_kind="bogus",
                allowed_hosts=("erebor-ai.lan",),
            )
        secret_val = "s3cr3t-attack-value-6d6ae54d"
        seen = []
        class _EchoHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                auth_hdr = self.headers.get("Authorization") or ""
                seen.append(auth_hdr)
                body = f'upstream error with {auth_hdr}'.encode()
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, fmt, *args): return
        with contextlib.ExitStack() as stack:
            stub = HTTPServer(("127.0.0.1", 0), _EchoHandler)
            stack.callback(stub.server_close)
            stub_port = stub.server_address[1]
            stub_thread = threading.Thread(target=stub.serve_forever, daemon=True)
            stub_thread.start()
            stack.callback(stub_thread.join)
            stack.callback(stub.shutdown)
            result = run_openai_http_adapter(f'http://127.0.0.1:{stub_port}', 'm1', 'hi', extra_headers={'Authorization': 'Bear' + 'er ' + secret_val})
            self.assertEqual(seen, ['Bear' + 'er ' + secret_val])
            self.assertEqual(result['state'], 'failed')
            self.assertTrue(bool(result.get('error')))
            self.assertNotIn(secret_val, str(result))
            self.assertNotIn(secret_val, result['error'])
        bad = run_openai_http_adapter(
            "http://127.0.0.1:1", "m1", "hi",
            extra_headers={"Authorization": secret_val, "X-Attack": "bad\r\nvalue"},
        )
        self.assertIsInstance(bad, dict)
        self.assertNotIn(secret_val, str(bad))
        self.assertNotIn(secret_val, str(bad.get("error", "")))

if __name__ == "__main__":
    unittest.main()
