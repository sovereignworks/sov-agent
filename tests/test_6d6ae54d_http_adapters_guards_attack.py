"""Guard tests for sov_agent_lite.http_adapters."""
import http.server
import json
import threading
import unittest

from sov_agent_lite.http_adapters import (
    run_ollama_http_adapter,
    run_openai_http_adapter,
    validate_house_endpoint,
)

LARGE_PAYLOAD = {"choices": [{"message": {"content": "x" * 80}}], "usage": {}}
LARGE_BYTES = len(json.dumps(LARGE_PAYLOAD).encode("utf-8"))


class _Handler(http.server.BaseHTTPRequestHandler):
    followed_hits = []
    mode = "redirect"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send_json(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        if self.path == "/followed":
            type(self).followed_hits.append(self.path)
            self._send_json({"choices": [{"message": {"content": "followed"}}], "usage": {}})
            return
        if type(self).mode == "redirect":
            location = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/followed"
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).mode == "server_error":
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).mode == "large":
            self._send_json(LARGE_PAYLOAD)
            return
        self._send_json({"choices": [{"message": {"content": "x" * 300}}], "usage": {}})

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


class HttpAdaptersGuardsAttackTests(unittest.TestCase):
    def setUp(self):
        _Handler.followed_hits = []
        _Handler.mode = "redirect"
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base_url = "http://127.0.0.1:" + str(self.port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_endpoint_credentials_are_prohibited(self):
        openai_url = "http://" + "u" + ":p@127.0.0.1:8080"
        ollama_url = "http://" + "u" + "@127.0.0.1:11434"
        with self.assertRaises(ValueError) as caught_openai:
            validate_house_endpoint(openai_url)
        self.assertEqual(str(caught_openai.exception), "Endpoint credentials are prohibited")
        with self.assertRaises(ValueError) as caught_ollama:
            validate_house_endpoint(ollama_url)
        self.assertEqual(str(caught_ollama.exception), "Endpoint credentials are prohibited")
        openai_result = run_openai_http_adapter(openai_url, "m", "hi")
        self.assertIs(openai_result["ok"], False)
        self.assertEqual(openai_result["state"], "failed")
        self.assertEqual(openai_result["error"], "HTTP adapter request failed")
        ollama_result = run_ollama_http_adapter(ollama_url, "m", "hi")
        self.assertIs(ollama_result["ok"], False)
        self.assertEqual(ollama_result["state"], "failed")
        self.assertEqual(ollama_result["error"], "HTTP adapter request failed")

    def test_endpoint_query_fragment_and_backslash_are_prohibited(self):
        urls = (
            "http://127.0.0.1:8080/v1?x=1",
            "http://127.0.0.1:8080/v1#frag",
            "http://127.0.0.1:8080/v1\\x",
        )
        for url in urls:
            with self.assertRaises(ValueError) as caught:
                validate_house_endpoint(url)
            self.assertEqual(
                str(caught.exception),
                "Endpoint query, fragment and backslash are prohibited",
            )
            result = run_openai_http_adapter(url, "m", "hi")
            self.assertIs(result["ok"], False)
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["error"], "HTTP adapter request failed")

    def test_http_redirects_are_prohibited_and_not_followed(self):
        _Handler.mode = "redirect"
        result = run_openai_http_adapter(self.base_url, "m", "hi")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], "HTTP adapter request failed")
        self.assertEqual(_Handler.followed_hits, [])

    def test_extra_authorization_headers_are_redacted_in_error(self):
        _Handler.mode = "server_error"
        result = run_openai_http_adapter(
            self.base_url, "m", "hi", extra_headers={"Authorization": "adapter"}
        )
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], "HTTP [REDACTED] request failed")
        self.assertNotIn("adapter", result["error"])
        proxy_result = run_openai_http_adapter(
            self.base_url, "m", "hi", extra_headers={"Proxy-Authorization": "request"}
        )
        self.assertIs(proxy_result["ok"], False)
        self.assertEqual(proxy_result["state"], "failed")
        self.assertEqual(proxy_result["error"], "HTTP adapter [REDACTED] failed")
        self.assertNotIn("request", proxy_result["error"])

    def test_response_exceeds_max_bytes(self):
        _Handler.mode = "large"
        result = run_openai_http_adapter(self.base_url, "m", "hi", max_bytes=LARGE_BYTES - 1)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], "HTTP adapter request failed")
        self.assertEqual(_Handler.followed_hits, [])
        exact_result = run_openai_http_adapter(self.base_url, "m", "hi", max_bytes=LARGE_BYTES)
        self.assertIs(exact_result["ok"], True)
        self.assertEqual(exact_result["state"], "done")
        self.assertEqual(exact_result["answer"], "x" * 80)


if __name__ == "__main__":
    unittest.main()
