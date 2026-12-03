"""Redirect error tests for sov_agent_lite.http_adapters."""
import http.server
import json
import threading
import unittest

from sov_agent_lite.http_adapters import run_openai_http_adapter


class _Handler(http.server.BaseHTTPRequestHandler):
    followed_hits = []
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
        location = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/followed"
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


class HttpAdaptersRedirectErrorAttackTests(unittest.TestCase):
    def setUp(self):
        _Handler.followed_hits = []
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

    def test_http_redirects_return_specific_prohibited_error_and_are_not_followed(self):
        result = run_openai_http_adapter(self.base_url, "m", "hi")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], "HTTP redirects are prohibited")
        self.assertEqual(_Handler.followed_hits, [])


if __name__ == "__main__":
    unittest.main()
