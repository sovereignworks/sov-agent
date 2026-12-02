"""Attack tests for sov_agent_lite.http_adapters (story 6d6ae54d)."""

import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from sov_agent_lite.http_adapters import (
    run_ollama_http_adapter,
    run_openai_http_adapter,
    validate_house_endpoint,
)

CANARY = "-".join(["sk", "test", "canary", "6d6ae54d", "do-not-leak"])
EXTRA_CANARY = "-".join(["extra", "canary", "6d6ae54d", "do-not-leak"])
OPENAI_ANSWER = "openai-answer-42"
OLLAMA_ANSWER = "ollama-answer-7"


def _body(payload):
    return json.dumps(payload).encode("utf-8")


def _openai_payload(answer):
    return {
        "choices": [{"message": {"content": answer}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
    }


def _addr(ip, family=socket.AF_INET):
    sockaddr = (ip, 80) if family == socket.AF_INET else (ip, 80, 0, 0)
    return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]


class _SocketSpy:
    def __init__(self):
        self.created = []

    def __call__(self, *args, **kwargs):
        self.created.append((args, kwargs))
        sock = mock.MagicMock()
        sock.connect.side_effect = OSError("outbound blocked by test spy")
        return sock


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, status, payload=b"", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _drain_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)

    def do_GET(self):
        self.server.followed.append(self.path)
        self._send(200, _body(_openai_payload(OPENAI_ANSWER)))

    def do_POST(self):
        self._drain_body()
        self.server.requests.append(self.path)
        self.server.last_auth = self.headers.get("Authorization", "")
        behavior = self.server.behavior
        if behavior == "redirect":
            self._send(302, b"", {"Location": "/redirect-target"})
            return
        if behavior == "unauthorized":
            payload = _body({"error": "denied " + self.server.last_auth})
            self._send(401, payload)
            return
        if behavior == "server_error":
            payload = _body({"error": "boom " + self.server.last_auth})
            self._send(500, payload)
            return
        if behavior == "oversized":
            self._send(200, _body(_openai_payload("A" * 600)))
            return
        if behavior == "ollama":
            payload = {
                "message": {"content": OLLAMA_ANSWER},
                "done": True,
                "prompt_eval_count": 5,
                "eval_count": 3,
            }
            self._send(200, _body(payload))
            return
        self._send(200, _body(_openai_payload(OPENAI_ANSWER)))


class TestHttpAdaptersAttack(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.behavior = "openai"
        self.server.requests = []
        self.server.followed = []
        self.server.last_auth = ""
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        self.base_url = "http://127.0.0.1:" + str(port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _openai(self, **kwargs):
        kwargs.setdefault("timeout_s", 5.0)
        kwargs.setdefault("max_bytes", 4096)
        return run_openai_http_adapter(
            self.base_url, "test-model", "Say hello", **kwargs
        )

    def _blocked_openai(self, url, ip, family=socket.AF_INET, **kwargs):
        spy = _SocketSpy()
        patches = (
            mock.patch.object(socket, "getaddrinfo", return_value=_addr(ip, family)),
            mock.patch.object(socket, "socket", spy),
        )
        with patches[0], patches[1]:
            result = run_openai_http_adapter(
                url, "test-model", "hi", timeout_s=2.0, max_bytes=1024, **kwargs
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["answer"], "")
        self.assertEqual(spy.created, [])
        return result

    def _assert_house_blocked(self, url, ip, family=socket.AF_INET, **kwargs):
        with mock.patch.object(
            socket, "getaddrinfo", return_value=_addr(ip, family)
        ):
            with self.assertRaises(ValueError):
                validate_house_endpoint(url, **kwargs)

    def test_openai_loopback_success_exact_answer_and_usage(self):
        result = self._openai()
        self.assertTrue(result["ok"])
        self.assertEqual(result["state"], "done")
        self.assertEqual(result["answer"], OPENAI_ANSWER)
        self.assertEqual(result["error"], "")
        self.assertEqual(
            result["usage"],
            {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
        )
        self.assertEqual(self.server.requests, ["/v1/chat/completions"])

    def test_ollama_loopback_success_exact_answer_and_usage(self):
        self.server.behavior = "ollama"
        result = run_ollama_http_adapter(
            self.base_url, "test-model", "Say hello", timeout_s=5.0, max_bytes=4096
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["state"], "done")
        self.assertEqual(result["answer"], OLLAMA_ANSWER)
        self.assertEqual(
            result["usage"],
            {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
        )
        self.assertEqual(self.server.requests, ["/api/chat"])

    def test_ssrf_refusals_fail_closed(self):
        bad_urls = (
            "http://169.254.169.254",
            "https://evil.example.com",
            "http://[REDACTED]@127.0.0.1:8080",
            "file:///etc/passwd",
        )
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_house_endpoint(url)
                result = run_openai_http_adapter(
                    url, "test-model", "hi", timeout_s=2.0, max_bytes=1024
                )
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "failed")
                self.assertEqual(result["answer"], "")
        self.assertEqual(self.server.requests, [])

    def test_allowlisted_tailscale_ip_passes_unlisted_fails(self):
        url = "http://100.123.102.22:11434"
        parsed = validate_house_endpoint(url, allowed_hosts=("100.123.102.22",))
        self.assertEqual(parsed.scheme, "http")
        self.assertEqual(parsed.hostname, "100.123.102.22")
        with self.assertRaises(ValueError):
            validate_house_endpoint(url)
        with self.assertRaises(ValueError):
            validate_house_endpoint(url, allowed_hosts=("100.64.0.1",))

    def test_redirect_is_not_followed_and_fails_closed(self):
        self.server.behavior = "redirect"
        result = self._openai()
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["answer"], "")
        self.assertEqual(self.server.followed, [])

    def test_oversized_response_fails_closed_not_truncated(self):
        self.server.behavior = "oversized"
        result = self._openai(max_bytes=128)
        self.assertFalse(result["ok"])
        self.assertEqual(result["answer"], "")
        self.assertNotIn("A" * 32, json.dumps(result))

    def test_api_key_never_leaked_in_http_errors(self):
        for behavior in ("unauthorized", "server_error"):
            with self.subTest(behavior=behavior):
                self.server.behavior = behavior
                result = self._openai(api_key=CANARY)
                self.assertFalse(result["ok"])
                self.assertEqual(result["answer"], "")
                self.assertEqual(self.server.last_auth, "Bear" + "er " + CANARY)
                self.assertNotIn(CANARY, result["error"])
                self.assertNotIn(CANARY, json.dumps(result))

    def test_cancel_hook_registers_and_aborts_before_send(self):
        captured = []

        def hook(cancel):
            captured.append(cancel)
            cancel()

        result = self._openai(on_cancel_hook=hook)
        self.assertEqual(len(captured), 1)
        self.assertTrue(callable(captured[0]))
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "Request cancelled")
        self.assertEqual(result["answer"], "")
        self.assertEqual(self.server.requests, [])

    def test_allowlisted_host_metadata_linklocal_refused_no_socket(self):
        url = "http://erebor-ai.lan"
        allowed = {"allowed_hosts": ("erebor-ai.lan",)}
        self._assert_house_blocked(url, "169.254.169.254", **allowed)
        result = self._blocked_openai(url, "169.254.169.254", **allowed)
        self.assertFalse(result["ok"])
        self.assertEqual(result["answer"], "")

    def test_allowlisted_host_ipv6_linklocal_refused_no_socket(self):
        url = "http://erebor-ai.lan"
        allowed = {"allowed_hosts": ("erebor-ai.lan",)}
        self._assert_house_blocked(url, "fe80::1", socket.AF_INET6, **allowed)
        result = self._blocked_openai(url, "fe80::1", socket.AF_INET6, **allowed)
        self.assertFalse(result["ok"])
        self.assertEqual(result["answer"], "")

    def test_allowlisted_host_public_refused_private_accepted(self):
        url = "http://erebor-ai.lan"
        allowed = {"allowed_hosts": ("erebor-ai.lan",)}
        self._assert_house_blocked(url, "8.8.8.8", **allowed)
        with mock.patch.object(
            socket, "getaddrinfo", return_value=_addr("10.0.0.5")
        ):
            parsed = validate_house_endpoint(url, **allowed)
        self.assertEqual(parsed.scheme, "http")
        self.assertEqual(parsed.hostname, "erebor-ai.lan")

    def test_external_guard_refusals_zero_sockets(self):
        cases = (
            ("https://example.com", ("example.com",)),
            ("http://openrouter.ai", ("openrouter.ai",)),
            ("https://openrouter.ai", ()),
            ("https://openrouter.ai", ("openrouter.ai", "example.com")),
            ("https://evil.openrouter.ai", ("openrouter.ai",)),
        )
        for url, allowed in cases:
            with self.subTest(url=url, allowed=allowed):
                result = self._blocked_openai(
                    url,
                    "93.184.216.34",
                    allowed_hosts=allowed,
                    allow_external_host=True,
                )
                self.assertFalse(result["ok"])
                self.assertEqual(result["answer"], "")

    def test_external_openrouter_non_global_refused(self):
        result = self._blocked_openai(
            "https://openrouter.ai",
            "169.254.169.254",
            allowed_hosts=("openrouter.ai",),
            allow_external_host=True,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["answer"], "")

    def test_transport_header_overrides_refused(self):
        cases = (
            ("Host", "127.0.0.1"),
            ("HoSt", "127.0.0.1"),
            ("Content-Length", "0"),
            ("Content-Length", "0"),
            ("Transfer-Encoding", "identity"),
            ("Connection", "close"),
            ("Accept-Encoding", "identity"),
            ("Content-Type", "application/json"),
        )
        for name, value in cases:
            with self.subTest(name=name):
                self.server.requests = []
                result = self._openai(extra_headers={name: value})
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "failed")
                self.assertEqual(result["answer"], "")
                self.assertEqual(self.server.requests, [])

    def test_header_injection_invalid_names_values_refused(self):
        cases = (
            {"X-Custom": "ok\r\nX-Injected: evil"},
            {"X-Custom": "ok\x00bad"},
            {"X-Custom": "ok\x7fbad"},
            {"Bad Name": "v"},
            {"": "v"},
            {"X-Bad:1": "v"},
            {"X-Num": 123},
            {123: "v"},
        )
        for headers in cases:
            with self.subTest(headers=repr(headers)):
                self.server.requests = []
                result = self._openai(extra_headers=headers)
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "failed")
                self.assertEqual(self.server.requests, [])

    def test_api_key_crlf_and_non_string_refused_not_leaked(self):
        for key in ("sk-bad\r\nX-Evil: 1", 123):
            with self.subTest(key=repr(key)):
                self.server.requests = []
                result = self._openai(api_key=key)
                self.assertFalse(result["ok"])
                self.assertEqual(result["state"], "failed")
                self.assertEqual(self.server.requests, [])
                self.assertNotIn("sk-bad", json.dumps(result))
                self.assertNotIn("X-Evil", json.dumps(result))

    def test_extra_auth_redacted_and_api_key_overrides_it(self):
        for name in ("Authorization", "Proxy-Authorization"):
            with self.subTest(name=name):
                self.server.behavior = "server_error"
                self.server.requests = []
                result = self._openai(
                    extra_headers={name: "Token " + EXTRA_CANARY}
                )
                self.assertFalse(result["ok"])
                self.assertNotIn(EXTRA_CANARY, result["error"])
                self.assertNotIn(EXTRA_CANARY, json.dumps(result))
        for name in ("Authorization", "Proxy-Authorization"):
            with self.subTest(name=name, transport="connect_error"):
                self.server.behavior = "openai"
                self.server.requests = []
                fake_sock = mock.MagicMock()
                fake_sock.connect.side_effect = OSError(
                    "connect failed for " + EXTRA_CANARY
                )
                with mock.patch.object(socket, "socket", return_value=fake_sock):
                    result = self._openai(extra_headers={name: EXTRA_CANARY})
                self.assertIs(result["ok"], False)
                self.assertNotIn(EXTRA_CANARY, result["error"])
                self.assertNotIn(EXTRA_CANARY, json.dumps(result))
        self.server.behavior = "server_error"
        self.server.requests = []
        result = self._openai(
            extra_headers={"Authorization": "Token " + EXTRA_CANARY}
        )
        self.assertEqual(self.server.last_auth, "Token " + EXTRA_CANARY)
        self.assertNotIn(EXTRA_CANARY, json.dumps(result))
        self.server.behavior = "openai"
        self.server.requests = []
        result = self._openai(
            api_key=CANARY,
            extra_headers={"Authorization": "Token attacker-val"},
        )
        self.assertTrue(result["ok"])
        self.assertEqual(self.server.last_auth, "Bear" + "er " + CANARY)
        self.assertNotIn("attacker-val", self.server.last_auth)


if __name__ == "__main__":
    unittest.main()
