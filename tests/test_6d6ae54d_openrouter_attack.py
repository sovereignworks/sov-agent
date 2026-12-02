import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sov_agent_lite.http_adapters as http_adapters_mod
import sov_agent_lite.openrouter as openrouter_mod
from sov_agent_lite.openrouter import MAX_OPENROUTER_CAP_MICROS
from sov_agent_lite.openrouter import OpenRouterConfig
from sov_agent_lite.openrouter import execute_openrouter

_KEY_NAME = "OPENROUTER_API_KEY"
_KEY_VALUE = "".join(["sk-or-", "test-", "00000000"])
_ENV_VALUE = "".join(["env-", "must-", "be-refused"])
_SENTINEL = "".join(["http-", "sentinel-", "ok"])


def _config(path, cap=1000000, enabled=True):
    return OpenRouterConfig(
        enabled=enabled, api_key_file=str(path), budget_cap_micros=cap
    )


class OpenRouterAttackTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self._dir = Path(self._tmp.name)
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        os.environ.pop(_KEY_NAME, None)

    def _key_file(self, mode):
        path = self._dir / ("key_" + format(mode, "o") + ".txt")
        path.write_text(_KEY_VALUE, encoding="utf-8")
        path.chmod(mode)
        return path

    def _custom_key_file(self, name, content):
        path = self._dir / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o400)
        return path

    def _fake_http(self, captured):
        def _http(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return _SENTINEL

        return _http

    def _failing_http(self):
        def _http(*args, **kwargs):
            raise ValueError("boom " + _KEY_VALUE)

        return _http

    def _real_transport(self, path, endpoint, ip):
        dns_calls = []
        socket_calls = []

        class _FakeSocket:
            def settimeout(self, *args, **kwargs):
                return None

            def setsockopt(self, *args, **kwargs):
                return None

            def setblocking(self, *args, **kwargs):
                return None

            def connect(self, addr):
                socket_calls.append(addr)
                raise OSError("sentinel_socket_reached")

            def close(self):
                return None

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def _fake_socket(*args, **kwargs):
            return _FakeSocket()

        def _fake_getaddrinfo(*args, **kwargs):
            if args:
                dns_calls.append(args)
            else:
                dns_calls.append((kwargs.get("host"), kwargs.get("port")))
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

        getaddr = mock.patch.object(
            http_adapters_mod.socket, "getaddrinfo", _fake_getaddrinfo
        )
        sock = mock.patch.object(http_adapters_mod.socket, "socket", _fake_socket)
        with getaddr, sock:
            if endpoint is None:
                result = execute_openrouter(
                    _config(path), model="openai/gpt-4o-mini", prompt="ping",
                    estimated_cost_micros=1, input_tiers=("external_ok",),
                )
            else:
                with mock.patch.object(
                    openrouter_mod, "OPENROUTER_ENDPOINT_URL", endpoint
                ):
                    result = execute_openrouter(
                        _config(path), model="openai/gpt-4o-mini", prompt="ping",
                        estimated_cost_micros=1, input_tiers=("external_ok",),
                    )
        return result, dns_calls, socket_calls

    def test_off_by_default_refused(self):
        path = self._key_file(0o400)
        config = OpenRouterConfig(api_key_file=str(path), budget_cap_micros=1000)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(config, estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_disabled_by_default", str(ctx.exception))
        with self.assertRaises(PermissionError) as ctx2:
            execute_openrouter(_config(path, enabled=False), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_disabled_by_default", str(ctx2.exception))

    def test_over_twenty_dollar_cap_refused(self):
        path = self._key_file(0o400)
        config = _config(path, cap=MAX_OPENROUTER_CAP_MICROS + 1)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(config, estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_budget_cap_exceeded", str(ctx.exception))

    def test_spent_plus_estimate_over_cap_refused(self):
        path = self._key_file(0o400)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(path, cap=1000), estimated_cost_micros=101, spent_micros=900, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_budget_cap_exceeded", str(ctx.exception))

    def test_local_only_tier_refused(self):
        path = self._key_file(0o400)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("local_only",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_privacy_tier_forbidden", str(ctx.exception))

    def test_external_redacted_tier_refused(self):
        path = self._key_file(0o400)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_redacted",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_privacy_tier_forbidden", str(ctx.exception))

    def test_missing_or_mixed_input_tiers_refused(self):
        path = self._key_file(0o400)
        captured = {}
        with self.assertRaises(TypeError) as ctx_missing:
            execute_openrouter(_config(path), estimated_cost_micros=1, http_fn=self._fake_http(captured))
        self.assertIn("input_tiers", str(ctx_missing.exception))
        self.assertEqual(captured, {})
        for tiers in ((), None, ("external_ok", "local_only")):
            captured = {}
            with self.assertRaises(PermissionError) as ctx:
                execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=tiers, http_fn=self._fake_http(captured))
            self.assertIn("openrouter_privacy_tier_forbidden", str(ctx.exception))
            self.assertEqual(captured, {})

    def test_env_var_key_refused(self):
        path = self._key_file(0o400)
        with mock.patch.dict(os.environ, {_KEY_NAME: _ENV_VALUE}):
            with self.assertRaises(PermissionError) as ctx:
                execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_key_environment_forbidden", str(ctx.exception))

    def test_loose_key_file_refused(self):
        path = self._key_file(0o644)
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("openrouter_key_file_forbidden", str(ctx.exception))

    def test_0600_key_file_refused(self):
        path = self._key_file(0o600)
        captured = {}
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
        self.assertIn("openrouter_key_file_forbidden", str(ctx.exception))
        self.assertEqual(captured, {})

    def test_valid_0400_external_ok_succeeds_without_env_mutation(self):
        path = self._key_file(0o400)
        captured = {}
        before = dict(os.environ)
        result = execute_openrouter(_config(path), estimated_cost_micros=100, spent_micros=10, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
        self.assertEqual(result, _SENTINEL)
        self.assertEqual(dict(os.environ), before)
        self.assertNotIn(_KEY_NAME, os.environ)
        kwargs = captured.get("kwargs", {})
        self.assertEqual(kwargs.get("endpoint_url"), "https://openrouter.ai/api")
        self.assertEqual(kwargs.get("allowed_hosts"), ("openrouter.ai",))
        self.assertIs(kwargs.get("allow_external_host"), True)
        self.assertEqual(kwargs.get("api_key"), _KEY_VALUE)
        api_key = kwargs.get("api_key")
        self.assertIsInstance(api_key, str)
        self.assertNotEqual(api_key, "")
        self.assertNotIn(_ENV_VALUE, api_key)

    def test_symlink_key_file_refused(self):
        target = self._key_file(0o400)
        link = self._dir / "linked_key.txt"
        link.symlink_to(target)
        captured = {}
        with self.assertRaises(PermissionError) as ctx:
            execute_openrouter(_config(link), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
        self.assertIn("openrouter_key_file_forbidden", str(ctx.exception))
        self.assertEqual(captured, {})

    def test_positional_model_prompt_and_too_many_positional_refused(self):
        path = self._key_file(0o400)
        captured = {}
        result = execute_openrouter(_config(path), "openai/gpt-4o-mini", "ping", estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
        self.assertEqual(result, _SENTINEL)
        self.assertEqual(captured.get("kwargs", {}).get("model"), "openai/gpt-4o-mini")
        self.assertEqual(captured.get("kwargs", {}).get("prompt"), "ping")
        with self.assertRaises(TypeError) as ctx:
            execute_openrouter(_config(path), "openai/gpt-4o-mini", "ping", "extra", estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http({}))
        self.assertIn("at most two", str(ctx.exception))

    def test_missing_key_file_refused(self):
        for api_key_file in (None, ""):
            config = OpenRouterConfig(enabled=True, api_key_file=api_key_file, budget_cap_micros=1000000)
            captured = {}
            with self.assertRaises(PermissionError) as ctx:
                execute_openrouter(config, estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
            self.assertIn("openrouter_key_file_required", str(ctx.exception))
            self.assertEqual(captured, {})

    def test_control_character_key_file_refused(self):
        contents = ("sk-or-v1-bad\nX-Evil: 1", "sk-or-v1-bad\rX-Evil: 1", "sk-or-v1-bad\x00tail")
        for index, content in enumerate(contents):
            path = self._custom_key_file("bad_" + str(index) + ".txt", content)
            captured = {}
            with self.assertRaises(PermissionError) as ctx:
                execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
            self.assertIn("openrouter_key_file_forbidden", str(ctx.exception))
            self.assertEqual(captured, {})

    def test_empty_and_non_string_loaded_key_refused(self):
        path = self._key_file(0o400)
        for loaded in ("", 123):
            captured = {}
            with mock.patch.object(openrouter_mod, "load_secret_file", return_value=loaded):
                with self.assertRaises(PermissionError) as ctx:
                    execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured))
            self.assertIn("openrouter_key_file_forbidden", str(ctx.exception))
            self.assertEqual(captured, {})

    def test_adapter_override_kwargs_refused(self):
        path = self._key_file(0o400)
        overrides = ({"endpoint_url": "https://example.invalid/api"}, {"allowed_hosts": ("example.invalid",)}, {"allow_external_host": False}, {"api_key": _ENV_VALUE})
        for override in overrides:
            captured = {}
            with self.assertRaises(PermissionError) as ctx:
                execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._fake_http(captured), **override)
            self.assertIn("openrouter_adapter_override_forbidden", str(ctx.exception))
            self.assertEqual(captured, {})

    def test_http_failure_redacts_key(self):
        path = self._key_file(0o400)
        with self.assertRaises(RuntimeError) as ctx:
            execute_openrouter(_config(path), estimated_cost_micros=1, input_tiers=("external_ok",), http_fn=self._failing_http())
        self.assertIn("openrouter_request_failed", str(ctx.exception))
        self.assertNotIn(_KEY_VALUE, str(ctx.exception))
        self.assertNotIn(_KEY_VALUE, repr(ctx.exception))

    def test_real_transport_without_http_fn_refuses_http_non_openrouter_and_private_ip(self):
        path = self._key_file(0o400)
        result, dns_calls, socket_calls = self._real_transport(path, "http://openrouter.ai/api", "93.184.216.34")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(dns_calls, [])
        self.assertEqual(socket_calls, [])
        result, dns_calls, socket_calls = self._real_transport(path, "https://evil.example/api", "93.184.216.34")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(dns_calls, [])
        self.assertEqual(socket_calls, [])
        result, dns_calls, socket_calls = self._real_transport(path, None, "127.0.0.1")
        self.assertIsInstance(result, dict)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(len(dns_calls), 1)
        self.assertEqual(dns_calls[0][:2], ("openrouter.ai", 443))
        self.assertEqual(socket_calls, [])
        result, dns_calls, socket_calls = self._real_transport(path, None, "93.184.216.34")
        self.assertIsInstance(result, dict)
        self.assertEqual(len(dns_calls), 1)
        self.assertEqual(dns_calls[0][:2], ("openrouter.ai", 443))
        self.assertEqual(socket_calls, [("93.184.216.34", 443)])


if __name__ == "__main__":
    unittest.main()
