import inspect
import json
import re
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from scripts import live_smoke
from sov_agent_lite import vendor_adapters
from sov_agent_lite.catalog import CatalogLane, parse_catalog
from sov_agent_lite.privacy import contains_sensitive_data, redact_text
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import _extract_quota_windows, execute_vendor_lane


def _filtered_kwargs(func, desired):
    parameters = inspect.signature(func).parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return dict(desired)
    return {key: value for key, value in desired.items() if key in parameters}


def _make_lane_spec(**overrides):
    values = {
        "client": "fake",
        "service": "fake-service",
        "model": "fake-model",
        "family": "fake-family",
        "workers": 1,
        "is_local": False,
        "endpoint_url": "",
        "binary": "/bin/true",
        "cost_mode": "free",
        "cost_per_call_micros": 0,
        "adapter_kind": "",
        "allowed_hosts": (),
        "review_tier": "standard",
        "capabilities": (),
    }
    values.update(overrides)
    return LaneSpec(**_filtered_kwargs(LaneSpec, values))


class PrivacyAttackTests(unittest.TestCase):
    def test_github_and_bearer_secrets_detected_but_code_templates_are_not(self):
        self.assertTrue(contains_sensitive_data("token " + "gh" + "o_abc123456789"))
        self.assertTrue(contains_sensitive_data("gh" + "o_abc123456789"))
        self.assertFalse(contains_sensitive_data("gh\u043e_" + "abc123456789"))
        self.assertTrue(contains_sensitive_data("token " + "gh" + "p_abc123456789"))
        self.assertTrue(
            contains_sensitive_data(
                "Authorization: " + "Bear" + "er " + "realToken12345678"
            )
        )

        self.assertIn(
            "[REDACTED]",
            redact_text("token " + "gh" + "o_abc123456789"),
        )
        self.assertNotIn(
            "abc123456789",
            redact_text("token " + "gh" + "o_abc123456789"),
        )
        self.assertIn(
            "[REDACTED]",
            redact_text("token " + "gh" + "p_abc123456789"),
        )
        self.assertNotIn(
            "abc123456789",
            redact_text("token " + "gh" + "p_abc123456789"),
        )
        self.assertIn(
            "[REDACTED]",
            redact_text("Authorization: " + "Bear" + "er " + "realToken12345678"),
        )
        self.assertNotIn(
            "realToken12345678",
            redact_text("Authorization: " + "Bear" + "er " + "realToken12345678"),
        )

        self.assertFalse(
            contains_sensitive_data(
                'headers = {"Authorization": f"Bearer {tok}"}'
            )
        )
        self.assertFalse(contains_sensitive_data("Bearer $TOKEN"))
        self.assertFalse(contains_sensitive_data("Bearer <tok>"))


class CatalogAndRouterAttackTests(unittest.TestCase):
    def test_parse_catalog_and_to_lane_spec_preserve_lane_fields(self):
        catalog_data = {
            "lanes": [
                {
                    "name": "house-openai",
                    "service": "ollama",
                    "model": "gpt-5",
                    "command": ["ollama", "serve"],
                    "is_local": True,
                    "enabled": True,
                    "endpoint_url": "http://10.0.0.5:8080/v1/chat/completions",
                    "adapter_kind": "openai-http",
                    "cost_mode": "unmetered",
                    "cost_per_call_micros": 4321,
                    "allowed_roles": ["author", "review"],
                    "review_tier": "standard",
                    "capabilities": ["review"],
                    "metadata": {"family": "openai", "workers": 1},
                }
            ],
            "aliases": {},
            "budget_cap_micros": 10000000,
            "caller_policies": {},
        }
        kwargs = _filtered_kwargs(
            parse_catalog,
            {
                "allowed_house_hosts": ["10.0.0.5"],
                "allow_metered": True,
            },
        )
        self.assertIn("cost_per_call_micros", inspect.signature(CatalogLane).parameters)
        self.assertIn("allowed_hosts", inspect.signature(CatalogLane).parameters)
        config = parse_catalog(catalog_data, **kwargs)
        self.assertEqual(len(config.lanes), 1)

        spec = config.lanes[0].to_lane_spec()
        self.assertEqual(
            tuple(getattr(spec, "allowed_hosts", None) or ()),
            ("10.0.0.5",),
        )
        self.assertEqual(getattr(spec, "cost_per_call_micros", None), 4321)
        self.assertEqual(
            tuple(getattr(spec, "allowed_roles", None) or ()),
            ("author", "review"),
        )

    def test_lane_spec_rejects_smoke_only_review_lane(self):
        self.assertIn(
            "allowed_roles",
            inspect.signature(LaneSpec).parameters,
        )
        with self.assertRaises(ValueError):
            _make_lane_spec(
                review_tier="smoke_only",
                allowed_roles=("review",),
            )

    def test_submit_call_effort_is_part_of_idempotency_digest(self):
        self.assertIn(
            "effort",
            inspect.signature(RouterStore.submit_call).parameters,
        )
        captured_efforts = []

        def fake_executor(
            lane,
            prompt,
            timeout_s,
            on_spawn,
            on_cancel_hook=None,
            resume_session_id=None,
            workspace_dir=None,
            effort=None,
        ):
            captured_efforts.append(effort)
            return {
                "ok": True,
                "state": "done",
                "answer": "effort probe complete",
                "session_id": None,
                "error": "",
            }

        with tempfile.TemporaryDirectory() as tmp:
            lane = _make_lane_spec()
            init_kwargs = _filtered_kwargs(
                RouterStore.__init__,
                {
                    "db_path": str(Path(tmp) / "router.db"),
                    "database_path": str(Path(tmp) / "router.db"),
                    "path": str(Path(tmp) / "router.db"),
                    "lanes": [lane],
                    "lane_specs": [lane],
                    "executor": fake_executor,
                    "max_workers": 2,
                    "workers": 2,
                    "caller_policies": {},
                    "policies": {},
                },
            )
            positional_path = []
            init_params = [
                name
                for name in inspect.signature(RouterStore.__init__).parameters
                if name != "self"
            ]
            if init_params and init_params[0] not in init_kwargs:
                positional_path = [str(Path(tmp) / "router.db")]

            store = RouterStore(*positional_path, **init_kwargs)

            try:
                lane_key = lane.key if hasattr(lane, "key") else "fake/fake-service/fake-model"
                first_kwargs = _filtered_kwargs(
                    store.submit_call,
                    {
                        "prompt": "effort probe",
                        "caller": "attack-test",
                        "caller_id": "attack-test",
                        "select": {"client": lane.client, "model": lane.model},
                        "lane": lane_key,
                        "idempotency_key": "effort-attack-key",
                        "effort": "low",
                        "input_tiers": ("external_ok",),
                        "timeout_s": 10,
                        "wait_s": 5.0,
                        "deadline_s": 10.0,
                    },
                )
                store.submit_call(**first_kwargs)

                second_kwargs = dict(first_kwargs)
                second_kwargs["effort"] = "high"

                with self.assertRaises(RuntimeError) as raised:
                    store.submit_call(**second_kwargs)
                self.assertIn("idempotency_conflict", str(raised.exception))
            finally:
                close = getattr(store, "close", None)
                if callable(close):
                    close()

    def test_effort_is_forwarded_to_vendor_argv(self):
        if "effort" not in inspect.signature(execute_vendor_lane).parameters:
            self.fail("execute_vendor_lane missing effort parameter")

        captured = {}
        captured_effort = []
        real_build_vendor_argv = vendor_adapters.build_vendor_argv

        def wrapped_build_vendor_argv(*args, **kwargs):
            captured_effort.append(
                inspect.signature(real_build_vendor_argv)
                .bind_partial(*args, **kwargs)
                .arguments.get("effort")
            )
            return real_build_vendor_argv(*args, **kwargs)

        def fake_run_subprocess_adapter(argv, *args, **kwargs):
            captured["argv"] = list(argv)
            return {"ok": True, "state": "done", "answer": "ok", "error": ""}

        lane = SimpleNamespace(
            client="codex",
            service="openai",
            model="gpt-5",
            family="openai",
            binary="/bin/true",
            adapter_kind="vendor",
            endpoint_url="",
            allowed_hosts=(),
        )
        with unittest.mock.patch.object(vendor_adapters, "_sandbox_argv", lambda argv, *a, **kw: (argv, {})), unittest.mock.patch.object(vendor_adapters, "run_subprocess_adapter", fake_run_subprocess_adapter), unittest.mock.patch.object(vendor_adapters, "build_vendor_argv", wrapped_build_vendor_argv):
            result = execute_vendor_lane(
                lane,
                "effort forwarding probe",
                timeout_s=10,
                effort="high",
            )
        self.assertEqual(captured_effort, ["high"])
        captured_argv = captured.get("argv") or []
        self.assertTrue(captured_argv)
        self.assertIn("gpt-5", captured_argv)
        self.assertIn("-c", captured_argv)
        self.assertIn("model_reasoning_effort=high", captured_argv)
        self.assertNotEqual(result.get("state"), "failed")

        captured_submit_efforts = []

        def fake_submit_executor(
            lane,
            prompt,
            timeout_s,
            on_spawn,
            on_cancel_hook=None,
            resume_session_id=None,
            workspace_dir=None,
            effort=None,
        ):
            captured_submit_efforts.append(effort)
            return {
                "ok": True,
                "state": "done",
                "answer": "effort forwarding complete",
                "session_id": None,
                "error": "",
            }

        with tempfile.TemporaryDirectory() as tmp:
            router_lane = _make_lane_spec()
            init_kwargs = _filtered_kwargs(
                RouterStore.__init__,
                {
                    "db_path": str(Path(tmp) / "router.db"),
                    "database_path": str(Path(tmp) / "router.db"),
                    "path": str(Path(tmp) / "router.db"),
                    "lanes": [router_lane],
                    "lane_specs": [router_lane],
                    "executor": fake_submit_executor,
                    "max_workers": 2,
                    "workers": 2,
                    "caller_policies": {},
                    "policies": {},
                },
            )
            positional_path = []
            init_params = [
                name
                for name in inspect.signature(RouterStore.__init__).parameters
                if name != "self"
            ]
            if init_params and init_params[0] not in init_kwargs:
                positional_path = [str(Path(tmp) / "router.db")]

            store = RouterStore(*positional_path, **init_kwargs)

            try:
                lane_key = router_lane.key if hasattr(router_lane, "key") else "fake/fake-service/fake-model"
                submit_kwargs = _filtered_kwargs(
                    store.submit_call,
                    {
                        "prompt": "effort forwarding probe",
                        "caller": "attack-test",
                        "caller_id": "attack-test",
                        "select": {"client": router_lane.client, "model": router_lane.model},
                        "lane": lane_key,
                        "idempotency_key": "effort-forwarding-key",
                        "effort": "high",
                        "input_tiers": ("external_ok",),
                        "timeout_s": 10,
                        "wait_s": 5.0,
                        "deadline_s": 10.0,
                    },
                )
                store.submit_call(**submit_kwargs)
            finally:
                close = getattr(store, "close", None)
                if callable(close):
                    close()

        self.assertEqual(captured_submit_efforts, ["high"])


class VendorAdapterAttackTests(unittest.TestCase):
    def test_agy_print_timeout_with_exit_zero_is_timeout_not_done(self):
        def fake_run_subprocess_adapter(argv, *args, **kwargs):
            return {"ok": True, "state": "done", "answer": "[agy] print timeout after 4m55s\nAGY_ERROR: {\"status\":\"DEADLINE_EXCEEDED\",\"reason\":\"print_timeout\"}\n", "error": ""}

        lane = SimpleNamespace(
            client="agy",
            service="google",
            model="gemini-2.5-pro",
            family="google",
            binary="/bin/true",
            adapter_kind="vendor",
            endpoint_url="",
            allowed_hosts=(),
        )
        with unittest.mock.patch.object(vendor_adapters, "_sandbox_argv", lambda argv, *a, **kw: (argv, {})), unittest.mock.patch.object(vendor_adapters, "run_subprocess_adapter", fake_run_subprocess_adapter):
            result = execute_vendor_lane(lane, "agy timeout probe", timeout_s=10)

        self.assertFalse(result.get("ok"))
        self.assertNotEqual(result.get("state"), "done")
        self.assertEqual(result.get("failure_kind"), "timeout")
        self.assertEqual(result.get("answer"), "")

    def test_quota_windows_ignore_nested_result_but_accept_top_level(self):
        fake_nested = json.dumps(
            {
                "type": "result",
                "result": {
                    "quota_window": {
                        "window": "5h",
                        "used": 99,
                        "limit": 100,
                    }
                },
            }
        )
        real_top_level = json.dumps(
            {
                "type": "quota_window",
                "window": "5h",
                "used": 10,
                "limit": 100,
            }
        )
        windows = _extract_quota_windows(
            fake_nested + "\n" + real_top_level,
            "openai",
        )
        self.assertEqual([window.get("used") for window in windows], [10])
        self.assertEqual([window.get("window") for window in windows], ["5h"])


class _SmokeHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text, status=200):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self):
        if self.headers.get("Authorization"):
            return True
        self._send_json({"ok": False, "error": "unauthorized"}, status=401)
        return False

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if (
            path == "/v1/me"
            or path == "/metrics"
            or path == "/v1/doctor"
            or path == "/v1/capacity"
            or path.startswith("/v1/calls")
        ):
            if not self._require_auth():
                return

        if path == "/metrics":
            self._send_text("# HELP sov_agent_lane_up up\nsov_agent_lane_up 1\n")
            return

        if path == "/v1/capacity":
            capacity_payload = getattr(self.server, "capacity_payload", None)
            if capacity_payload is not None:
                self._send_json(capacity_payload)
                return
            self._send_json(
                {"lanes": {"codex/openai-sub/gpt-6.2-sol": {"workers": 1, "family": "openai", "cost_mode": "subscription", "review_tier": "top"}}}
            )
            return

        if path.startswith("/v1/calls"):
            match = re.search(r"SOVOK[A-Za-z0-9_-]*", self.server.last_post_body or "")
            marker = match.group(0) if match else ""
            self._send_json(
                {"id": "call-1", "state": "done", "family": self.server.call_family, "answer": marker, "error": ""}
            )
            return

        self._send_json({"ok": True, "healthy": True, "status": "ok"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.last_post_body = body.decode("utf-8", errors="replace")
        if not self._require_auth():
            return
        self._send_json(
            {
                "ok": True,
                "id": "call-1",
                "call_id": "call-1",
                "state": "queued",
                "status": "queued",
            },
            status=202,
        )


class LiveSmokeAttackTests(unittest.TestCase):
    def _run_smoke(self, *, call_family="openai", lane=None, capacity_payload=None):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _SmokeHandler)
        server.call_family = call_family
        server.capacity_payload = capacity_payload
        server.last_post_body = ""
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            kwargs = _filtered_kwargs(
                live_smoke.run_live_smoke,
                {
                    "timeout_s": 10,
                    "lane": lane,
                    "require_family": True,
                },
            )
            return live_smoke.run_live_smoke(base_url, "attack-test-token", **kwargs)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_live_smoke_fails_when_all_lanes_are_skipped(self):
        self.assertIn(
            "require_family",
            inspect.signature(live_smoke.run_live_smoke).parameters,
        )
        report = self._run_smoke(
            lane=None,
            capacity_payload={"lanes": {"openrouter/openrouter/metered-model": {"workers": 1, "family": "openai", "cost_mode": "metered"}}},
        )
        self.assertEqual(report["summary"]["skipped"], 1)
        self.assertEqual(report["summary"]["passed"], 0)
        self.assertEqual(report["summary"]["failed"], 0)
        self.assertFalse(report["ok"])

    def test_live_smoke_fails_on_family_mismatch(self):
        self.assertIn(
            "require_family",
            inspect.signature(live_smoke.run_live_smoke).parameters,
        )
        report = self._run_smoke(call_family="anthropic")
        records = list(report.get("lanes", {}).values())
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].get("state"), "done")
        self.assertEqual(records[0].get("family"), "anthropic")
        self.assertFalse(records[0].get("pass"))


if __name__ == "__main__":
    unittest.main()
