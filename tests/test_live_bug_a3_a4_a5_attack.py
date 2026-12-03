import dataclasses
import errno
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from unittest.mock import patch

from sov_agent_lite import router
from sov_agent_lite.openrouter import OpenRouterConfig
from sov_agent_lite.router import LaneSpec, _default_executor
from sov_agent_lite.secrets_loader import load_secret_file
from sov_agent_lite.vendor_adapters import VENDOR_SPECS, build_vendor_argv, execute_vendor_lane
from sov_agent_lite.vendor_sandbox import VENDOR_LOGIN_DIRS


def _openrouter_lane(**overrides):
    fields = {
        "client": "openrouter",
        "service": "openrouter",
        "model": "openai/gpt-4o-mini",
        "family": "openrouter",
        "workers": 1,
        "endpoint_url": "https://openrouter.ai/api/v1",
        "is_local": False,
        "cost_mode": "metered",
        "adapter_kind": "openai-http",
        "api_key_file": "/tmp/key",
        "budget_cap_micros": 500000,
    }
    fields.update(overrides)
    return LaneSpec(**fields)


class LiveBugA3A4A5AttackTests(unittest.TestCase):
    def test_a3_vendor_specs_and_login_dirs(self):
        self.assertIn("cursor-agent", VENDOR_SPECS)
        self.assertIn("claude-code", VENDOR_SPECS)
        self.assertIn("cursor-agent", VENDOR_LOGIN_DIRS)
        self.assertIn("claude-code", VENDOR_LOGIN_DIRS)
        cursor_dirs = [name for name, _w in VENDOR_LOGIN_DIRS["cursor-agent"]]
        claude_dirs = [name for name, _w in VENDOR_LOGIN_DIRS["claude-code"]]
        self.assertEqual(set(cursor_dirs), {".cursor", ".config/cursor"})
        self.assertEqual(set(claude_dirs), {".claude", ".claude.json"})

    def test_a3_cursor_argv_and_resume(self):
        self.assertIn("cursor-agent", VENDOR_SPECS)
        argv = build_vendor_argv("cursor-agent", "cursor-model", workspace="/tmp/ws")
        self.assertEqual(argv[argv.index("--sandbox") + 1], "disabled")
        self.assertIn("--print", argv)
        self.assertIn("--mode=ask", argv)
        self.assertIn("--trust", argv)
        self.assertEqual(argv[argv.index("--workspace") + 1], "/tmp/ws")
        self.assertEqual(argv[argv.index("--output-format") + 1], "stream-json")
        self.assertEqual(argv[argv.index("--model") + 1], "cursor-model")
        resumed = build_vendor_argv("cursor-agent", "cursor-model", workspace="/tmp/ws", resume_session_id="sess_12345678")
        self.assertEqual(resumed[resumed.index("--resume") + 1], "sess_12345678")
        self.assertIn("--sandbox", resumed)
        self.assertIn("stream-json", resumed)

    def test_a3_claude_code_argv_matches_claude(self):
        self.assertIn("claude-code", VENDOR_SPECS)
        argv = build_vendor_argv("claude-code", "claude-haiku-4-5")
        self.assertIn("-p", argv)
        self.assertIn("--output-format", argv)
        self.assertEqual(argv[argv.index("--output-format") + 1], "json")
        self.assertEqual(argv[argv.index("--model") + 1], "claude-haiku-4-5")
        self.assertEqual(argv, build_vendor_argv("claude", "claude-haiku-4-5"))
        cursor_argv = build_vendor_argv("cursor-agent", "cursor-model", workspace="/tmp/ws")
        self.assertEqual(cursor_argv[cursor_argv.index("--output-format") + 1], "stream-json")

    def test_a3_cursor_stdin_prompt_via_execute_vendor_lane(self):
        prompt = "cursor prompt sentinel"
        captured = {}
        def fake_adapter(argv, stdin_prompt, **kwargs):
            captured["argv"] = argv
            captured["stdin_prompt"] = stdin_prompt
            captured["kwargs"] = kwargs
            return {"ok": True, "state": "done", "answer": '{"result":"ok"}', "error": ""}
        sandbox_argv = (["cursor-agent", "--sandbox", "disabled", "--print"], {})
        with patch("shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters._sandbox_argv", return_value=sandbox_argv), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_adapter):
            result = execute_vendor_lane({"client": "cursor-agent", "model": "cursor-model"}, prompt)
        self.assertTrue(result["ok"])
        self.assertEqual(captured["stdin_prompt"], prompt)
        self.assertEqual(captured["argv"], sandbox_argv[0])
        self.assertNotIn(prompt, " ".join(captured["argv"]))

    def test_a4_lane_spec_validation(self):
        self.assertIn("api_key_file", {f.name for f in dataclasses.fields(LaneSpec)})
        lane = _openrouter_lane()
        self.assertEqual(lane.service, "openrouter")
        self.assertEqual(lane.client, "openrouter")
        self.assertEqual(lane.endpoint_url, "https://openrouter.ai/api/v1")
        self.assertEqual(lane.cost_mode, "metered")
        self.assertEqual(lane.api_key_file, "/tmp/key")
        self.assertEqual(lane.budget_cap_micros, 500000)
        self.assertEqual(_openrouter_lane(api_key_file=None).api_key_file, "")
        with self.assertRaises(ValueError):
            _openrouter_lane(api_key_file=123)
        with self.assertRaises(ValueError):
            _openrouter_lane(budget_cap_micros=-1)
        with self.assertRaisesRegex(PermissionError, "openrouter requires is_local=False"):
            LaneSpec(client="openrouter", service="openrouter", model="m", family="openrouter", is_local=True, adapter_kind="openrouter-http", endpoint_url="http://127.0.0.1:8080")

    def test_a4_default_executor_routes_openrouter(self):
        self.assertIn("api_key_file", {f.name for f in dataclasses.fields(LaneSpec)})
        lane = _openrouter_lane()
        sentinel = {"ok": False, "state": "failed", "error": "routed"}
        with patch("sov_agent_lite.router.openrouter.execute_openrouter", return_value=sentinel) as mock_or, patch("sov_agent_lite.router.run_openai_http_adapter") as mock_house:
            result = _default_executor(lane, "hello", 5.0, None)
        self.assertIs(result, sentinel)
        self.assertTrue(mock_or.called)
        self.assertFalse(mock_house.called)
        call = mock_or.call_args
        config = call.args[0] if call.args else call.kwargs.get("config")
        self.assertEqual(config, OpenRouterConfig(enabled=True, api_key_file="/tmp/key", budget_cap_micros=500000))
        self.assertTrue(config.enabled)
        self.assertEqual(call.kwargs["model"], "openai/gpt-4o-mini")
        self.assertEqual(call.kwargs["prompt"], "hello")
        bad_lane = types.SimpleNamespace(client="openrouter", service="openrouter", model="m", family="openrouter", is_local=True, adapter_kind="openrouter-http", api_key_file="", budget_cap_micros=1000, cost_per_call_micros=100, endpoint_url="", allowed_hosts=())
        with self.assertRaisesRegex(PermissionError, "openrouter requires is_local=False"):
            router._default_executor(bad_lane, "hi", timeout_s=5.0, on_spawn=lambda *a: None)

    def test_a4_cli_serve_openrouter_fails_closed(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        token = "e2e-token"
        proc = None
        try:
            with tempfile.TemporaryDirectory() as folder:
                config_path = os.path.join(folder, "config.json")
                db_path = os.path.join(folder, "router.db")
                tokens_path = os.path.join(folder, "tokens.json")
                lane = {"client": "openrouter", "service": "openrouter", "model": "openai/gpt-4o-mini", "family": "openrouter", "workers": 1, "endpoint_url": "https://openrouter.ai/api/v1", "is_local": False, "cost_mode": "metered", "adapter_kind": "openai-http", "api_key_file": "", "budget_cap_micros": 500000, "cost_per_call_micros": 1000}
                config = {"budget_cap_micros": 1000000, "lanes": [lane]}
                with open(config_path, "w", encoding="utf-8") as handle:
                    json.dump(config, handle)
                os.chmod(config_path, 0o400)
                self.assertEqual(os.stat(config_path).st_mode & 0o777, 0o400)
                with open(tokens_path, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps({token: "caller1"}))
                os.chmod(tokens_path, 0o400)
                self.assertEqual(os.stat(tokens_path).st_mode & 0o777, 0o400)
                proc = subprocess.Popen([sys.executable, "-m", "sov_agent_lite.cli", "serve", "--config", config_path, "--host", "127.0.0.1", "--port", str(port), "--db", db_path, "--tokens-file", tokens_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                ready = False
                deadline = time.time() + 10.0
                while time.time() < deadline and proc.poll() is None and not ready:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        ready = probe.connect_ex(("127.0.0.1", port)) == 0
                    if not ready:
                        time.sleep(0.05)
                self.assertIsNone(proc.poll())
                self.assertTrue(ready)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                auth = "Bear" + "er " + token
                conn.request("POST", "/v1/calls", body=json.dumps({"prompt": "hello", "wait_s": 5.0, "input_tiers": ["external_ok"]}), headers={"Authorization": auth, "Content-Type": "application/json"})
                resp = conn.getresponse()
                payload = json.loads(resp.read().decode())
                conn.close()
                self.assertIn(resp.status, (200, 202))
                self.assertEqual(payload.get("state"), "failed")
                self.assertIn("openrouter_key_file_required", json.dumps(payload))
        finally:
            if proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
        self.assertIsNotNone(proc)

    def test_a5_explicit_missing_file_names_path(self):
        missing_path = "/nonexistent/dir/tokens"
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises((FileNotFoundError, UnboundLocalError)) as caught:
                load_secret_file("SOV_TEST_MISSING", file_path=str(missing_path))
        self.assertIsInstance(caught.exception, FileNotFoundError)
        self.assertIn("credential not delivered", str(caught.exception))
        self.assertIn(str(missing_path), str(caught.exception))
        self.assertIsInstance(caught.exception, OSError)

    def test_a5_credentials_directory_missing_names_candidate(self):
        with tempfile.TemporaryDirectory() as cred_dir:
            candidate = os.path.join(cred_dir, "sov_agent_tokens")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": cred_dir}, clear=True):
                with self.assertRaises((OSError, ValueError)) as ctx:
                    load_secret_file("SOV_AGENT_TOKENS", required=True)
            message = str(ctx.exception)
            self.assertIn(candidate, message)
            self.assertIn("credential not delivered", message)
            self.assertFalse(os.path.exists(candidate))
            vanished = os.path.join(cred_dir, "vanished")
            with open(vanished, "w", encoding="utf-8") as handle:
                handle.write("x")
            os.chmod(vanished, 0o400)
            self.assertEqual(os.stat(vanished).st_mode & 0o777, 0o400)
            with mock.patch("sov_agent_lite.secrets_loader.os.open", side_effect=OSError(errno.ENOENT, "No such file")):
                with self.assertRaises((FileNotFoundError, OSError, UnboundLocalError)) as caught:
                    load_secret_file("SOV_TEST_VANISHED", file_path=str(vanished))
            self.assertIsInstance(caught.exception, FileNotFoundError)
            self.assertIn("credential not delivered", str(caught.exception))
            self.assertIn(str(vanished), str(caught.exception))

    def test_a5_required_without_location(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                load_secret_file("SOV_AGENT_TOKENS", required=True)
        self.assertIn("credential not delivered", str(ctx.exception))
        self.assertIn("SOV_AGENT_TOKENS", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
