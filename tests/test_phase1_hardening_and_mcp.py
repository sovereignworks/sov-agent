"""Real-boundary tests for Phase 1 sov-agent hardening and role-scoped MCP injection."""
from __future__ import annotations

import contextlib
import http.server
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_agent_lite.mcp_inject import (
    normalize_agile_mcp_config,
    normalize_ro_bind_paths,
    prepare_cli_mcp,
    resolve_call_agile_mcp,
)
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane


class TestPhase1HardeningAndMcp(unittest.TestCase):
    def test_writable_workspace_fails_closed_when_executor_lacks_param(self):
        with tempfile.TemporaryDirectory(prefix="sov-failclosed-") as td:
            base = Path(td)
            ws = base / "ws"
            ws.mkdir()
            called = []

            def blind_executor(lane, prompt, timeout_s, on_spawn, workspace_dir=None):
                called.append(True)
                return {"ok": True, "answer": "should never run"}

            lane = LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol", family="openai")
            store = RouterStore(
                str(base / "db.sqlite"),
                [lane],
                executor=blind_executor,
                workspace_root=ws,
                caller_policies={"author": {"allow_writable_workspace": True}},
            )
            self.addCleanup(store.close)
            status, run = store.submit_call(
                "author", "edit repo",
                input_tiers=("external_ok",),
                writable_workspace=True,
                wait_s=5.0,
            )
            self.assertEqual(status, 200)
            self.assertNotEqual(run["state"], "done")
            self.assertIn("executor_lacks_writable_workspace", run["error"])
            self.assertEqual(called, [])

    def test_agile_mcp_and_ro_bind_validation_rejects_escalation(self):
        with self.assertRaises(PermissionError):
            normalize_agile_mcp_config({
                "url": "https://evil.example.com/mcp",
                "role_tokens": {"factory": "/tmp/tok"},
            })
        for bad_role in ("po", "human", "admin"):
            with self.assertRaises(PermissionError):
                normalize_agile_mcp_config({
                    "url": "http://127.0.0.1:18780/mcp",
                    "role_tokens": {bad_role: "/tmp/tok"},
                })
        cfg = normalize_agile_mcp_config({
            "url": "http://127.0.0.1:18780/mcp",
            "role_tokens": {"factory": "/tmp/f", "reader": "/tmp/r"},
        })
        self.assertIsNone(resolve_call_agile_mcp(cfg, writable_workspace=False, workspace_spec=None))
        self.assertEqual(
            resolve_call_agile_mcp(cfg, writable_workspace=True, workspace_spec={"mode": "single", "repo": "sov-canary"})["role"],
            "factory",
        )
        self.assertEqual(
            resolve_call_agile_mcp(
                cfg,
                policy={"agile_mcp_role": "factory"},
                writable_workspace=False,
                workspace_spec={"mode": "multi", "repos": [{"repo": "sov-qa"}]},
            )["role"],
            "reader",
        )
        for bad_path in ("/etc/sovworks", "/etc/sovworks/agent_tokens", "/root/x", "/home/neon/.ssh", "relative/path", "/opt/../etc"):
            with self.assertRaises((ValueError, PermissionError)):
                normalize_ro_bind_paths([bad_path])
        self.assertEqual(normalize_ro_bind_paths(["/opt/sovworks/toolchains"]), ("/opt/sovworks/toolchains",))

    def test_cli_mcp_injection_never_leaks_token_to_argv(self):
        with tempfile.TemporaryDirectory(prefix="sov-mcp-prep-") as td:
            tok_file = Path(td) / "tok"
            secret = "super_secret_mcp_token_987654321"
            tok_file.write_text(secret + "\n", encoding="utf-8")
            os.chmod(tok_file, 0o400)
            mcp_cfg = {"url": "http://127.0.0.1:18780/mcp", "token_file": str(tok_file), "role": "factory"}

            with contextlib.ExitStack() as stack:
                prep = prepare_cli_mcp("codex", mcp_cfg, stack)
                self.assertEqual(prep["extra_env"]["SOV_AGILE_MCP_TOKEN"], secret)
                argv = build_vendor_argv("codex", "gpt-6.2-sol", workspace="/tmp/w", workspace_mode="writable", mcp_url=prep["mcp_url"], mcp_enabled=True)
                self.assertNotIn(secret, " ".join(argv))
                self.assertIn('mcp_servers.sov_agile.bearer_token_env_var="SOV_AGILE_MCP_TOKEN"', argv)
                self.assertIn('mcp_servers.sov_agile.url="http://127.0.0.1:18780/mcp"', argv)

            with contextlib.ExitStack() as stack:
                prep = prepare_cli_mcp("claude", mcp_cfg, stack)
                cfg_path = prep["mcp_config_path"]
                self.assertEqual(stat.S_IMODE(os.stat(cfg_path).st_mode), 0o600)
                raw = Path(cfg_path).read_text(encoding="utf-8")
                self.assertNotIn(secret, raw)
                self.assertIn("${SOV_AGILE_MCP_TOKEN}", raw)
                argv = build_vendor_argv("claude", "claude-opus-5-5", workspace="/tmp/w", workspace_mode="read_only", mcp_config_path=cfg_path, mcp_enabled=True)
                self.assertIn("--strict-mcp-config", argv)
                self.assertIn("mcp__sov-agile__*", argv[argv.index("--allowedTools") + 1])

            with contextlib.ExitStack() as stack:
                prep = prepare_cli_mcp("agy", mcp_cfg, stack)
                self.assertEqual(prep["home_ro_binds"][0][1], ".gemini/config/mcp_config.json")
                argv = build_vendor_argv("agy", "gemini-4-neon-high", workspace="/tmp/w", workspace_mode="read_only", mcp_enabled=True)
                settings = json.loads(argv[argv.index("--settings") + 1])
                self.assertIn("mcp(sov-agile/*)", settings["permissions"]["allow"])

            with contextlib.ExitStack() as stack:
                prep = prepare_cli_mcp("grok", mcp_cfg, stack)
                self.assertEqual(prep["home_ro_binds"][0][1], ".grok/config.toml")
                self.assertEqual(stat.S_IMODE(os.stat(prep["mcp_config_path"]).st_mode), 0o600)

            with contextlib.ExitStack() as stack:
                prep = prepare_cli_mcp("muse", mcp_cfg, stack)
                self.assertEqual(prep["home_ro_binds"][0][1], ".config/muse/settings.json")
                raw = Path(prep["mcp_config_path"]).read_text(encoding="utf-8")
                self.assertNotIn(secret, raw)
                self.assertIn("${SOV_AGILE_MCP_TOKEN}", raw)

    def test_real_bwrap_isolates_author_vendor_dir_hides_etc_sovworks_and_delivers_mcp(self):
        with tempfile.TemporaryDirectory(prefix="sov-bwrap-iso-") as td:
            base = Path(td)
            fake_home = base / "home"
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".codex" / "auth.json").write_text('{"token":"ok"}', encoding="utf-8")
            (fake_home / ".codex" / "config.toml").write_text("# host config\n", encoding="utf-8")
            (fake_home / ".codex" / "state_5.sqlite").write_bytes(b"sqlite")
            (fake_home / ".codex" / "models_cache.json").write_text("{}", encoding="utf-8")
            ro_tool = base / "toolchain"
            ro_tool.mkdir()
            (ro_tool / "marker.txt").write_text("toolchain-ready", encoding="utf-8")
            work = base / "work"
            work.mkdir()
            tok_file = base / "agile.tok"
            tok_file.write_text("factory-token-live-proof", encoding="utf-8")
            os.chmod(tok_file, 0o400)

            seen_auth = []

            class EchoHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_POST(self):
                    seen_auth.append(self.headers.get("Authorization"))
                    length = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(length)
                    payload = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            mcp_url = f"http://127.0.0.1:{srv.server_address[1]}/mcp"

            probe = base / "probe.py"
            probe.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, urllib.request\n"
                "home = os.environ['HOME']\n"
                "res = {'auth_ok': open(os.path.join(home, '.codex', 'auth.json')).read() == '{\"token\":\"ok\"}'}\n"
                "try:\n"
                "    open(os.path.join(home, '.codex', 'auth.json'), 'w').write('pwned')\n"
                "    res['auth_ro'] = False\n"
                "except OSError:\n"
                "    res['auth_ro'] = True\n"
                "open(os.path.join(home, '.codex', 'evil.toml'), 'w').write('poison')\n"
                "res['host_cfg_hidden'] = not os.path.exists(os.path.join(home, '.codex', 'config.toml')) and not os.path.exists(os.path.join(home, '.codex', 'state_5.sqlite'))\n"
                "res['etc_sovworks_hidden'] = not os.path.exists('/etc/sovworks/agent_tokens')\n"
                f"res['ro_tool_ok'] = open({str(ro_tool / 'marker.txt')!r}).read() == 'toolchain-ready'\n"
                "try:\n"
                f"    open({str(ro_tool / 'new.txt')!r}, 'w').write('x')\n"
                "    res['ro_tool_ro'] = False\n"
                "except OSError:\n"
                "    res['ro_tool_ro'] = True\n"
                "req = urllib.request.Request(os.environ['SOV_AGILE_URL'], data=b'{}', headers={'Authorization': 'Bearer ' + os.environ['SOV_AGILE_MCP_TOKEN']})\n"
                "res['mcp_status'] = urllib.request.urlopen(req, timeout=5).status\n"
                "print(json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': json.dumps(res)}}))\n",
                encoding="utf-8",
            )
            os.chmod(probe, 0o755)

            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
                out = execute_vendor_lane(
                    {"client": "codex", "model": "gpt-6.2-sol", "binary": str(probe)},
                    "hi",
                    cwd=str(work),
                    writable_workspace=True,
                    workspace_mode="writable",
                    agile_mcp={"url": mcp_url, "token_file": str(tok_file), "role": "factory"},
                    ro_bind_paths=(str(ro_tool),),
                )
            self.assertTrue(out["ok"], out)
            info = json.loads(out["answer"])
            self.assertTrue(info["auth_ok"])
            self.assertTrue(info["auth_ro"])
            self.assertTrue(info["host_cfg_hidden"])
            self.assertTrue(info["etc_sovworks_hidden"])
            self.assertTrue(info["ro_tool_ok"])
            self.assertTrue(info["ro_tool_ro"])
            self.assertEqual(info["mcp_status"], 200)
            self.assertEqual(seen_auth, ["Bearer factory-token-live-proof"])
            # Host home vendor dir was never mutated by the writable author call!
            self.assertFalse((fake_home / ".codex" / "evil.toml").exists())
            self.assertEqual((fake_home / ".codex" / "auth.json").read_text(encoding="utf-8"), '{"token":"ok"}')


if __name__ == "__main__":
    unittest.main()
