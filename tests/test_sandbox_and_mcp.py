"""Real-boundary tests for bwrap vendor isolation, per-call MCP injection, and council helpers."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path

from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.council import _parse_repo_entries, format_markdown
from sov_agent_lite.mcp_inject import (
    normalize_agile_mcp_config,
    normalize_ro_bind_paths,
    prepare_cli_mcp,
    resolve_call_agile_mcp,
)
from sov_agent_lite.privacy import is_verified_loopback_url, read_secret_file
from sov_agent_lite.vendor_adapters import build_vendor_argv
from sov_agent_lite.vendor_sandbox import _sandbox_argv


class TestSandboxAndMcp(unittest.TestCase):
    def test_mcp_config_validation_and_secret_file_checks(self):
        self.assertTrue(is_verified_loopback_url("http://127.0.0.1:18780/mcp"))
        self.assertFalse(is_verified_loopback_url("https://example.com/mcp"))
        with self.assertRaisesRegex(PermissionError, "agile_mcp_requires_loopback_url"):
            normalize_agile_mcp_config({"url": "https://evil.example/mcp", "role_tokens": {"reader": "/tmp/r"}})
        with self.assertRaisesRegex(PermissionError, "forbidden_agile_mcp_role"):
            normalize_agile_mcp_config({"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"human": "/tmp/h"}})
        with self.assertRaisesRegex(PermissionError, "forbidden_agile_mcp_role"):
            normalize_agile_mcp_config({"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"admin": "/tmp/a"}})
        po_norm = normalize_agile_mcp_config({"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/tmp/p", "reader": "/tmp/r"}})
        self.assertEqual(po_norm, {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/tmp/p", "reader": "/tmp/r"}})
        with self.assertRaisesRegex(PermissionError, "forbidden_ro_bind_path"):
            normalize_ro_bind_paths(["/etc/sovworks/lanes.json"])
        with self.assertRaisesRegex(PermissionError, "forbidden_ro_bind_path"):
            normalize_ro_bind_paths(["/home/user/.ssh"])
        self.assertEqual(normalize_ro_bind_paths(["/opt/tools/"]), ("/opt/tools",))

        with tempfile.TemporaryDirectory() as td:
            open_tok = Path(td) / "open.tok"
            open_tok.write_text("tok-secret\n", encoding="utf-8")
            os.chmod(open_tok, 0o644)
            with self.assertRaisesRegex(PermissionError, "secret_file_permissions_too_open"):
                read_secret_file(open_tok)
            os.chmod(open_tok, 0o400)
            self.assertEqual(read_secret_file(open_tok), "tok-secret")

    def test_cli_mcp_injection_all_five_clients_and_no_token_in_argv(self):
        with tempfile.TemporaryDirectory() as td:
            tok_path = Path(td) / "tok"
            tok_path.write_text("mcp-secret-token-xyz\n", encoding="utf-8")
            os.chmod(tok_path, 0o400)
            mcp_cfg = {"url": "http://127.0.0.1:18780/mcp", "token_file": str(tok_path), "role": "factory"}
            with ExitStack() as stack:
                for client, model in (
                    ("codex", "gpt-6.2-sol"),
                    ("claude", "claude-fable-5-2"),
                    ("agy", "gemini-4-neon-high"),
                    ("grok", "grok-4.7"),
                    ("muse", "muse-wonder-1.0"),
                ):
                    prep = prepare_cli_mcp(client, mcp_cfg, stack)
                    self.assertTrue(prep["mcp_enabled"])
                    self.assertEqual(prep["extra_env"]["SOV_AGILE_MCP_TOKEN"], "mcp-secret-token-xyz")
                    argv = build_vendor_argv(
                        client, model, workspace=td, workspace_mode="writable",
                        mcp_url=prep["mcp_url"], mcp_config_path=prep["mcp_config_path"], mcp_enabled=True,
                    )
                    self.assertNotIn("mcp-secret-token-xyz", " ".join(argv))
                    if client == "claude":
                        self.assertIn("--strict-mcp-config", argv)
                        self.assertNotIn("mcp-secret-token-xyz", Path(prep["mcp_config_path"]).read_text(encoding="utf-8"))
                    if client == "grok":
                        self.assertEqual(prep["home_ro_binds"][0][1], ".grok/config.toml")
                    if client == "muse":
                        self.assertEqual(prep["home_ro_binds"][0][1], ".config/muse/settings.json")

            resolved = resolve_call_agile_mcp(
                {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "factory": "/f", "reader": "/r"}},
                policy={"agile_mcp_role": "factory"},
                writable_workspace=False,
                workspace_spec={"mode": "multi", "repos": []},
            )
            self.assertEqual(resolved["role"], "reader")

    def test_po_mcp_gating_and_submit_call_lane_selection(self):
        from sov_agent_lite.router import LaneSpec, RouterStore

        po_cfg = {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "factory": "/f", "reader": "/r"}}
        for bad_flag in (None, False, 1, "true"):
            pol = {"agile_mcp_role": "po"} if bad_flag is None else {"agile_mcp_role": "po", "allow_po_mcp": bad_flag}
            with self.assertRaisesRegex(PermissionError, "po_mcp_requires_allow_po_mcp"):
                resolve_call_agile_mcp(po_cfg, policy=pol, writable_workspace=False, workspace_spec=None)

        po_pol = {"agile_mcp_role": "po", "allow_po_mcp": True}
        self.assertEqual(resolve_call_agile_mcp(po_cfg, policy=po_pol, writable_workspace=False, workspace_spec=None)["role"], "po")
        self.assertEqual(resolve_call_agile_mcp(po_cfg, policy=po_pol, writable_workspace=False, workspace_spec={"mode": "single", "repo": "r", "ref": "main"})["role"], "po")
        self.assertEqual(resolve_call_agile_mcp(po_cfg, policy=po_pol, writable_workspace=True, workspace_spec={"mode": "single", "repo": "r", "ref": "main"})["role"], "po")
        self.assertEqual(resolve_call_agile_mcp(po_cfg, policy=po_pol, writable_workspace=False, workspace_spec={"mode": "multi", "repos": []})["role"], "reader")
        self.assertIsNone(resolve_call_agile_mcp({"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"reader": "/r"}}, policy=po_pol, writable_workspace=False, workspace_spec=None))
        self.assertEqual(resolve_call_agile_mcp({"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "reader": "/r"}}, policy={}, writable_workspace=True, workspace_spec=None)["role"], "reader")

        # Provider none-mode MCP argv checks (positive and negative).
        self.assertIn("mcp(sov-agile/*)", " ".join(build_vendor_argv("agy", "gemini-4-neon-high", workspace_mode="none", mcp_enabled=True)))
        self.assertIn("edit_file(*)", " ".join(build_vendor_argv("agy", "gemini-4-neon-high", workspace_mode="none", mcp_enabled=True)))
        self.assertNotIn("mcp(sov-agile/*)", " ".join(build_vendor_argv("agy", "gemini-4-neon-high", workspace_mode="none", mcp_enabled=False)))
        self.assertIn("run_terminal_command", " ".join(build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=True)))
        with self.assertRaisesRegex(PermissionError, "forbidden_ro_bind_path"):
            normalize_ro_bind_paths(["/home/sovagent/cursor-lane-home/.config/cursor"])
        self.assertNotIn("--always-approve", " ".join(build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=False)))
        self.assertIn("mcp__sov-agile__*", " ".join(build_vendor_argv("claude", "claude-opus-5-5", workspace_mode="none", mcp_enabled=True)))
        for mode, cfg, want in (("none", None, '{"mcpServers":{}}'), ("read_only", None, '{"mcpServers":{}}'), ("writable", None, '{"mcpServers":{}}'), ("writable", "/tmp/m.json", "/tmp/m.json")):
            a = build_vendor_argv("claude", "claude-opus-5-5", workspace_mode=mode, mcp_config_path=cfg)
            self.assertEqual((a[a.index("--mcp-config") + 1], "--strict-mcp-config" in a), (want, True))
        self.assertIn("mcp_servers.sov_agile.url", " ".join(build_vendor_argv("codex", "gpt-6.2-sol", workspace_mode="none", mcp_url="http://127.0.0.1:18780/mcp", mcp_enabled=True)))

        # Fail-fast caller policy validation at RouterStore init.
        roleless_smoke = LaneSpec(client="grok", service="xai-sub", model="grok-smoke-roleless", family="xai", review_tier="smoke_only")
        smoke_lane = LaneSpec(client="grok", service="xai-sub", model="grok-smoke", family="xai", review_tier="smoke_only", allowed_roles=("smoke",))
        po_lane = LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", allowed_roles=("review", "council", "po"))
        with self.assertRaisesRegex(PermissionError, "po_mcp_requires_allow_po_mcp"):
            RouterStore(":memory:", [po_lane], caller_policies={"bad-po": {"agile_mcp_role": "po"}})

        # submit_call end-to-end: role-less & smoke lanes blocked from po; factory+allow_po_mcp blocked from po writable lane.
        seen: list[tuple[str, dict | None]] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            seen.append((lane.model, kw.get("agile_mcp")))
            return {"ok": True, "state": "done", "answer": lane.model}

        with tempfile.TemporaryDirectory() as td:
            store = RouterStore(
                ":memory:",
                [roleless_smoke, smoke_lane, po_lane],
                executor=fake_exec,
                workspace_root=td,
                agile_mcp=po_cfg,
                caller_policies={
                    "sovworks-author": {"allow_writable_workspace": True, "agile_mcp_role": "factory"},
                    "misconfig-factory": {"allow_writable_workspace": True, "agile_mcp_role": "factory", "allow_po_mcp": True},
                    "sovworks-po": {"allow_writable_workspace": True, "agile_mcp_role": "po", "allow_po_mcp": True},
                },
            )
            try:
                status, row = store.submit_call("sovworks-po", "plan", wait_s=5.0)
                self.assertEqual((status, row["state"], row["answer"]), (200, "done", "claude-opus-5-5"))
                self.assertEqual(seen[-1], ("claude-opus-5-5", {"url": "http://127.0.0.1:18780/mcp", "token_file": "/p", "role": "po"}))

                status_w, row_w = store.submit_call("sovworks-po", "specs", writable_workspace=True, wait_s=5.0)
                self.assertEqual((status_w, row_w["state"], row_w["answer"]), (200, "done", "claude-opus-5-5"))

                with self.assertRaises(LookupError):
                    store.submit_call("sovworks-author", "code", select={"model": "claude-opus-5-5"}, writable_workspace=True, wait_s=5.0)
                with self.assertRaises(LookupError):
                    store.submit_call("misconfig-factory", "code", select={"model": "claude-opus-5-5"}, writable_workspace=True, wait_s=5.0)
            finally:
                store.close()

    def test_real_bwrap_isolates_vendor_dir_skips_volatile_files_and_hides_etc_sovworks(self):
        if not shutil.which("bwrap"):
            self.skipTest("bwrap not installed")
        probe = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"], check=False, capture_output=True)
        if probe.returncode != 0:
            self.skipTest("bwrap userns unavailable in this runner")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home = root / "home"
            vendor_dir = fake_home / ".codex"
            vendor_dir.mkdir(parents=True)
            (vendor_dir / "auth.json").write_text('{"token":"host-ok"}', encoding="utf-8")
            (vendor_dir / "state_5.sqlite").write_text("volatile", encoding="utf-8")
            (vendor_dir / "models_cache.json").write_text("{}", encoding="utf-8")
            (vendor_dir / "config.toml").write_text("host-cfg = 1\n", encoding="utf-8")
            (vendor_dir / "sessions").mkdir()
            (vendor_dir / "sessions" / "s1.json").write_text("{}", encoding="utf-8")

            ws = root / "ws"
            ws.mkdir()
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = str(fake_home)
            try:
                with ExitStack() as stack:
                    script = (
                        "import json, os, pathlib; "
                        "c = pathlib.Path(os.environ['HOME']) / '.codex'; "
                        "auth_ok = (c / 'auth.json').read_text() == '{\"token\":\"host-ok\"}'; "
                        "ro_blocked = False\n"
                        "try:\n"
                        "    (c / 'auth.json').write_text('pwn')\n"
                        "except OSError:\n"
                        "    ro_blocked = True\n"
                        "sqlite_skipped = not (c / 'state_5.sqlite').exists(); "
                        "cache_skipped = not (c / 'models_cache.json').exists(); "
                        "cfg_skipped = not (c / 'config.toml').exists(); "
                        "etc_hidden = (not os.path.isdir('/etc/sovworks')) or (len(os.listdir('/etc/sovworks')) == 0); "
                        "print(json.dumps({'auth_ok': auth_ok, 'ro_blocked': ro_blocked, 'sqlite_skipped': sqlite_skipped, 'cache_skipped': cache_skipped, 'cfg_skipped': cfg_skipped, 'etc_hidden': etc_hidden}))"
                    )
                    for is_rw in (True, False):
                        argv, env = _sandbox_argv([sys.executable, "-c", script], "codex", stack, str(ws), None, writable_cwd=is_rw)
                        res = run_subprocess_adapter(argv, "", timeout_s=15.0, cwd=str(ws), extra_env=env, exact_env=True)
                        self.assertTrue(res["ok"], res)
                        self.assertEqual(json.loads(res["answer"].strip()), {"auth_ok": True, "ro_blocked": True, "sqlite_skipped": True, "cache_skipped": True, "cfg_skipped": True, "etc_hidden": True})
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home

    def test_council_repo_ref_parsing_and_markdown_formatting(self):
        entries = _parse_repo_entries("sov-qa@feat/x, sov-agent")
        self.assertEqual(entries, [{"repo": "sov-qa", "ref": "feat/x"}, "sov-agent"])
        md = format_markdown(
            [{"family": "anthropic", "lane_key": "claude/s/opus", "state": "done", "ok": True, "elapsed_s": 5.0, "call_id": "c1", "answer": "APPROVE"}],
            workspace_repos=["sov-qa@feat/x"],
        )
        self.assertIn("sov-qa@feat/x", md)
        self.assertIn("APPROVE", md)


if __name__ == "__main__":
    unittest.main()
