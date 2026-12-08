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

            po_cfg = {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "factory": "/f", "reader": "/r"}}
            with self.assertRaisesRegex(PermissionError, "po_mcp_requires_allow_po_mcp"):
                resolve_call_agile_mcp(po_cfg, policy={"agile_mcp_role": "po"}, writable_workspace=False, workspace_spec=None)
            po_resolved = resolve_call_agile_mcp(
                po_cfg, policy={"agile_mcp_role": "po", "allow_po_mcp": True}, writable_workspace=False, workspace_spec=None,
            )
            self.assertEqual(po_resolved["role"], "po")
            po_multi = resolve_call_agile_mcp(
                po_cfg, policy={"agile_mcp_role": "po", "allow_po_mcp": True}, writable_workspace=False, workspace_spec={"mode": "multi", "repos": []},
            )
            self.assertEqual(po_multi["role"], "reader")
            # Default fallback without policy_role must never escalate to po.
            default_ws = resolve_call_agile_mcp(
                {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "reader": "/r"}},
                policy={}, writable_workspace=True, workspace_spec=None,
            )
            self.assertEqual(default_ws["role"], "reader")
            agy_none = build_vendor_argv("agy", "gemini-4-neon-high", workspace_mode="none", mcp_enabled=True)
            self.assertIn("mcp(sov-agile/*)", " ".join(agy_none))

            from sov_agent_lite.router import LaneSpec, RouterStore

            po_lane = LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", allowed_roles=("review", "council", "po"))
            store = RouterStore(
                ":memory:",
                [po_lane],
                caller_policies={
                    "sovworks-author": {"allow_writable_workspace": True, "agile_mcp_role": "factory"},
                    "sovworks-po": {"allow_writable_workspace": True, "agile_mcp_role": "po", "allow_po_mcp": True},
                },
            )
            try:
                with self.assertRaises(LookupError):
                    store._choose_lane({"model": "claude-opus-5-5"}, None, caller="sovworks-author", writable_workspace=True)
                chosen = store._choose_lane({"model": "claude-opus-5-5"}, None, caller="sovworks-po", writable_workspace=True)
                self.assertEqual(chosen.model, "claude-opus-5-5")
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
                    argv, env = _sandbox_argv([sys.executable, "-c", script], "codex", stack, str(ws), None, writable_cwd=True)
                    res = run_subprocess_adapter(argv, "", timeout_s=15.0, cwd=str(ws), extra_env=env, exact_env=True)
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home
            self.assertTrue(res["ok"], res)
            info = json.loads(res["answer"].strip())
            self.assertEqual(info, {"auth_ok": True, "ro_blocked": True, "sqlite_skipped": True, "cache_skipped": True, "cfg_skipped": True, "etc_hidden": True})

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
