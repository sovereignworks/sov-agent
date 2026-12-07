import contextlib
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

from sov_agent_lite.cli import _load_config, _store
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import build_vendor_argv
from sov_agent_lite.vendor_sandbox import _sandbox_argv
from sov_agent_lite.workspaces import (
    capture_workspace_changes,
    normalize_workspace_spec,
    populate_workspace,
)


def _make_bare_mirror(mirror_root: Path, name: str, files: dict[str, str]) -> Path:
    work = mirror_root / f"_work_{name}"
    work.mkdir(parents=True)
    git_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "-C", str(work), "init", "-b", "main", "-q"], env=git_env, check=True)
    for rel, content in files.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "add", "."], env=git_env, check=True)
    subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"], env=git_env, check=True)
    bare = mirror_root / f"{name}.git"
    subprocess.run(["git", "clone", "--bare", "-q", str(work), str(bare)], env=git_env, check=True)
    return bare


class RealWorkspaceExecutionTests(unittest.TestCase):
    def test_build_vendor_argv_modes_and_policy_controlled_authoring(self):
        codex_ro = build_vendor_argv("codex", "gpt-6.2-sol", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("-C", codex_ro)
        self.assertIn("read-only", codex_ro)
        codex_rw = build_vendor_argv("codex", "gpt-6.2-sol", workspace="/tmp/ws", workspace_mode="writable")
        self.assertIn("--dangerously-bypass-approvals-and-sandbox", codex_rw)
        self.assertNotIn("read-only", codex_rw)

        agy_ro = build_vendor_argv("agy", "gemini-4", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--mode", agy_ro)
        self.assertIn("read_file(*)", agy_ro[-1])
        self.assertIn("command(*)", agy_ro[-1])
        agy_rw = build_vendor_argv("agy", "gemini-4", workspace="/tmp/ws", workspace_mode="writable")
        self.assertIn("auto", agy_rw)
        self.assertIn("--dangerously-skip-permissions", agy_rw)

        muse_ro = build_vendor_argv("muse", "muse-1", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--disable-write", muse_ro)
        self.assertNotIn("--disable-shell", muse_ro)
        muse_rw = build_vendor_argv("muse", "muse-1", workspace="/tmp/ws", workspace_mode="writable")
        self.assertNotIn("--disable-write", muse_rw)
        self.assertNotIn("--disable-shell", muse_rw)

        grok_ro = build_vendor_argv("grok-build", "grok-4.7", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--disallowed-tools", grok_ro)
        self.assertIn("--cwd", grok_ro)
        grok_rw = build_vendor_argv("grok-build", "grok-4.7", workspace="/tmp/ws", workspace_mode="writable")
        self.assertNotIn("--disallowed-tools", grok_rw)
        self.assertIn("bypassPermissions", grok_rw)

        claude_ro = build_vendor_argv("claude", "claude-opus", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--add-dir", claude_ro)
        self.assertIn("dontAsk", claude_ro)
        self.assertIn("Read,Glob,Grep,Bash", claude_ro)
        claude_rw = build_vendor_argv("claude", "claude-fable-5-2", workspace="/tmp/ws", workspace_mode="writable")
        self.assertIn("--add-dir", claude_rw)
        self.assertIn("bypassPermissions", claude_rw)
        self.assertIn("Read,Edit,Write,Glob,Grep,Bash", claude_rw)

    def test_sandbox_supports_claude_writable_isolated(self):
        with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
            wrapped, _ = _sandbox_argv(["claude"], "claude", stack, td, None, writable_cwd=True)
            self.assertIn("--bind", wrapped)
            self.assertIn(td, wrapped)

    def test_normalize_workspace_spec_validation(self):
        with self.assertRaises(PermissionError):
            normalize_workspace_spec(workspace_repo="sovereignworks/gateway-checks")
        with self.assertRaises(PermissionError):
            normalize_workspace_spec(workspace_repos=["sov-qa", "sov-agent"], writable_workspace=True)
        with self.assertRaises(ValueError):
            normalize_workspace_spec(workspace_repo="../etc/passwd")
        spec = normalize_workspace_spec(workspace_repos=["sov-qa", {"repo": "sovereignworks/sov-agent", "ref": "main"}])
        self.assertEqual(spec["mode"], "multi")
        self.assertEqual([r["name"] for r in spec["repos"]], ["sov-qa", "sov-agent"])

    def test_populate_and_capture_multi_file_edits_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            mirrors.mkdir()
            _make_bare_mirror(mirrors, "demo", {"a.py": "x = 1\n", "b.py": "y = 2\n"})
            ws = root / "ws"
            ws.mkdir()
            meta = populate_workspace(ws, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
            self.assertEqual(len(meta["base_sha"]), 40)
            (ws / "a.py").write_text("x = 10\n", encoding="utf-8")
            (ws / "c.py").write_text("z = 30\n", encoding="utf-8")
            captured = capture_workspace_changes(ws, base_sha=meta["base_sha"])
            self.assertEqual(captured["changed_files"], ["a.py", "c.py"])
            self.assertIn("+x = 10", captured["patch"])
            self.assertIn("+z = 30", captured["patch"])

            (ws / "evil").symlink_to("/etc/passwd")
            with self.assertRaises(PermissionError):
                capture_workspace_changes(ws, base_sha=meta["base_sha"])

    def test_http_end_to_end_author_and_council_workspaces_and_claude_role_guard(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            ws_root = root / "workspaces"
            mirrors.mkdir()
            ws_root.mkdir()
            _make_bare_mirror(mirrors, "app-one", {"mod.py": "VAL = 1\n", "info.txt": "VAL = 1\n"})
            _make_bare_mirror(mirrors, "app-two", {"other.txt": "OTHER = 2\n"})

            seen = []

            def fake_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None, workspace_dir=None, effort=None, writable_workspace=False, workspace_mode=None):
                ws = Path(workspace_dir)
                seen.append((lane.client, writable_workspace, workspace_mode, sorted(p.name for p in ws.iterdir() if p.name != ".git")))
                if writable_workspace:
                    (ws / "mod.py").write_text("VAL = 42\n", encoding="utf-8")
                    (ws / "test_mod.py").write_text("assert True\n", encoding="utf-8")
                    return {"ok": True, "state": "done", "answer": "edited 2 files"}
                val1 = (ws / "app-one" / "info.txt").read_text(encoding="utf-8").strip()
                val2 = (ws / "app-two" / "other.txt").read_text(encoding="utf-8").strip()
                return {"ok": True, "state": "done", "answer": f"{val1} | {val2}"}

            lanes = [
                LaneSpec("claude", "anthropic", "claude-opus-5-5", "anthropic", review_tier="top", allowed_roles=("review", "council")),
                LaneSpec("codex", "openai", "gpt-6.2-sol", "openai", review_tier="top"),
                LaneSpec("claude", "anthropic", "claude-fable-5-2", "anthropic", review_tier="top", allowed_roles=("author", "review", "council")),
            ]
            store = RouterStore(
                str(root / "db.sqlite"),
                lanes,
                executor=fake_executor,
                workspace_root=ws_root,
                mirror_root=mirrors,
                caller_policies={"author": {"allow_writable_workspace": True}, "council": {}},
            )
            srv = create_server(store, {"tok-author": "author", "tok-council": "council"})
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_port}"
            try:
                req = Request(
                    base + "/v1/calls",
                    data=json.dumps({
                        "prompt": "update mod.py",
                        "select": {"review_tier": "top"},
                        "input_tiers": ["external_ok"],
                        "writable_workspace": True,
                        "workspace_repo": "app-one",
                        "wait_s": 5.0,
                    }).encode(),
                    headers={"Authorization": "Bearer tok-author", "Content-Type": "application/json"},
                )
                with urlopen(req, timeout=10) as resp:
                    author_run = json.loads(resp.read().decode())
                self.assertEqual(author_run["state"], "done")
                self.assertEqual(author_run["family"], "openai")
                self.assertEqual(author_run["changed_files"], ["mod.py", "test_mod.py"])
                self.assertIn("+VAL = 42", author_run["workspace_patch"])

                req_fable = Request(
                    base + "/v1/calls",
                    data=json.dumps({
                        "prompt": "author with fable",
                        "select": {"model": "claude-fable-5-2"},
                        "input_tiers": ["external_ok"],
                        "writable_workspace": True,
                        "workspace_repo": "app-one",
                        "wait_s": 5.0,
                    }).encode(),
                    headers={"Authorization": "Bearer tok-author", "Content-Type": "application/json"},
                )
                with urlopen(req_fable, timeout=10) as resp:
                    fable_run = json.loads(resp.read().decode())
                self.assertEqual(fable_run["state"], "done")
                self.assertEqual(fable_run["family"], "anthropic")
                self.assertEqual(fable_run["lane_key"], "claude/anthropic/claude-fable-5-2")
                self.assertEqual(fable_run["changed_files"], ["mod.py", "test_mod.py"])

                req2 = Request(
                    base + "/v1/calls",
                    data=json.dumps({
                        "prompt": "inspect both repos",
                        "select": {"family": "anthropic"},
                        "input_tiers": ["external_ok"],
                        "workspace_repos": ["app-one", "app-two"],
                        "wait_s": 5.0,
                    }).encode(),
                    headers={"Authorization": "Bearer tok-council", "Content-Type": "application/json"},
                )
                with urlopen(req2, timeout=10) as resp:
                    council_run = json.loads(resp.read().decode())
                self.assertEqual(council_run["state"], "done")
                self.assertEqual(council_run["answer"], "VAL = 1 | OTHER = 2")
                self.assertEqual(seen[0][:3], ("codex", True, "writable"))
                self.assertEqual(seen[1][:3], ("claude", True, "writable"))
                self.assertEqual(seen[2][:3], ("claude", False, "read_only"))
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_cli_loads_claude_default_allowed_roles_and_mirror_root(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "lanes.json"
            cfg.write_text(json.dumps({
                "workspace_root": td,
                "mirror_root": td,
                "lanes": [
                    {"client": "claude", "service": "anthropic", "model": "claude-opus-5-5", "family": "anthropic", "review_tier": "top"},
                ],
            }), encoding="utf-8")
            lanes, _, _ = _load_config(str(cfg))
            self.assertEqual(lanes[0].allowed_roles, ("review", "council"))
            store = _store(str(Path(td) / "db.sqlite"), str(cfg))
            try:
                self.assertEqual(store.mirror_root, Path(td))
            finally:
                store.close()
