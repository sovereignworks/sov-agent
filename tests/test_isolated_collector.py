"""Functional tests for isolated read-only change collection."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite.workspaces import (
    capture_workspace_changes,
    normalize_workspace_spec,
    populate_workspace,
    snapshot_trusted_git_dir,
)


def _init_mirror(mirrors: Path, name: str) -> None:
    src = mirrors / f"_src_{name}"
    src.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@local"], cwd=src, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=src, check=True)
    (src / "keep.txt").write_text("base\n", encoding="utf-8")
    (src / "drop.txt").write_text("bye\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=src, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "clone", "--bare", str(src), str(mirrors / f"{name}.git")], check=True, capture_output=True)
    shutil.rmtree(src)


class IsolatedCollectorTests(unittest.TestCase):
    def test_edit_add_delete_nested_dir_and_missing_bwrap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            ws = root / "ws"
            host_only = root / "host_only"
            mirrors.mkdir()
            host_only.mkdir()
            _init_mirror(mirrors, "demo")
            meta = populate_workspace(ws, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
            tgit = snapshot_trusted_git_dir(ws, host_only)

            (ws / "keep.txt").write_text("edited\n", encoding="utf-8")
            (ws / "added.txt").write_text("new\n", encoding="utf-8")
            (ws / "drop.txt").unlink()
            cap = capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=tgit)
            self.assertEqual(sorted(cap["changed_files"]), ["added.txt", "drop.txt", "keep.txt"])
            self.assertIn("deleted file mode", cap["patch"])
            self.assertIn("+edited", cap["patch"])
            self.assertIn("+new", cap["patch"])

            # Bounded patch limit fails closed.
            with self.assertRaises(ValueError):
                capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=tgit, max_patch_bytes=16)

            # Nested metadata folder below top-level fails closed.
            (ws / "sub" / ".git").mkdir(parents=True)
            with self.assertRaises(PermissionError):
                capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=tgit)
            shutil.rmtree(ws / "sub")

            # Missing isolation binary fails closed with zero fallback.
            with patch("sov_agent_lite.collector.shutil.which", return_value=None), self.assertRaises(PermissionError):
                capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=tgit)

    def test_router_writable_path_captures_and_fails_closed_without_snapshot(self) -> None:
        from sov_agent_lite.router import LaneSpec, RouterStore

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            ws_root = root / "ws"
            mirrors.mkdir()
            ws_root.mkdir()
            _init_mirror(mirrors, "demo")
            lane = LaneSpec("claude", "anthropic-sub", "claude-fable-5-2", "anthropic", review_tier="top", allowed_roles=("author",))

            def fake_exec(_lane, _prompt, _timeout, _on_spawn, **kw):
                ws = kw["workspace_dir"]
                (ws / "keep.txt").write_text("from-router\n", encoding="utf-8")
                (ws / "added.txt").write_text("new\n", encoding="utf-8")
                (ws / "drop.txt").unlink()
                return {"ok": True, "state": "done", "answer": "ok"}

            store = RouterStore(
                root / "ledger.sqlite",
                [lane],
                executor=fake_exec,
                workspace_root=ws_root,
                mirror_root=mirrors,
                caller_policies={"author": {"allow_writable_workspace": True}},
            )
            try:
                status_ok, row_ok = store.submit_call(
                    "author", "edit", select={"model": "claude-fable-5-2"},
                    workspace_repo="demo", writable_workspace=True, wait_s=10.0,
                )
                self.assertEqual(status_ok, 200)
                self.assertEqual(row_ok["state"], "done")
                self.assertEqual(sorted(row_ok["changed_files"]), ["added.txt", "drop.txt", "keep.txt"])
                self.assertIn("+from-router", row_ok["workspace_patch"])

                with patch("sov_agent_lite.workspaces.snapshot_trusted_git_dir", return_value=None):
                    status, row = store.submit_call(
                        "author", "edit", select={"model": "claude-fable-5-2"},
                        workspace_repo="demo", writable_workspace=True, wait_s=10.0,
                    )
                self.assertEqual(status, 200)
                self.assertEqual(row["state"], "failed")
                self.assertIn("trusted_git_dir_missing", row["error"])
            finally:
                store.close()
