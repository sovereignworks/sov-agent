"""Regression tests for isolated git-dir capture and metadata validation."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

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
    (src / "a.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=src, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=src, check=True, capture_output=True)
    subprocess.run(["git", "clone", "--bare", str(src), str(mirrors / f"{name}.git")], check=True, capture_output=True)
    shutil.rmtree(src)


def _plant_marker_config(cfg_path: Path, marker: Path) -> None:
    cfg_path.write_text(
        f"[core]\n\trepositoryformatversion = 0\n\tfsmonitor = sh -c 'touch {marker}'\n"
        f"[diff]\n\texternal = sh -c 'touch {marker}'\n"
        f"[filter \"m\"]\n\tclean = sh -c 'touch {marker}'\n"
        f"[diff \"m\"]\n\ttextconv = sh -c 'touch {marker}'\n",
        encoding="utf-8",
    )


class WorkspaceGitBoundaryTests(unittest.TestCase):
    def test_trusted_git_dir_ignores_tampered_workspace_git_and_attributes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            ws = root / "ws"
            tgit_parent = root / "host_only"
            common_evil = root / "evil_common"
            marker = root / "marker_created"
            mirrors.mkdir()
            tgit_parent.mkdir()
            common_evil.mkdir()
            _init_mirror(mirrors, "demo")
            meta = populate_workspace(ws, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
            trusted_git = snapshot_trusted_git_dir(ws, tgit_parent)

            # Plant every metadata redirect / hook / driver trick inside ws/.git and .gitattributes.
            _plant_marker_config(common_evil / "config", marker)
            _plant_marker_config(ws / ".git" / "config.worktree", marker)
            (ws / ".git" / "commondir").write_text(str(common_evil), encoding="utf-8")
            (ws / ".git" / "info" / "attributes").write_text("* filter=m diff=m\n", encoding="utf-8")
            hook = ws / ".git" / "hooks" / "pre-commit"
            hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
            hook.chmod(0o755)
            (ws / ".gitattributes").write_text("*.txt filter=m diff=m\n", encoding="utf-8")
            (ws / "a.txt").write_text("updated\n", encoding="utf-8")

            cap = capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=trusted_git)
            self.assertFalse(marker.exists())
            self.assertIn("a.txt", cap["changed_files"])
            self.assertNotIn(".git", cap["changed_files"])

            # Even replacing ws/.git with a file/symlink cannot interfere with trusted_git_dir.
            shutil.rmtree(ws / ".git")
            (ws / ".git").symlink_to(common_evil)
            cap2 = capture_workspace_changes(ws, base_sha=meta["base_sha"], trusted_git_dir=trusted_git)
            self.assertFalse(marker.exists())
            self.assertIn("a.txt", cap2["changed_files"])

    def test_fallback_rejects_redirect_entries_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            mirrors.mkdir()
            _init_mirror(mirrors, "demo")
            cases = ("commondir", "config.worktree", "objects/info/alternates", "info/attributes", "info/grafts")
            for idx, rel in enumerate(cases):
                with self.subTest(entry=rel):
                    ws = root / f"ws_{idx}"
                    meta = populate_workspace(ws, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
                    target = ws / ".git" / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text("unexpected", encoding="utf-8")
                    with self.assertRaises(PermissionError):
                        capture_workspace_changes(ws, base_sha=meta["base_sha"])

            ws_sym = root / "ws_sym"
            meta_sym = populate_workspace(ws_sym, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
            (ws_sym / ".git" / "bad_link").symlink_to(root)
            with self.assertRaises(PermissionError):
                capture_workspace_changes(ws_sym, base_sha=meta_sym["base_sha"])

            # Trusted dir placed inside workspace must also be refused.
            with self.assertRaises(PermissionError):
                capture_workspace_changes(ws_sym, base_sha=meta_sym["base_sha"], trusted_git_dir=ws_sym / ".git")
