"""Isolated read-only change collector running inside bubblewrap with no network or logins."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_COLLECTOR_SCRIPT = r"""
import json, os, subprocess, sys
from pathlib import Path

base_sha = sys.argv[1]
max_patch_bytes = int(sys.argv[2])
work = Path("/work")
git_dir = Path("/trusted.git")
out_dir = Path("/out")
index_path = Path("/tmp/index")
tmp_obj_dir = Path("/tmp/objects")
tmp_obj_dir.mkdir(parents=True, exist_ok=True)

def skip(rel: str) -> bool:
    return (not rel or rel == ".git" or rel.startswith((".git/", "__pycache__/"))
            or "/__pycache__/" in rel or rel.endswith(".pyc"))

for cur_root, dirs, files in os.walk(work, followlinks=False):
    cur = Path(cur_root)
    rel_dir = "" if cur == work else cur.relative_to(work).as_posix()
    if rel_dir:
        if ".git" in dirs or ".git" in files:
            print("nested_git_metadata_forbidden", file=sys.stderr)
            raise SystemExit(3)
    else:
        dirs[:] = [d for d in dirs if d != ".git"]
    dirs[:] = [d for d in dirs if d != "__pycache__"]

env = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/tmp",
    "TMPDIR": "/tmp",
    "LANG": "C.UTF-8",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_PAGER": "cat",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_DIR": str(git_dir),
    "GIT_WORK_TREE": str(work),
    "GIT_INDEX_FILE": str(index_path),
    "GIT_OBJECT_DIRECTORY": str(tmp_obj_dir),
    "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(git_dir / "objects"),
}
base_args = [
    "git",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.sshCommand=false",
    "-c", "core.attributesFile=/dev/null",
    "-c", "core.symlinks=false",
    "-c", "diff.external=",
    "-c", "diff.ignoreSubmodules=all",
    "-c", "submodule.recurse=false",
    "-c", "protocol.allow=never",
    f"--git-dir={git_dir}",
    f"--work-tree={work}",
]

def run_g(*args: str) -> bytes:
    p = subprocess.run([*base_args, *args], cwd=str(work), env=env, capture_output=True, check=False, timeout=90)
    if p.returncode != 0:
        sys.stderr.write((p.stderr or p.stdout or b"").decode("utf-8", "replace")[:400])
        raise SystemExit(4)
    return p.stdout

run_g("read-tree", base_sha)
untracked_raw = run_g("ls-files", "--others", "--exclude-standard", "-z").decode("utf-8", "surrogateescape")
untracked = [p for p in untracked_raw.split("\x00") if not skip(p)]
for rel in untracked:
    cand = work / rel
    if cand.is_symlink():
        print(f"workspace_symlink_forbidden:{rel}", file=sys.stderr)
        raise SystemExit(5)
    try:
        resolved = cand.resolve(strict=True)
    except OSError:
        print(f"workspace_path_invalid:{rel}", file=sys.stderr)
        raise SystemExit(5)
    if not resolved.is_relative_to(work):
        print(f"workspace_path_escape:{rel}", file=sys.stderr)
        raise SystemExit(5)
if untracked:
    run_g("add", "-N", "--", *untracked)
names_raw = run_g("diff", "--no-renames", "--ignore-submodules=all", "--no-ext-diff", "--no-textconv", "--name-only", "-z", base_sha).decode("utf-8", "surrogateescape")
changed = []
for rel in names_raw.split("\x00"):
    if skip(rel):
        continue
    if (work / rel).is_symlink():
        print(f"workspace_symlink_forbidden:{rel}", file=sys.stderr)
        raise SystemExit(5)
    changed.append(rel)
patch = b""
if changed:
    patch = run_g("diff", "--no-renames", "--ignore-submodules=all", "--no-ext-diff", "--no-textconv", base_sha, "--", *changed)
    if len(patch) > max_patch_bytes:
        print("workspace_patch_too_large", file=sys.stderr)
        raise SystemExit(6)
(out_dir / "changed.json").write_text(json.dumps(changed), encoding="utf-8")
(out_dir / "patch").write_bytes(patch)
"""


def _validate_rel_path(rel: object) -> str:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\n" in rel or "\r" in rel:
        raise PermissionError("collector_invalid_path")
    if rel.startswith(("/", ".git/")) or rel == ".git" or "/.git/" in rel or rel.endswith("/.git"):
        raise PermissionError("collector_invalid_path")
    if ".." in Path(rel).parts:
        raise PermissionError("collector_invalid_path")
    return rel


def _bwrap_cmd(ws_path: Path, trusted_git_dir: Path, out_dir: Path, base_sha: str, max_patch_bytes: int) -> list[str]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise PermissionError("isolated_capture_unavailable")
    cmd = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
    ]
    for link_name, target in (("lib", "usr/lib"), ("lib64", "usr/lib64"), ("bin", "usr/bin")):
        if Path(f"/{link_name}").exists():
            cmd.extend(["--symlink", target, f"/{link_name}"])
    if Path("/etc/ld.so.cache").is_file():
        cmd.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])
    cmd.extend([
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", str(ws_path), "/work",
        "--ro-bind", str(trusted_git_dir), "/trusted.git",
        "--bind", str(out_dir), "/out",
        "/usr/bin/python3", "-I", "-c", _COLLECTOR_SCRIPT, base_sha, str(max_patch_bytes),
    ])
    return cmd


def _verify_patch_in_clean_staging(trusted_git_dir: Path, base_sha: str, patch_bytes: bytes) -> None:
    """Re-verify the bounded patch applies cleanly against host-only trusted base objects."""
    if not patch_bytes:
        return
    with tempfile.TemporaryDirectory(prefix="sov-stage-") as stage:
        stage_path = Path(stage)
        cfg = stage_path / "gitconfig"
        cfg.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
        env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(cfg),
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
        }
        hard = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.attributesFile=/dev/null", "-c", "diff.external="]
        checkout = stage_path / "tree"
        p_clone = subprocess.run(["git", *hard, "clone", "--no-hardlinks", "--no-checkout", str(trusted_git_dir), str(checkout)], env=env, capture_output=True, check=False, timeout=60)
        if p_clone.returncode != 0:
            raise RuntimeError("staging_clone_failed")
        p_co = subprocess.run(["git", *hard, "checkout", "--detach", base_sha], cwd=str(checkout), env=env, capture_output=True, check=False, timeout=60)
        if p_co.returncode != 0:
            raise RuntimeError("staging_checkout_failed")
        p_apply = subprocess.run(["git", *hard, "apply", "--check", "--whitespace=nowarn", "-"], cwd=str(checkout), env=env, input=patch_bytes, capture_output=True, check=False, timeout=60)
        if p_apply.returncode != 0:
            raise PermissionError("staging_patch_check_failed")


def _read_regular_nofollow(path: Path, max_bytes: int | None = None) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise PermissionError("collector_invalid_output")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fp = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise
    with fp:
        return fp.read() if max_bytes is None else fp.read(max_bytes)


def collect_changes_isolated(
    ws_path: Path,
    *,
    trusted_git_dir: Path,
    base_sha: str,
    max_patch_bytes: int,
    timeout_s: float = 120.0,
) -> dict:
    """Collect and verify workspace changes with zero host git access to writer-controlled files."""
    root = ws_path.resolve(strict=True)
    git_dir = trusted_git_dir.resolve(strict=True)
    if git_dir.is_relative_to(root):
        raise PermissionError("trusted_git_dir_inside_workspace")
    with tempfile.TemporaryDirectory(prefix="sov-col-out-") as out_tmp:
        out_dir = Path(out_tmp)
        cmd = _bwrap_cmd(root, git_dir, out_dir, base_sha, max_patch_bytes)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout_s)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PermissionError("isolated_capture_failed") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            if "nested_git_metadata_forbidden" in detail or "workspace_symlink_forbidden" in detail or "workspace_path_" in detail:
                raise PermissionError(detail)
            if "workspace_patch_too_large" in detail:
                raise ValueError("workspace_patch_too_large")
            raise RuntimeError(f"isolated_capture_failed:{proc.returncode}:{detail}")
        changed_bytes = _read_regular_nofollow(out_dir / "changed.json", max_bytes=max_patch_bytes + 1)
        changed_raw = json.loads(changed_bytes.decode("utf-8"))
        if not isinstance(changed_raw, list):
            raise PermissionError("collector_invalid_output")
        changed = [_validate_rel_path(x) for x in changed_raw]
        patch_bytes = _read_regular_nofollow(out_dir / "patch", max_bytes=max_patch_bytes + 1)
        if len(patch_bytes) > max_patch_bytes:
            raise ValueError("workspace_patch_too_large")
        _verify_patch_in_clean_staging(git_dir, base_sha, patch_bytes)
        patch_text = patch_bytes.decode("utf-8", "replace")
        return {
            "base_sha": base_sha,
            "changed_files": changed,
            "patch": patch_text,
            "patch_sha256": hashlib.sha256(patch_bytes).hexdigest(),
        }
