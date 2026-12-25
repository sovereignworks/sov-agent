from __future__ import annotations

import hashlib
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from numbers import Real
from pathlib import Path

DEFAULT_MAX_DEADLINE_S = 600.0
AUTHOR_MAX_DEADLINE_S = 3600.0
MAX_WORKSPACE_PATCH_BYTES = 1_500_000
MAX_WORKSPACE_REPOS = 12
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{4,64}", re.ASCII)
_REPO_SEG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", re.ASCII)
_REF_RE = re.compile(r"[A-Za-z0-9._/-]{1,128}", re.ASCII)
_FORBIDDEN_REPOS = frozenset({"gateway-checks"})


def _positive_finite(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError("deadline_out_of_bounds")  # noqa: TRY004
    try:
        result = float(value)
    except (OverflowError, TypeError, ValueError):
        raise ValueError("deadline_out_of_bounds") from None
    if not math.isfinite(result) or result <= 0:
        raise ValueError("deadline_out_of_bounds")
    return result


def resolve_deadline_s(
    requested_s: float, *, caller_policy: dict | None = None
) -> float:
    requested = _positive_finite(requested_s)
    policy = caller_policy if caller_policy is not None else {}
    extended = policy.get("allow_extended_deadline") is True
    if requested > DEFAULT_MAX_DEADLINE_S and not extended:
        raise PermissionError("extended_deadline_forbidden")
    cap = DEFAULT_MAX_DEADLINE_S
    if extended:
        cap = _positive_finite(
            policy.get("max_deadline_s", AUTHOR_MAX_DEADLINE_S)
        )
        if cap > AUTHOR_MAX_DEADLINE_S:
            raise ValueError("deadline_out_of_bounds")
    if requested > cap:
        raise ValueError("deadline_out_of_bounds")
    return requested


def _validate_repo_name(raw: object) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 128:
        raise ValueError("invalid_workspace_repo")
    parts = raw.split("/")
    if len(parts) not in (1, 2):
        raise ValueError("invalid_workspace_repo")
    for part in parts:
        if part in (".", "..") or _REPO_SEG.fullmatch(part) is None:
            raise ValueError("invalid_workspace_repo")
    if parts[-1].lower() in _FORBIDDEN_REPOS:
        raise PermissionError("forbidden_workspace_repo")
    return raw


def _validate_ref(raw: object) -> str | None:
    if raw is None:
        return None
    if (
        not isinstance(raw, str)
        or _REF_RE.fullmatch(raw) is None
        or raw.startswith(("-", "/", "."))
        or raw.endswith(("/", ".", ".lock"))
        or any(bad in raw for bad in ("..", "//", "/.", ".lock/"))
    ):
        raise ValueError("invalid_workspace_ref")
    return raw


def normalize_workspace_spec(
    *,
    workspace_repo: object = None,
    workspace_ref: object = None,
    workspace_repos: object = None,
    workspace_patch: object = None,
    writable_workspace: bool = False,
) -> dict | None:
    if workspace_repo is None and workspace_repos is None:
        if workspace_ref is not None or workspace_patch is not None:
            raise ValueError("workspace_ref_or_patch_requires_repo")
        return None
    if workspace_repo is not None and workspace_repos is not None:
        raise ValueError("mutually_exclusive_workspace_repo_and_repos")
    if workspace_repos is not None:
        if writable_workspace:
            raise PermissionError("multi_repo_writable_workspace_forbidden")
        if workspace_ref is not None or workspace_patch is not None:
            raise ValueError("multi_repo_workspace_rejects_ref_or_patch")
        if not isinstance(workspace_repos, (list, tuple)) or not 1 <= len(workspace_repos) <= MAX_WORKSPACE_REPOS:
            raise ValueError("invalid_workspace_repos")
        items = []
        seen_names = set()
        for entry in workspace_repos:
            if isinstance(entry, str):
                repo = _validate_repo_name(entry)
                ref = None
            elif isinstance(entry, dict) and set(entry) <= {"repo", "ref"} and "repo" in entry:
                repo = _validate_repo_name(entry["repo"])
                ref = _validate_ref(entry.get("ref"))
            else:
                raise ValueError("invalid_workspace_repos")
            short = repo.split("/")[-1]
            if short in seen_names:
                raise ValueError("duplicate_workspace_repo")
            seen_names.add(short)
            items.append({"repo": repo, "name": short, "ref": ref})
        return {"mode": "multi", "repos": items}

    repo = _validate_repo_name(workspace_repo)
    ref = _validate_ref(workspace_ref)
    patch = None
    if workspace_patch is not None:
        if not isinstance(workspace_patch, str) or len(workspace_patch.encode("utf-8")) > MAX_WORKSPACE_PATCH_BYTES:
            raise ValueError("invalid_workspace_patch")
        patch = workspace_patch
    return {"mode": "single", "repo": repo, "ref": ref, "patch": patch}


def _resolve_mirror_path(mirror_root: Path, repo: str) -> Path:
    root = mirror_root.resolve(strict=True)
    parts = repo.split("/")
    short = parts[-1]
    candidates = []
    if len(parts) == 2:
        owner, name = parts
        candidates.extend([
            root / owner / f"{name}.git",
            root / owner / name,
            root / f"{name}.git",
            root / name,
        ])
    else:
        candidates.extend([root / f"{short}.git", root / short])
    for cand in candidates:
        if cand.exists():
            resolved = cand.resolve(strict=True)
            if not resolved.is_relative_to(root):
                raise PermissionError("mirror_escapes_root")
            return resolved
    raise FileNotFoundError(f"mirror_not_found:{repo}")


_HARDENED_GIT_ARGS = (
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.sshCommand=false",
    "-c", f"core.attributesFile={os.devnull}",
    "-c", "diff.external=",
)
_TRUSTED_GIT_CONFIG = (
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
    f"\tfsmonitor = false\n\thooksPath = {os.devnull}\n\tattributesFile = {os.devnull}\n"
    "\tpager = cat\n\tsshCommand = false\n"
    "[diff]\n\texternal =\n"
    "[protocol]\n\tallow = never\n"
)
_FORBIDDEN_GIT_ENTRIES = (
    "commondir",
    "config.worktree",
    "objects/info/alternates",
    "info/attributes",
    "info/grafts",
)


def _run_git(args: list[str], *, cwd: Path | None = None, env: dict[str, str], input_text: str | None = None, timeout_s: float = 120.0) -> str:
    proc = subprocess.run(
        ["git", *_HARDENED_GIT_ARGS, *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:400]
        cmd_label = " ".join(args[:3])
        raise RuntimeError(f"git_failed: {cmd_label}: {detail}")
    return proc.stdout


def _git_env_with_safe_dir(gitconfig_path: Path) -> dict[str, str]:
    gitconfig_path.write_text("[safe]\n\tdirectory = *\n", encoding="utf-8")
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(gitconfig_path),
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
    }


_REFRESH_LOCK = threading.Lock()
_LAST_REFRESH: dict[str, float] = {}
_REFRESH_COOLDOWN_S = 10.0
_MISSING_REF_TOKENS = ("not our ref", "couldn't find remote ref", "no such ref", "bad object")


def _default_mirror_refresh(mirror_path: Path) -> None:
    cmd_str = os.environ.get("SOV_MIRROR_REFRESH_CMD", "").strip()
    if not cmd_str:
        return
    try:
        proc = subprocess.run(
            shlex.split(cmd_str),
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            print(f"[sov-agent] mirror_refresh_failed path={mirror_path} rc={proc.returncode} err={detail}", file=sys.stderr, flush=True)
    except subprocess.TimeoutExpired:
        print(f"[sov-agent] mirror_refresh_timeout path={mirror_path}", file=sys.stderr, flush=True)


def _refresh_mirror_debounced(
    mirror_path: Path,
    refresh_fn: Callable[[Path], None] | None,
    *,
    cooldown_s: float = _REFRESH_COOLDOWN_S,
) -> bool:
    key = str(mirror_path.resolve())
    with _REFRESH_LOCK:
        now = time.monotonic()
        if cooldown_s > 0 and (now - _LAST_REFRESH.get(key, -1e9)) < cooldown_s:
            return False
        refresher = _default_mirror_refresh if refresh_fn is None else refresh_fn
        refresher(mirror_path)
        _LAST_REFRESH[key] = time.monotonic()
        return True


def _clone_repo_into(
    mirror_path: Path,
    dest: Path,
    *,
    ref: str | None,
    env: dict[str, str],
    refresh_fn: Callable[[Path], None] | None = None,
) -> str:
    _run_git(["clone", "--no-hardlinks", "--no-checkout", str(mirror_path), str(dest)], env=env)
    checkout_target = ref
    if checkout_target is None:
        for candidate in ("origin/main", "main", "HEAD"):
            try:
                _run_git(["rev-parse", "--verify", "--quiet", candidate], cwd=dest, env=env)
                checkout_target = candidate
                break
            except RuntimeError:
                continue
        if checkout_target is None:
            raise RuntimeError("mirror_default_branch_not_found")
        _run_git(["checkout", "--detach", checkout_target], cwd=dest, env=env)
    else:
        checked = False
        for candidate in (checkout_target, f"origin/{checkout_target}"):
            try:
                _run_git(["checkout", "--detach", candidate], cwd=dest, env=env)
                checked = True
                break
            except RuntimeError:
                continue
        if not checked:
            try:
                _run_git(["fetch", "--no-tags", "origin", checkout_target], cwd=dest, env=env)
            except RuntimeError as exc:
                low = str(exc).lower()
                if not any(tok in low for tok in _MISSING_REF_TOKENS):
                    raise
                _refresh_mirror_debounced(mirror_path, refresh_fn)
                _run_git(["fetch", "--no-tags", "origin", checkout_target], cwd=dest, env=env)
            _run_git(["checkout", "--detach", "FETCH_HEAD"], cwd=dest, env=env)
    return _run_git(["rev-parse", "HEAD"], cwd=dest, env=env).strip()


def populate_workspace(
    ws_path: Path,
    spec: dict,
    *,
    mirror_root: Path,
    writable: bool = False,
    refresh_fn: Callable[[Path], None] | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="sov-gitcfg-") as cfg_dir:
        env = _git_env_with_safe_dir(Path(cfg_dir) / "gitconfig")
        if spec["mode"] == "multi":
            repos_meta = []
            for item in spec["repos"]:
                mirror = _resolve_mirror_path(mirror_root, item["repo"])
                dest = ws_path / item["name"]
                sha = _clone_repo_into(mirror, dest, ref=item["ref"], env=env, refresh_fn=refresh_fn)
                repos_meta.append({"repo": item["repo"], "name": item["name"], "sha": sha})
            return {"mode": "multi", "repos": repos_meta, "base_sha": None}

        mirror = _resolve_mirror_path(mirror_root, spec["repo"])
        base_sha = _clone_repo_into(mirror, ws_path, ref=spec["ref"], env=env, refresh_fn=refresh_fn)
        patch = spec.get("patch")
        if patch:
            _run_git(["apply", "--whitespace=nowarn", "-"], cwd=ws_path, env=env, input_text=patch)
            if writable:
                _run_git(
                    ["-c", "user.name=sov-agent", "-c", "user.email=sov-agent@local", "add", "-A"],
                    cwd=ws_path,
                    env=env,
                )
                _run_git(
                    ["-c", "user.name=sov-agent", "-c", "user.email=sov-agent@local", "commit", "--no-gpg-sign", "-m", "sov-agent: apply base patch"],
                    cwd=ws_path,
                    env=env,
                )
                base_sha = _run_git(["rev-parse", "HEAD"], cwd=ws_path, env=env).strip()
        return {"mode": "single", "repo": spec["repo"], "base_sha": base_sha}


def trusted_git_tempdir():
    return tempfile.TemporaryDirectory(prefix="sov-tgit-")


def snapshot_trusted_git_dir(ws_path: Path, dst_parent: Path) -> Path:
    """Copy initial host-created .git directory outside the sandbox before execution."""
    src = ws_path / ".git"
    if src.is_symlink() or not src.is_dir():
        raise PermissionError("workspace_git_dir_tampered")
    dst = dst_parent / "trusted.git"
    shutil.copytree(src, dst, symlinks=True)
    return dst


def _validate_fallback_git_dir(git_dir: Path) -> None:
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise PermissionError("workspace_git_dir_tampered")
    for rel in _FORBIDDEN_GIT_ENTRIES:
        target = git_dir / rel
        if target.is_symlink() or target.exists():
            raise PermissionError(f"workspace_git_entry_forbidden:{rel}")
    for entry in git_dir.rglob("*"):
        if entry.is_symlink():
            raise PermissionError("workspace_git_symlink_forbidden")


def _skip_capture_path(rel: str) -> bool:
    return not rel or rel == ".git" or rel.startswith((".git/", "__pycache__/")) or "/__pycache__/" in rel or rel.endswith(".pyc")


def capture_workspace_changes(
    ws_path: Path,
    *,
    base_sha: str,
    max_patch_bytes: int = MAX_WORKSPACE_PATCH_BYTES,
    trusted_git_dir: Path | None = None,
) -> dict:
    root = ws_path.resolve(strict=True)
    if trusted_git_dir is not None:
        git_dir = trusted_git_dir.resolve(strict=True)
        if git_dir.is_relative_to(root):
            raise PermissionError("trusted_git_dir_inside_workspace")
    else:
        git_dir = root / ".git"
        _validate_fallback_git_dir(git_dir)
    git_cfg = git_dir / "config"
    if git_cfg.is_symlink():
        raise PermissionError("workspace_git_config_symlink")
    git_cfg.write_text(_TRUSTED_GIT_CONFIG, encoding="utf-8")
    git_prefix = ["-c", "protocol.allow=never", f"--git-dir={git_dir}", f"--work-tree={root}"]
    with tempfile.TemporaryDirectory(prefix="sov-gitcfg-") as cfg_dir:
        env = _git_env_with_safe_dir(Path(cfg_dir) / "gitconfig")
        env["GIT_DIR"] = str(git_dir)
        env["GIT_WORK_TREE"] = str(root)
        untracked_raw = _run_git([*git_prefix, "ls-files", "--others", "--exclude-standard", "-z"], cwd=root, env=env)
        untracked = [p for p in untracked_raw.split("\x00") if not _skip_capture_path(p)]
        for rel in untracked:
            candidate = root / rel
            if candidate.is_symlink():
                raise PermissionError(f"workspace_symlink_forbidden:{rel}")
            if not candidate.resolve().is_relative_to(root):
                raise PermissionError(f"workspace_path_escape:{rel}")
        if untracked:
            _run_git([*git_prefix, "add", "-N", "--", *untracked], cwd=root, env=env)
        names_raw = _run_git([*git_prefix, "diff", "--no-renames", "--name-only", "-z", base_sha], cwd=root, env=env)
        changed = []
        for rel in names_raw.split("\x00"):
            if _skip_capture_path(rel):
                continue
            cand = root / rel
            if cand.is_symlink():
                raise PermissionError(f"workspace_symlink_forbidden:{rel}")
            changed.append(rel)
        if not changed:
            return {"base_sha": base_sha, "changed_files": [], "patch": "", "patch_sha256": hashlib.sha256(b"").hexdigest()}
        patch = _run_git([*git_prefix, "diff", "--no-renames", "--no-ext-diff", "--no-textconv", base_sha, "--", *changed], cwd=root, env=env)
        patch_bytes = patch.encode("utf-8")
        if len(patch_bytes) > max_patch_bytes:
            raise ValueError("workspace_patch_too_large")
        return {
            "base_sha": base_sha,
            "changed_files": changed,
            "patch": patch,
            "patch_sha256": hashlib.sha256(patch_bytes).hexdigest(),
        }


class AuthorWorkspace:
    def __init__(
        self,
        base_root: Path,
        call_id: str,
        *,
        caller_policy: dict | None = None,
        writable: bool = False,
    ) -> None:
        policy = caller_policy if caller_policy is not None else {}
        if writable and policy.get("allow_writable_workspace") is not True:
            raise PermissionError("writable_workspace_forbidden")
        if not isinstance(call_id, str) or _CALL_ID.fullmatch(call_id) is None:
            raise ValueError("invalid_call_id")
        self.base_root = Path(base_root).absolute()
        self.call_id = call_id
        self.writable = writable
        self.path = self.base_root / call_id
        self._root_fd: int | None = None
        self._used = False
        self._created = False

    def __enter__(self) -> Path:
        if self._used:
            raise RuntimeError("workspace_already_used")
        self._used = True
        if not shutil.rmtree.avoids_symlink_attacks:
            raise RuntimeError("safe_workspace_cleanup_unavailable")
        fd = os.open(self.base_root.anchor, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in self.base_root.parts[1:]:
                if part == "..":
                    raise ValueError("invalid_base_root")
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=fd,
                )
                os.close(fd)
                fd = next_fd
            root = self.base_root.resolve(strict=True)
            info = root.stat(follow_symlinks=False)
            opened = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or (
                info.st_dev, info.st_ino
            ) != (opened.st_dev, opened.st_ino):
                raise ValueError("invalid_base_root")
            self.path = root / self.call_id
            if not self.path.resolve().is_relative_to(root):
                raise ValueError("workspace_outside_base_root")
            os.mkdir(self.call_id, mode=0o700, dir_fd=fd)
            self._created = True
            self._root_fd = fd
            fd = -1
            return self.path
        finally:
            if fd != -1:
                os.close(fd)

    def __exit__(self, _exc_type, _exc_value, _traceback) -> bool:
        fd = self._root_fd
        if fd is None:
            return False
        try:
            if self._created:
                if _CALL_ID.fullmatch(self.call_id) is None:
                    raise ValueError("invalid_call_id")
                if self.path.parent != self.base_root.resolve(strict=True):
                    raise ValueError("workspace_outside_base_root")
                shutil.rmtree(self.call_id, dir_fd=fd)
                self._created = False
        finally:
            self._root_fd = None
            os.close(fd)
        return False


def create_author_workspace(base_root: Path, call_id: str, *, caller_policy: dict | None = None, writable: bool = False) -> AuthorWorkspace:
    return AuthorWorkspace(base_root, call_id, caller_policy=caller_policy, writable=writable)
