"""Bubblewrap and throwaway HOME setup for provider CLIs."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

VENDOR_LOGIN_DIRS = {
    "codex": ((".codex", True),),
    "agy": ((".gemini", True), (".config/agy", True)),
    "muse": ((".muse", True), (".config/muse", True)),
    "grok": ((".grok", True), (".config/grok", True)),
    "grok-build": ((".grok", True), (".config/grok", True)),
    "opencode": ((".config/opencode", True), (".local/share/opencode", True), (".local/state/opencode", True), (".cache/opencode", True), (".opencode", True)),
    "claude": ((".claude", True), (".claude.json", True)),
}


ALLOWED_BASE_ENV_VARS = (
    "PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "SSL_CERT_FILE",
    "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "TZ",
)


ALLOWED_GUARD_ENV_VARS = frozenset({"GROK_SANDBOX", "OPENCODE_DISABLE_WRITE", "GIT_TERMINAL_PROMPT"})

_EPHEMERAL_VENDOR_SUBDIRS = frozenset({"log", "logs", "tmp", "cache", "sessions", "session-env", "conversations", "brain", "crashes", "backups", "projects", "plugins", "annotations", "shell_snapshots", "shell-snapshots", "thread-writer-locks", "skills", "hooks", "installed-plugins", "memory-v2", "memtrace", "process-records", "upload_queue", "sandbox-bwrap-sentinel", "docs", "bundles", "bundled"})
_RO_VENDOR_FILES = frozenset({"config.toml", "settings.json", "mcp_config.json", "sandbox.toml", "trusted_folders.toml", "history.jsonl", "cli.log", "last_check.timestamp", "models_cache.json", ".sandbox_migration", "installation_id", ".last-cleanup", "mcp-needs-auth-cache.json"})


def _mount_vendor_isolated(host_path: Path, target: Path, wrapped: list[str], *, skip_files: frozenset[str] = frozenset(), resources=None) -> None:
    """Bind vendor login dirs writable for in-place token renewal; isolate subdirs and lock down config files."""
    if host_path.is_file():
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        wrapped.extend(["--ro-bind", str(host_path), str(target)])
        return
    if not host_path.is_dir():
        return
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    wrapped.extend(["--bind", str(host_path), str(target)])
    for dirpath, dirnames, filenames in os.walk(host_path, followlinks=False):
        cur, rel_base = Path(dirpath), Path(dirpath).relative_to(host_path)
        keep: list[str] = []
        for d in sorted(dirnames):
            if not (cur / d).is_symlink():
                wrapped.extend(["--tmpfs", str(target / rel_base / d)]) if d in _EPHEMERAL_VENDOR_SUBDIRS else keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            src = cur / fn
            if src.is_symlink() or not src.is_file():
                continue
            if fn in skip_files:
                stub = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-skip-"))) / fn if resources else Path("/dev/null")
                if resources:
                    stub.write_text("{}\n", encoding="utf-8")
                    os.chmod(stub, 0o444)
                wrapped.extend(["--ro-bind", str(stub), str(target / rel_base / fn)])
            elif fn in _RO_VENDOR_FILES:
                wrapped.extend(["--ro-bind", str(src), str(target / rel_base / fn)])


def _coerce_env(source) -> dict[str, str]:
    if not source:
        return {}
    return {str(k): str(v) for k, v in (source.items() if isinstance(source, dict) else source)}


def note_grok_tool_read(obj: dict, wanted: list[str], cwd: str, seen: set[str], pending: dict[str, list[str]] | None) -> None:
    et, st, tid = str(obj.get("type") or "").lower(), str(obj.get("status") or "").lower(), str(obj.get("toolCallId") or "")
    locs = [str(x["path"]) for x in (obj.get("locations") if isinstance(obj.get("locations"), list) else ()) if isinstance(x, dict) and x.get("path")]
    ri = obj.get("rawInput") if isinstance(obj.get("rawInput"), dict) else {}
    if pending is not None and tid and et == "tool_call" and str(obj.get("toolName") or "").lower() == "read_file":
        pending.setdefault(tid, []).extend(([str(ri["target_file"])] if ri.get("target_file") else []) + locs)
    elif pending is not None and tid and et == "tool_call_update" and st != "completed" and tid in pending:
        pending[tid].extend(locs)
    if et == "tool_call_update" and st in ("failed", "error", "cancelled") and pending is not None:
        pending.pop(tid, None)
    elif et == "tool_call_update" and st == "completed":
        seen.update(n for p in (pending.pop(tid) + locs if pending is not None and tid in pending else (locs if pending is None else ())) if (n := os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p))) in wanted)


def _sandbox_argv(argv, client, resources, run_cwd, prompt_file, *, writable_cwd: bool = False, lane_env=None, extra_env=None, credential_env=None, ro_bind_paths=(), extra_ro_binds=(), home_ro_binds=(), skip_vendor_files: frozenset[str] = frozenset()):
    if "SOV_AGENT_SANDBOX" in os.environ:
        val = os.environ["SOV_AGENT_SANDBOX"]
        if val.strip().lower() not in ("", "bwrap"):
            raise RuntimeError(f"bwrap sandbox cannot be disabled or weakened via SOV_AGENT_SANDBOX={val!r}")
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin or not os.path.isfile(bwrap_bin) or not os.access(bwrap_bin, os.X_OK):
        raise RuntimeError("bwrap sandbox required but binary unavailable: bwrap")
    real_host_home = Path(os.path.abspath(os.path.expanduser("~")))
    throwaway_home = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-agent-home-")))
    os.chmod(throwaway_home, 0o700)
    home = str(throwaway_home)
    # Override inherited XDG homes in both the subprocess environment and bwrap.
    sandbox_env = {
        "HOME": home,
        "XDG_CONFIG_HOME": f"{home}/.config",
        "XDG_DATA_HOME": f"{home}/.local/share",
        "XDG_STATE_HOME": f"{home}/.local/state",
        "XDG_CACHE_HOME": f"{home}/.cache",
        "RUFF_CACHE_DIR": "/tmp/ruff-cache",
    }
    if client == "agy":
        sandbox_env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
    if client == "muse":
        sandbox_env["MUSE_NO_AUTO_UPDATE"] = "1"
    if client == "cursor":
        sandbox_env.update({"CURSOR_CLI_DISABLE_AUTO_UPDATE": "1", "NO_UPDATE_NOTIFIER": "1", "CURSOR_CONFIG_DIR": f"{home}/.cursor"})
    # Create .local explicitly so intermediate directories are also private.
    for rel in (".config", ".local", ".local/share", ".local/state", ".cache"):
        directory = throwaway_home / rel
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
    # Isolate IPC and host identity; retain networking for vendor HTTPS APIs.
    wrapped = [bwrap_bin, "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr"]
    for path in ("/bin", "/lib", "/lib64", "/etc", "/opt", "/run/systemd/resolve"):
        wrapped.extend(["--ro-bind-try", path, path])
    if os.path.isdir("/etc/sovworks"):
        wrapped.extend(["--tmpfs", "/etc/sovworks"])
    for ro_path in ro_bind_paths or ():
        wrapped.extend(["--ro-bind-try", str(ro_path), str(ro_path)])
    wrapped.extend(["--bind", home, home])
    base_env = {key: os.environ[key] for key in ALLOWED_BASE_ENV_VARS if key in os.environ}
    base_env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    base_env.update({"NO_PROXY": "127.0.0.1,localhost,::1", "PYTHONDONTWRITEBYTECODE": "1"})
    subprocess_env = {**base_env, **_coerce_env(credential_env), **_coerce_env(lane_env), **_coerce_env(extra_env), **sandbox_env}
    if client == "cursor":
        for key in ("CURSOR_API_KEY", "CURSOR_API_KEY_FILE", "GROK_BUILD_API_KEY"):
            subprocess_env.pop(key, None)
    setenv_env = {**{k: v for k, v in _coerce_env(extra_env).items() if k in ALLOWED_GUARD_ENV_VARS}, **sandbox_env}
    for key, value in setenv_env.items():
        wrapped.extend(["--setenv", key, value])
    wrapped.extend(["--bind" if writable_cwd else "--ro-bind", run_cwd, run_cwd, "--chdir", run_cwd])
    if prompt_file and os.path.exists(prompt_file):
        wrapped.extend(["--ro-bind", prompt_file, prompt_file])
    executable = argv[0]
    if os.path.isabs(executable):
        executable = os.path.abspath(executable)
        if not executable.startswith(("/usr/", "/bin/")):
            binary_dir = os.path.dirname(executable)
            wrapped.extend(["--ro-bind", binary_dir, binary_dir])
    if client == "cursor":
        cursor_home = real_host_home / "cursor-lane-home"
        if cursor_home.is_symlink():
            raise PermissionError("symlinked_vendor_login_dir_forbidden: cursor_lane_home_symlink")
        for rel in (".config/cursor", ".cursor/cli-config.json"):
            cur = cursor_home
            for part in Path(rel).parts:
                cur = cur / part
                if cur.is_symlink():
                    raise PermissionError("symlinked_vendor_login_dir_forbidden: vendor_login_symlink_escapes_home")
            src = cursor_home / rel
            if not src.exists():
                continue
            dst = throwaway_home / rel
            if rel == ".cursor/cli-config.json" and src.is_file():
                # Cursor atomically renames over cli-config.json; copying avoids EBUSY on a single-file ro-bind.
                dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
                os.chmod(dst, 0o600)
            else:
                _mount_vendor_isolated(src, dst, wrapped, resources=resources)
    for rel, _ in VENDOR_LOGIN_DIRS.get(client, ()):
        host_path = real_host_home / rel
        _cursor = real_host_home
        for _part in Path(rel).parts:
            _cursor = _cursor / _part
            if _cursor.is_symlink():
                raise PermissionError("symlinked_vendor_login_dir_forbidden: vendor_login_symlink_escapes_home")
        if host_path.exists():
            _mount_vendor_isolated(host_path, throwaway_home / rel, wrapped, skip_files=skip_vendor_files, resources=resources)
    for src, dst in extra_ro_binds or ():
        wrapped.extend(["--ro-bind", str(src), str(dst)])
    for src, rel_dst in home_ro_binds or ():
        dst = throwaway_home / rel_dst
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        wrapped.extend(["--ro-bind", str(src), str(dst)])
    return (wrapped + ["--"] + argv), subprocess_env
