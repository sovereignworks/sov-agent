"""Bubblewrap and throwaway HOME setup for provider CLIs."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

# Bind login paths directly; never copy credentials into the throwaway home.
# Preserve writable session/OAuth storage, including supported alternate paths.
VENDOR_LOGIN_DIRS = {
    # RW for authentication refresh and session/history writes.
    "codex": ((".codex", True),),
    # Both paths remain RW for OAuth refresh and session/config persistence.
    "agy": ((".gemini", True), (".config/agy", True)),
    # Both paths remain RW for authentication refresh and session/log writes.
    "muse": ((".muse", True), (".config/muse", True)),
    # Both paths remain RW for authentication refresh and session persistence.
    "grok": ((".grok", True), (".config/grok", True)),
    "grok-build": ((".grok", True), (".config/grok", True)),
    # Config, auth, state and cache paths remain RW for provider CLI updates.
    "opencode": ((".config/opencode", True), (".local/share/opencode", True), (".local/state/opencode", True), (".cache/opencode", True), (".opencode", True)),
    # .claude is RW for OAuth refresh and session logs; .claude.json is also
    # mutable CLI state/configuration, so retain RW access for CLI updates.
    "claude": ((".claude", True), (".claude.json", True)),
}


ALLOWED_BASE_ENV_VARS = (
    "PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "SSL_CERT_FILE",
    "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "TZ",
)


ALLOWED_GUARD_ENV_VARS = frozenset({"GROK_SANDBOX", "OPENCODE_DISABLE_WRITE", "GIT_TERMINAL_PROMPT"})

_EPHEMERAL_VENDOR_SUBDIRS = frozenset({
    "log", "logs", "tmp", "cache", "sessions", "conversations",
    "brain", "crashes", "backups", "projects", "plugins", "annotations",
    "shell_snapshots", "thread-writer-locks", "skills",
})
_EPHEMERAL_VENDOR_FILES = frozenset({
    "config.toml", "mcp_config.json", "history.jsonl", "cli.log",
    "last_check.timestamp", "models_cache.json", ".sandbox_migration",
    "installation_id",
})
_EPHEMERAL_VENDOR_SUFFIXES = (
    ".lock", ".db", ".db-shm", ".db-wal",
    ".sqlite", ".sqlite-shm", ".sqlite-wal", ".sqlite3",
)


def _mount_vendor_isolated(host_path: Path, target: Path, wrapped: list[str]) -> None:
    """Mount host vendor auth files read-only inside a fresh ephemeral dir for writable author calls."""
    if host_path.is_file():
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        wrapped.extend(["--ro-bind", str(host_path), str(target)])
        return
    if not host_path.is_dir():
        return
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(host_path, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in _EPHEMERAL_VENDOR_SUBDIRS and not (cur / d).is_symlink()
        ]
        for filename in sorted(filenames):
            if filename in _EPHEMERAL_VENDOR_FILES or filename.endswith(_EPHEMERAL_VENDOR_SUFFIXES):
                continue
            src = cur / filename
            if src.is_symlink() or not src.is_file():
                continue
            dst = target / src.relative_to(host_path)
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            wrapped.extend(["--ro-bind", str(src), str(dst)])


def _coerce_env(source):
    if not source:
        return {}
    items = source.items() if isinstance(source, dict) else source
    coerced = {}
    for key, value in items:
        coerced[str(key)] = str(value)
    return coerced


def _sandbox_argv(argv, client, resources, run_cwd, prompt_file, *, writable_cwd: bool = False, lane_env=None, extra_env=None, credential_env=None, ro_bind_paths=(), extra_ro_binds=(), home_ro_binds=()):
    if writable_cwd and client == "claude":
        raise PermissionError("claude_writable_workspace_forbidden")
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
    }
    if client == "agy":
        sandbox_env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
    if client == "muse":
        sandbox_env["MUSE_NO_AUTO_UPDATE"] = "1"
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
    base_env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    subprocess_env = {}
    subprocess_env.update(base_env)
    subprocess_env.update(_coerce_env(credential_env))
    subprocess_env.update(_coerce_env(lane_env))
    subprocess_env.update(_coerce_env(extra_env))
    subprocess_env.update(sandbox_env)
    setenv_env = {}
    setenv_env.update({key: value for key, value in _coerce_env(extra_env).items() if key in ALLOWED_GUARD_ENV_VARS})
    setenv_env.update(sandbox_env)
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
    for rel, rw in VENDOR_LOGIN_DIRS.get(client, ()):
        host_path = real_host_home / rel
        _cursor = real_host_home
        for _part in Path(rel).parts:
            _cursor = _cursor / _part
            if _cursor.is_symlink():
                raise PermissionError("symlinked_vendor_login_dir_forbidden: vendor_login_symlink_escapes_home")
        if host_path.exists():
            target = throwaway_home / rel
            if writable_cwd:
                _mount_vendor_isolated(host_path, target, wrapped)
            else:
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                wrapped.extend(["--bind" if rw else "--ro-bind", str(host_path), str(target)])
    for src, dst in extra_ro_binds or ():
        wrapped.extend(["--ro-bind", str(src), str(dst)])
    for src, rel_dst in home_ro_binds or ():
        dst = throwaway_home / rel_dst
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        wrapped.extend(["--ro-bind", str(src), str(dst)])
    return (wrapped + ["--"] + argv), subprocess_env
