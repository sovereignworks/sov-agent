"""Bubblewrap and throwaway HOME setup for provider CLIs."""
from __future__ import annotations

import logging
import os
import shutil
import tempfile
from pathlib import Path


logger = logging.getLogger(__name__)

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


def _sandbox_argv(argv, client, resources, run_cwd, prompt_file):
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
    extra_env = {
        "HOME": home,
        "XDG_CONFIG_HOME": f"{home}/.config",
        "XDG_DATA_HOME": f"{home}/.local/share",
        "XDG_STATE_HOME": f"{home}/.local/state",
        "XDG_CACHE_HOME": f"{home}/.cache",
    }
    # Create .local explicitly so intermediate directories are also private.
    for rel in (".config", ".local", ".local/share", ".local/state", ".cache"):
        directory = throwaway_home / rel
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
    # Isolate IPC and host identity; retain networking for vendor HTTPS APIs.
    wrapped = [bwrap_bin, "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr"]
    for path in ("/bin", "/lib", "/lib64", "/etc", "/opt"):
        wrapped.extend(["--ro-bind-try", path, path])
    wrapped.extend(["--bind", home, home])
    for key, value in extra_env.items():
        wrapped.extend(["--setenv", key, value])
    wrapped.extend(["--bind", run_cwd, run_cwd, "--chdir", run_cwd])
    if prompt_file and os.path.exists(prompt_file):
        wrapped.extend(["--ro-bind", prompt_file, prompt_file])
    executable = argv[0]
    if os.path.isabs(executable):
        executable = os.path.abspath(executable)
        if not executable.startswith(("/usr/", "/bin/")):
            binary_dir = os.path.dirname(executable)
            wrapped.extend(["--ro-bind", binary_dir, binary_dir])
    resolved_home = real_host_home.resolve()
    for rel, rw in VENDOR_LOGIN_DIRS.get(client, ()):
        host_path = real_host_home / rel
        if not host_path.is_symlink() and not host_path.exists():
            continue
        resolved = host_path.resolve()
        if not resolved.exists():
            logger.warning("sandbox_login_bind_skipped: reason=%s rel=%s", "dangling_symlink", rel)
            continue
        if not resolved.is_relative_to(resolved_home):
            logger.warning("sandbox_login_bind_skipped: reason=%s rel=%s", "symlink_escapes_home", rel)
            continue
        target = throwaway_home / rel
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        wrapped.extend(["--bind" if rw else "--ro-bind", str(resolved), str(target)])
    return (wrapped + ["--"] + argv), extra_env
