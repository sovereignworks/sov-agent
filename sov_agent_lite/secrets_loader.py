"""Load secrets exclusively from protected regular files."""
import errno
import os
import stat


def _validate(path, st):
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"secret file {path} must not be a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"secret file {path} must be a regular file")
    if hasattr(os, 'geteuid') and st.st_uid != os.geteuid():
        raise PermissionError(
            f"secret file {path} owner uid {st.st_uid} does not match process euid {os.geteuid()}"
        )
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PermissionError(
            f"insecure mode {oct(stat.S_IMODE(st.st_mode))} on secret file {path}; "
            "require 0400 or 0600"
        )


def load_secret_file(
    env_name: str, *, file_path: str | None = None,
    required: bool = True, cred_name: str | None = None,
) -> str | None:
    if os.environ.get(env_name, ''):
        raise ValueError(
            f"{env_name} must not be passed in environment; "
            f"use {env_name}_FILE or CREDENTIALS_DIRECTORY"
        )
    path = file_path or os.environ.get(f'{env_name}_FILE', '').strip()
    candidate = None
    if not path:
        cred_dir = os.environ.get('CREDENTIALS_DIRECTORY', '')
        if cred_dir:
            candidate = os.path.join(cred_dir, cred_name or env_name.lower())
            if os.path.lexists(candidate):
                path = candidate
    if not path:
        if required:
            location = f": {candidate}" if candidate is not None else ''
            raise ValueError(f"missing secret file for {env_name}{location}; credential not delivered")
        return None
    missing_message = f"missing secret file for {env_name}: {path}; credential not delivered"
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise FileNotFoundError(errno.ENOENT, missing_message, path) from None
    _validate(path, before)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(errno.ENOENT, missing_message, path) from None
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"secret file {path} must not be a symlink") from None
        raise
    try:
        after = os.fstat(fd)
        _validate(path, after)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise PermissionError(f"secret file {path} changed while opening")
        with os.fdopen(fd, 'r', encoding='utf-8', newline='') as stream:
            fd = None
            try:
                value = stream.read().rstrip('\r\n')
            except UnicodeError:
                raise ValueError(f"invalid UTF-8 secret file for {env_name}") from None
    finally:
        if fd is not None:
            os.close(fd)
    if not value:
        raise ValueError(f"empty secret file for {env_name}")
    return value
