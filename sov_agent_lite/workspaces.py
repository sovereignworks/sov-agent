from __future__ import annotations

import math
import os
import re
import shutil
import stat
from numbers import Real
from pathlib import Path

DEFAULT_MAX_DEADLINE_S = 600.0
AUTHOR_MAX_DEADLINE_S = 3600.0
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{4,64}", re.ASCII)


def _positive_finite(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, Real):
        raise ValueError("deadline_out_of_bounds")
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

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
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


def create_author_workspace(
    base_root: Path,
    call_id: str,
    *,
    caller_policy: dict | None = None,
    writable: bool = False,
) -> AuthorWorkspace:
    return AuthorWorkspace(
        base_root, call_id, caller_policy=caller_policy, writable=writable
    )
