"""Loopback validation, secret-file loading, and known-secret log redaction (no prompt blocking)."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import socket
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

_KNOWN_SECRETS: set[str] = set()
_REDACT_PATTERNS = (
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk[-_]|ghp_|gho_|ghs_|ghu_|github_pat_)[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
)
_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "TZ")


def register_process_secrets(*values: str) -> None:
    for val in values:
        if isinstance(val, str) and len(val.strip()) >= 6:
            _KNOWN_SECRETS.add(val.strip())


def redact_log_text(text: str) -> str:
    out = str(text or "")
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if secret in out:
            out = out.replace(secret, "[REDACTED]")
    out = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]", out)
    out = _REDACT_PATTERNS[1].sub("[REDACTED]", out)
    out = _REDACT_PATTERNS[2].sub("[REDACTED]", out)
    return out


def is_verified_loopback_url(url: str) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    host = parsed.hostname.strip("[]")
    if host == "localhost":
        try:
            infos = socket.getaddrinfo(host, parsed.port or 80, type=socket.SOCK_STREAM)
        except OSError:
            return False
        return bool(infos) and all(ipaddress.ip_address(info[4][0]).is_loopback for info in infos)
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def read_secret_file(path: str | Path) -> str:
    p = Path(path)
    if p.is_symlink():
        raise PermissionError(f"secret_symlink_forbidden:{p.name}")
    st = p.stat()
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"secret_not_regular_file:{p.name}")
    if st.st_mode & 0o077:
        raise PermissionError(f"secret_file_permissions_too_open:{p.name}")
    content = p.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"secret_file_empty:{p.name}")
    register_process_secrets(content)
    return content


def scrubbed_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    if extra_env:
        for k, v in extra_env.items():
            env[str(k)] = str(v)
    return env


_ATT_EXT = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/gif": ".gif"}
_MAX_ATT_COUNT, _MAX_ATT_BYTES = 4, 4 * 1024 * 1024


def _mime_matches_magic(mime: str, data: bytes) -> bool:
    if mime == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if mime == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return mime == "image/gif" and data[:6] in (b"GIF87a", b"GIF89a")


def validate_attachments(raw) -> tuple[tuple[str, bytes], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_ATT_COUNT:
        raise ValueError("invalid_attachments")
    out: list[tuple[str, bytes]] = []
    total = 0
    for item in raw:
        if not isinstance(item, dict) or (set(item) - {"mime", "data_b64"}):
            raise ValueError("invalid_attachments")
        mime, b64 = item.get("mime"), item.get("data_b64")
        if not isinstance(mime, str) or mime not in _ATT_EXT or not isinstance(b64, str) or not b64.strip():
            raise ValueError("invalid_attachments")
        try:
            data = base64.b64decode(b64.strip().encode("ascii"), validate=True)
        except (ValueError, UnicodeError, binascii.Error):
            raise ValueError("invalid_attachments") from None
        total += len(data)
        if not data or total > _MAX_ATT_BYTES or not _mime_matches_magic(mime, data):
            raise ValueError("invalid_attachments")
        out.append((mime, data))
    return tuple(out)


def materialize_attachments(attachments: tuple[tuple[str, bytes], ...], resources) -> tuple[str, list[tuple[str, str]]]:
    folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-att-"))
    os.chmod(folder, 0o700)
    files: list[tuple[str, str]] = []
    for idx, (mime, data) in enumerate(attachments):
        path = os.path.join(folder, f"img_{idx}{_ATT_EXT[mime]}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        files.append((path, mime))
    return folder, files
