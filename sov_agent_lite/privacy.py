"""Loopback validation, secret-file loading, and known-secret log redaction (no prompt blocking)."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import stat
from pathlib import Path
from urllib.parse import urlsplit

_KNOWN_SECRETS: set[str] = set()
_REDACT_PATTERNS = (
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{10,}\b"),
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
