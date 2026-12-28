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
_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[-_]|$)")
_WORD_RUNS_RE = re.compile(r"^(?:[a-z]{2,}-){2,}[a-z0-9]+$")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_EXACT_TOKEN_RE = re.compile(
    r"\b(?:gh[pous]_[A-Za-z0-9]{36}"
    r"|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_SK_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_-])(sk[-_][A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])")
_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "TZ")


def register_process_secrets(*values: str) -> None:
    for val in values:
        if isinstance(val, str) and len(val.strip()) >= 6:
            _KNOWN_SECRETS.add(val.strip())


def _is_sk_secret(token: str) -> bool:
    body = token[3:]
    if not any(ch.isdigit() for ch in body) or _DATE_PREFIX_RE.match(body):
        return False
    if body.startswith(("proj-", "ant-")):
        return True
    return not _WORD_RUNS_RE.match(body)


def redact_with_count(text: str) -> tuple[str, int]:
    """Redact known secrets and high-precision credential shapes, returning (text, count)."""
    out = str(text or "")
    count = 0
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if secret in out:
            count += out.count(secret)
            out = out.replace(secret, "[REDACTED]")
    out, n = _BEARER_RE.subn(r"\1[REDACTED]", out)
    count += n
    out, n = _EXACT_TOKEN_RE.subn("[REDACTED]", out)
    count += n

    def _sk_sub(match: re.Match[str]) -> str:
        nonlocal count
        tok = match.group(1)
        if _is_sk_secret(tok):
            count += 1
            return "[REDACTED]"
        return tok

    out = _SK_CANDIDATE_RE.sub(_sk_sub, out)
    return out, count


def redact_log_text(text: str) -> str:
    return redact_with_count(text)[0]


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
# limit: cap per-request image count to prevent excessive temp-disk/CLI arg growth; error reports sent count and limit
MAX_ATT_COUNT = 16
# limit: cap raw image bytes per call to fit 32 MiB HTTP JSON body after base64 4/3 expansion; error reports sent bytes and limit
MAX_ATT_BYTES = 20 * 1024 * 1024
# limit: 32 MiB accommodates 20 MiB raw attachments after base64 4/3 expansion plus prompt JSON; 413 reports sent size and limit
MAX_BODY_BYTES = 32 * 1024 * 1024
_MAX_ATT_COUNT, _MAX_ATT_BYTES = MAX_ATT_COUNT, MAX_ATT_BYTES


def _mime_matches_magic(mime: str, data: bytes) -> bool:
    if mime == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if mime == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return mime == "image/gif" and data[:6] in (b"GIF87a", b"GIF89a")


def _safe_tok(val: object) -> str:
    s = repr(val)
    # limit: cap echoed untrusted caller text in 400 errors so huge fields never balloon responses | says: "len="
    return s if len(s) <= 40 else f"{s[:32]}...(len={len(s)})"


def validate_attachments(raw) -> tuple[tuple[str, bytes], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("invalid_attachments_not_list")  # noqa: TRY004
    if len(raw) > MAX_ATT_COUNT:
        raise ValueError(f"too_many_attachments:{len(raw)}>{MAX_ATT_COUNT}")
    out: list[tuple[str, bytes]] = []
    total = 0
    first_err: ValueError | None = None
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"invalid_attachment_entry:idx={idx}")  # noqa: TRY004
        extra = sorted(set(item) - {"mime", "data_b64"})
        if extra:
            shown = ",".join(_safe_tok(k) for k in extra[:4]) + (f"+{len(extra) - 4}" if len(extra) > 4 else "")
            raise ValueError(f"invalid_attachment_keys:idx={idx}:{shown}")
        mime, b64 = item.get("mime"), item.get("data_b64")
        if not isinstance(mime, str) or mime not in _ATT_EXT:
            raise ValueError(f"invalid_attachment_mime:idx={idx}:mime={_safe_tok(mime)}")
        if not isinstance(b64, str) or not b64.strip():
            raise ValueError(f"invalid_attachment_empty:idx={idx}")
        try:
            data = base64.b64decode(b64.strip().encode("ascii"), validate=True)
        except (ValueError, UnicodeError, binascii.Error):
            raise ValueError(f"invalid_attachment_base64:idx={idx}") from None
        if not data:
            raise ValueError(f"invalid_attachment_empty:idx={idx}")
        total += len(data)
        if not _mime_matches_magic(mime, data) and first_err is None:
            first_err = ValueError(f"invalid_attachment_magic:idx={idx}:mime={mime}")
        out.append((mime, data))
    if total > MAX_ATT_BYTES:
        raise ValueError(f"attachments_too_large:{total}>{MAX_ATT_BYTES}")
    if first_err is not None:
        raise first_err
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
