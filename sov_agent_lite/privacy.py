import ipaddress
import os
import re
import socket
from collections.abc import Sequence
from urllib.parse import urlsplit

PRIVACY_ORDER = {'external_ok': 0, 'external_redacted': 1, 'local_only': 2}
_MASK = '[' + 'REDACTED' + ']'
_ALLOWED_ENV = frozenset((
    'PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'USER', 'LOGNAME',
    'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME',
    'AGY_CLI_DISABLE_AUTO_UPDATE',
))
_TOKENS = re.compile(
    r'\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@\x27\"]+:[^\s/@\x27\"]+@'
    r'|\b(?:gh[pous]_|github_pat_|sk-)[A-Za-z0-9_-]+'
    r'|\bgho_[A-Za-z0-9_-]+'
    r'|\bAKIA[0-9A-Z]{16}(?![0-9A-Z])'
    r'|\bxox[bpas]-[A-Za-z0-9-]+'
    r'|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'
    r'|\bBasic\s+[A-Za-z0-9+/=]{8,}'
    r'|\bBearer\s+[A-Za-z0-9._~+/-]{8,}',
    re.I,
)
_PEM = re.compile(r'-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----', re.S)
_HOSTS = re.compile(r'(?<![\w-])(?:[A-Za-z0-9-]+\.)+' + 'ts' + r'\.net\b', re.I)
_IPV4 = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
_IPV6 = re.compile(
    r'(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,}'
    r'[0-9A-Fa-f:.]*(?:%[A-Za-z0-9_.-]+)?(?![\w:])'
)


def effective_privacy_tier(tiers: Sequence[str], *, floor: str = 'external_ok') -> str:
    values = [PRIVACY_ORDER[tier] for tier in tiers] or [2]
    level = max(PRIVACY_ORDER[floor], max(values))
    return next(tier for tier, rank in PRIVACY_ORDER.items() if rank == level)


def _redact_ip(match):
    try:
        address = ipaddress.ip_address(match.group())
    except ValueError:
        return match.group()
    a, b, _, _ = address.packed
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127):
        return _MASK
    return match.group()


def _redact_ipv6(match):
    value = match.group()
    candidate = value.rstrip('.')
    suffix = value[len(candidate):]
    try:
        address = ipaddress.IPv6Address(candidate)
    except ValueError:
        return value
    if address.is_private or address.is_link_local:
        return _MASK + suffix
    return value


def redact_text(text: str) -> str:
    text = _PEM.sub(_MASK, text)
    text = _TOKENS.sub(_MASK, text)
    text = _IPV6.sub(_redact_ipv6, text)
    return _IPV4.sub(_redact_ip, _HOSTS.sub(_MASK, text))


def contains_sensitive_data(text: str) -> bool:
    return redact_text(text) != text


def is_verified_loopback_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        if parsed.scheme != 'http' or parsed.username is not None or parsed.password is not None:
            return False
        if parsed.hostname not in ('localhost', '127.0.0.1', '::1'):
            return False
        if parsed.port == 0:
            return False
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port or 80, type=socket.SOCK_STREAM)
        return bool(addresses) and all(ipaddress.ip_address(item[4][0]).is_loopback for item in addresses)
    except (ValueError, OSError, TypeError):
        return False


def scrubbed_env(extra=None) -> dict[str, str]:
    source = dict(os.environ)
    if extra is not None:
        source.update(extra)
    result = {key: str(value) for key, value in source.items() if key in _ALLOWED_ENV}
    result['NO_PROXY'] = '127.0.0.1,localhost,::1'
    return result
