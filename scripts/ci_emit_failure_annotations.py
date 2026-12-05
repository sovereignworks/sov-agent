"""Report failed CI tests as GitHub Actions error annotations."""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sov_agent_lite.privacy import redact_log_text


_TRIVIAL_VALUES = frozenset(("", "0", "1", "true", "false", "yes", "no"))
_SECRET_NAME_PARTS = (
    "SECRET", "TOKEN", "PASS", "PWD", "KEY", "DSN", "CREDENTIAL", "CRED",
    "AUTH", "COOKIE", "BEARER", "CONN", "CONNECTION",
)
_SECRET_QUERY_PARTS = (
    "SECRET", "TOKEN", "PASS", "PWD", "KEY", "AUTH", "SIG", "CRED",
    "APIKEY", "COOKIE", "BEARER", "SESSION", "JWT", "DSN",
)
_NON_SECRET_METADATA_SUFFIXES = (
    "_SOCK", "_DIR", "_PATH", "_FILE", "_HOST", "_PORT", "_NAME", "_ID",
    "_ENABLED", "_MODE", "_TYPE", "_VERSION", "_REF",
)
_NON_SECRET_ENV_NAMES = frozenset(("PWD", "OLDPWD", "KEYMAP", "COLORTERM", "TERM"))
_KV_SECRET = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]*"""
    r"""(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|bearer|session|jwt|dsn|auth|credential|cred|cookie|sig)"""
    r"""["']?\s*[:=]\s*"""
    r"""(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^\s;,&?#"'}\]]+))"""
)
_FAILURE_HEADER = re.compile(
    r"^={70}\r?\n(FAIL|ERROR):[ \t]+([^\r\n]+)\r?\n-{70}(?=\r?$)",
    re.MULTILINE,
)
_SEPARATOR = re.compile(r"^(?:={70}|-{70})\r?$", re.MULTILINE)
_FRAME = re.compile(r'File "([^"\r\n]+)", line ([0-9]+)')
_JSON_OBJECT_START = re.compile(r"\{")
_GATE_FIELDS = (
    "stage", "reason", "passed_on_base", "errored_on_base",
    "changed_behaviour_tests",
)


def _add_secret(secrets, raw):
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.lower() not in _TRIVIAL_VALUES:
            secrets.update((raw, stripped))


def _environment_secrets():
    secrets = set()
    for name, value in os.environ.items():
        parsed = None
        has_secret_query = False
        if "://" in value:
            try:
                parsed = urlsplit(value)
            except ValueError:
                pass

        if parsed is not None:
            credential = parsed.password
            if not credential and parsed.username and "@" in value:
                credential = parsed.username
            if credential:
                _add_secret(secrets, value)
                _add_secret(secrets, credential)
                _add_secret(secrets, unquote(credential))

            for component in (parsed.query, parsed.fragment):
                for key, query_value in parse_qsl(component, keep_blank_values=False):
                    upper_key = key.upper()
                    if any(part in upper_key for part in _SECRET_QUERY_PARTS):
                        has_secret_query = True
                        _add_secret(secrets, value)
                        _add_secret(secrets, query_value)
                        _add_secret(secrets, unquote(query_value))

        has_kv_match = False
        for match in _KV_SECRET.finditer(value):
            has_kv_match = True
            raw_val = match.group(1) or match.group(2) or match.group(3) or ""
            if raw_val:
                _add_secret(secrets, raw_val)
                _add_secret(secrets, unquote(raw_val))
                _add_secret(secrets, value)
                if match.group(1) is not None and r'\"' in raw_val:
                    _add_secret(secrets, raw_val.replace(r'\"', '"'))

        upper_name = name.upper()
        if (
            upper_name in _NON_SECRET_ENV_NAMES
            or upper_name.endswith(_NON_SECRET_METADATA_SUFFIXES)
            or not any(part in upper_name for part in _SECRET_NAME_PARTS)
        ):
            continue

        if (
            upper_name.endswith("_URL")
            and parsed is not None
            and parsed.scheme in ("http", "https")
            and parsed.netloc
            and "@" not in parsed.netloc
            and not has_secret_query
            and not has_kv_match
        ):
            continue

        _add_secret(secrets, value)

    return tuple(sorted(secrets, key=lambda secret: (-len(secret), secret)))


def _scrubber():
    secrets = _environment_secrets()

    def scrub(text):
        return redact_log_text(text, secrets=secrets)

    return scrub


def _traceback_tail(text, limit):
    limit = max(0, limit)
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[-limit:] if limit else ""
    return "..." + text[-(limit - 3):]


def _repo_location(traceback, repo_root):
    for frame in reversed(list(_FRAME.finditer(traceback))):
        filename, line_number = frame.groups()
        try:
            line = int(line_number)
            path = (repo_root / filename).resolve().relative_to(repo_root)
        except (OSError, RuntimeError, ValueError):
            continue
        if line > 0 and path.parts:
            return path.as_posix(), line
    return None, None


def parse_unittest_failures(
    text, *, repo_root, max_annotations=10, max_message_chars=600
):
    """Return annotation fields for unittest failure and error blocks."""
    if max_annotations <= 0:
        return []

    repo_root = repo_root.resolve()
    scrub = _scrubber()
    annotations = []
    for header in _FAILURE_HEADER.finditer(text):
        kind, test_id = header.groups()
        test_id = test_id.strip()
        if not test_id:
            continue

        separator = _SEPARATOR.search(text, header.end() + 1)
        end = separator.start() if separator else len(text)
        traceback = text[header.end():end].strip("\r\n").rstrip()
        file, line = _repo_location(traceback, repo_root)

        title = scrub(f"{kind}: {test_id}")
        short_tb = _traceback_tail(scrub(traceback), max_message_chars)
        annotations.append(
            {
                "title": title,
                "message": f"\n{title}\n{short_tb}",
                "file": scrub(file) if file is not None else None,
                "line": line,
            }
        )
        if len(annotations) >= max_annotations:
            break

    return annotations


def _last_json_object(raw_text):
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError:
        pass
    except (RecursionError, ValueError):
        return None

    decoder = json.JSONDecoder()
    last_object = None
    position = 0
    while match := _JSON_OBJECT_START.search(raw_text, position):
        try:
            last_object, position = decoder.raw_decode(raw_text, match.start())
        except (ValueError, RecursionError):
            position = match.end()
    return last_object


def parse_red_green_failure(raw_text, *, max_message_chars=600):
    """Return an annotation for a failing red-green gate, if present."""
    data = _last_json_object(raw_text)
    if not isinstance(data, dict) or data.get("ok") is not False:
        return None

    scrub = _scrubber()
    stage = data.get("stage") or "unknown"
    title = scrub(f"red_green_gate: {stage}")
    values = [
        scrub(value if isinstance(value, str) else json.dumps(value))
        for value in (stage, *(data.get(field) for field in _GATE_FIELDS[1:]))
    ]
    labels = [f"{field}: " for field in _GATE_FIELDS]
    label_chars = sum(map(len, labels)) + len(labels) - 1
    limit = max(0, max_message_chars)
    if limit < label_chars:
        message = "\n".join(label + value for label, value in zip(labels, values))
        return {"title": title, "message": message[:limit]}

    remaining = limit - label_chars
    allocations = [0] * len(values)
    for count, index in enumerate(sorted(range(len(values)), key=lambda i: len(values[i]))):
        allocation = min(len(values[index]), remaining // (len(values) - count))
        allocations[index] = allocation
        remaining -= allocation

    lines = []
    for label, value, allocation in zip(labels, values, allocations):
        if len(value) > allocation:
            value = value[:allocation - 3] + "..." if allocation > 3 else value[:allocation]
        lines.append(label + value)

    return {"title": title, "message": "\n".join(lines)}


def _escape(text, *, property_value=False):
    escaped = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if property_value:
        escaped = escaped.replace(":", "%3A").replace(",", "%2C")
    return escaped


def format_error_annotation(message, *, title=None, file=None, line=None):
    properties = []
    if file is not None:
        properties.append(f"file={_escape(file, property_value=True)}")
    if line is not None:
        properties.append(f"line={line}")
    if title is not None:
        properties.append(f"title={_escape(title, property_value=True)}")
    suffix = " " + ",".join(properties) if properties else ""
    sep = ":" + ":"
    return f"{sep}error{suffix}{sep}{_escape(message)}"


def _read_log(path):
    if path is None:
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unittest-log", type=Path)
    parser.add_argument("--red-green-json", type=Path)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--max-annotations", type=int, default=10)
    parser.add_argument("--max-message-chars", type=int, default=600)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 0

    if args.max_annotations <= 0:
        return 0

    try:
        annotations = parse_unittest_failures(
            _read_log(args.unittest_log),
            repo_root=args.repo_root,
            max_annotations=args.max_annotations,
            max_message_chars=args.max_message_chars,
        )
        if not annotations:
            fallback = parse_red_green_failure(
                _read_log(args.red_green_json),
                max_message_chars=args.max_message_chars,
            )
            if fallback is not None:
                annotations.append(fallback)

        for annotation in annotations:
            print(format_error_annotation(**annotation), flush=True)
    except (OSError, RuntimeError, ValueError):
        # Reporting is best-effort after the test step has already failed.
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
