"""Failure classification for vendor lanes."""
from __future__ import annotations

import json

from .privacy import redact_log_text

_RULES = (
    ("auth_expired", "hold_auth", 1800, False, ("auth expired", "authentication expired", "not logged in", "invalid_api_key", "invalid api key", "re-authenticate", "reauthenticate", "unauthorized", "http 401", "http 403", "http/1.1 401", "http/2 401", "http/1.1 403", "http/2 403", "status 401", "status 403", "status_code=401", "status_code=403", "401 unauthorized", "403 forbidden")),
    ("quota_exhausted", "hold_quota", 1800, True, ("quota exceeded", "quota_exhausted", "usage limit", "resets at", "credit balance", "insufficient credit", "insufficient credits")),
    ("rate_limited", "hold_pace", 300, True, ("rate limit", "rate_limited", "too many requests", "429")),
    ("bad_prompt", "no_hold_caller_error", 0, False, ("context length", "invalid request", "prompt too long", "maximum context", "400")),
    ("transport_error", "retry_other_lane", 60, True, ("connection refused", "dns", "name resolution", "timeout", "timed out", "502", "503", "504", "connection reset", "network unreachable", "econnrefused", "temporary failure")),
)
_ERROR_KEYS = ("error", "code", "type", "message", "detail", "reason", "status")
_MAX_SCAN = 8192


class FailureClassification(dict):
    """Dict result with attribute access for kind/retryable/hold/summary."""

    def __init__(self, kind, action="", hold_ttl_s=0, retryable=False, summary="", auto_hold_s=None):
        hold = int(auto_hold_s) if auto_hold_s is not None else int(hold_ttl_s)
        super().__init__(kind=kind, action=action, hold_ttl_s=hold, auto_hold_s=hold, retryable=bool(retryable), summary=summary)
        self.kind = kind
        self.action = action
        self.hold_ttl_s = hold
        self.auto_hold_s = hold
        self.retryable = bool(retryable)
        self.summary = summary

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _verdict(kind, action, hold_ttl_s, retryable, summary):
    return FailureClassification(kind=kind, action=action, hold_ttl_s=hold_ttl_s, retryable=retryable, summary=summary)


def _collect_error_text(node, out, depth=0):
    if depth > 16:
        return
    if isinstance(node, dict):
        has_error = "error" in node or str(node.get("type") or "").lower().endswith("error")
        for key, val in node.items():
            low = str(key).lower()
            if isinstance(val, str) and (has_error or low in _ERROR_KEYS):
                out.append(val)
            elif isinstance(val, (dict, list)):
                if has_error or low == "error":
                    _collect_error_text(val, out, depth + 1)
                else:
                    _collect_error_text(val, out, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _collect_error_text(item, out, depth + 1)


def _structured_error_text(text):
    stripped = (text or "").strip()
    if not stripped or stripped[0] not in "{[":
        return ""
    objects = []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, (dict, list)):
            objects.append(parsed)
    except (ValueError, TypeError, RecursionError):
        pass
    if not objects:
        for line in stripped.splitlines():
            line = line.strip()
            if not line or line[0] not in "{[":
                continue
            try:
                item = json.loads(line)
            except (ValueError, TypeError, RecursionError):
                continue
            if isinstance(item, (dict, list)):
                objects.append(item)
    if not objects:
        return stripped[:_MAX_SCAN] if '"error"' in stripped.lower() else ""
    out = []
    for obj in objects:
        _collect_error_text(obj, out)
    joined = "\n".join(out).strip()
    if joined:
        return joined[:_MAX_SCAN]
    lowered = stripped.lower()
    return stripped[:_MAX_SCAN] if ('"error"' in lowered and any(p in lowered for _k, _a, _h, _r, pats in _RULES for p in pats)) else ""


def classify_failure(returncode=None, stderr_text="", stdout_text="", timed_out=False, exit_code=None, stderr=None, stdout=None):
    if exit_code is not None:
        returncode = exit_code
    if stderr is not None:
        stderr_text = stderr
    if stdout is not None:
        stdout_text = stdout
    err = str(stderr_text or "")
    out_text = str(stdout_text or "")
    bounded_err = err[:_MAX_SCAN]
    structured = _structured_error_text(out_text) if not err.strip() else ""
    scan_text = bounded_err if err.strip() else structured
    summary_src = bounded_err.strip() or structured.strip()
    summary = redact_log_text(summary_src)[:500] if summary_src else ""
    if timed_out:
        return _verdict("timeout", "mark_in_doubt", 0, False, summary)
    if returncode == 0:
        return FailureClassification(kind="none", action="none", hold_ttl_s=0, auto_hold_s=0, retryable=False, summary="ok")
    if isinstance(returncode, (int, float)) and returncode < 0:
        return _verdict("signal", "retry_other_lane", 30, True, summary)
    haystack = scan_text.lower()
    if haystack:
        for kind, action, hold_ttl_s, retryable, patterns in _RULES:
            if any(pattern in haystack for pattern in patterns):
                return _verdict(kind, action, hold_ttl_s, retryable, summary)
    if returncode not in (None, 0):
        return _verdict("cli_error", "retry_other_lane", 30, True, summary)
    return _verdict("unknown", "no_hold_caller_error", 0, False, summary)
