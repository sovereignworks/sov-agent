"""Loopback HTTP server for sov-agent-lite."""
from __future__ import annotations

import hmac
import json
import math
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .resilience import DailyCapExceeded
from .router import RouterStore

_ALLOWED_SUBMIT_KEYS = frozenset({
    "prompt", "select", "input_tiers", "exclude_family", "idempotency_key",
    "wait_s", "timeout_s", "deadline_s", "resume_session_id", "effort",
    "writable_workspace", "target_repo", "target_branch", "story_id",
    "workspace_repo", "workspace_ref", "workspace_repos", "workspace_patch",
    "attachments",
})


class _HTTPError(Exception):
    def __init__(self, status: int, error: str) -> None:
        self.status = status
        self.error = error


def _read_body(handler: BaseHTTPRequestHandler, limit: int) -> dict:
    lengths = handler.headers.get_all("Content-Length", [])
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
        raise _HTTPError(400, "invalid_content_length")
    length = int(lengths[0])
    if length > limit:
        raise _HTTPError(413, "body_too_large")
    raw = handler.rfile.read(length)
    if len(raw) != length:
        raise _HTTPError(400, "incomplete_body")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise _HTTPError(400, "invalid_json") from None
    if not isinstance(data, dict):
        raise _HTTPError(400, "invalid_request")
    version = data.pop("schema_version", 1)
    if type(version) is not int or version != 1:
        raise _HTTPError(400, "invalid_schema_version")
    return data


def _submit(store: RouterStore, caller: str, data: dict) -> tuple[int, dict]:
    if set(data) - _ALLOWED_SUBMIT_KEYS or not isinstance(data.get("prompt"), str):
        raise ValueError("invalid_request")
    RouterStore.validate_call_binding(data.get("target_repo"), data.get("target_branch"), data.get("story_id"))
    if "timeout_s" in data and "deadline_s" in data:
        raise ValueError("invalid_timeout")
    for key in ("timeout_s", "deadline_s"):
        if key in data:
            val = data[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or not 1.0 <= val <= 14400.0:
                raise ValueError("invalid_timeout")
    wait_s = data.get("wait_s", 0.0)
    if isinstance(wait_s, bool) or not isinstance(wait_s, (int, float)) or not math.isfinite(wait_s) or not 0 <= wait_s <= 60.0:
        raise ValueError("invalid_timeout")
    body = dict(data)
    tiers = body.pop("input_tiers", None)
    if tiers is not None and (not isinstance(tiers, list) or len(tiers) > 16 or any(not isinstance(t, str) or not t.strip() for t in tiers)):
        raise ValueError("invalid_input_tiers")
    return store.submit_call(caller, **body)


_ALLOWED_METADATA_PARAMS = frozenset({"caller", "repo", "window_start_ts", "window_end_ts", "limit"})


def _parse_metadata_query(store: RouterStore, caller: str, query: str) -> tuple[int, dict]:
    parsed = parse_qs(query, keep_blank_values=True)
    if set(parsed) - _ALLOWED_METADATA_PARAMS or any(len(vals) != 1 for vals in parsed.values()):
        raise ValueError("invalid_query")
    req = ("caller", "repo", "window_start_ts", "window_end_ts")
    if any(k not in parsed for k in req):
        raise ValueError("missing_query_param")
    try:
        start_ts = float(parsed["window_start_ts"][0])
        end_ts = float(parsed["window_end_ts"][0])
    except ValueError:
        raise ValueError("invalid_time_window") from None
    limit: int | None = None
    if "limit" in parsed:
        raw_lim = parsed["limit"][0]
        if not raw_lim.isascii() or not raw_lim.isdigit():
            raise ValueError("invalid_limit")
        limit = int(raw_lim)
    return 200, store.list_runs_metadata(
        caller=caller,
        target_caller=parsed["caller"][0],
        target_repo=parsed["repo"][0],
        window_start_ts=start_ts,
        window_end_ts=end_ts,
        limit=limit,
    )


def create_server(
    store: RouterStore,
    tokens: dict[str, str],
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    allow_non_loopback: bool = False,
    max_body_bytes: int = 8 * 1024 * 1024,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1") and not (allow_non_loopback and bool(tokens)):
        raise ValueError("non_loopback_bind_refused")
    credentials = tuple((tok.encode("utf-8"), caller) for tok, caller in tokens.items())

    class Handler(BaseHTTPRequestHandler):
        timeout = 5.0

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def _caller(self) -> str:
            headers = self.headers.get_all("Authorization", [])
            if len(headers) != 1:
                raise _HTTPError(401, "unauthorized")
            parts = headers[0].split()
            if len(parts) != 2 or parts[0].lower() != "bearer":
                raise _HTTPError(401, "unauthorized")
            candidate = parts[1].encode("utf-8")
            matched = None
            for tok_bytes, identity in credentials:
                if hmac.compare_digest(candidate, tok_bytes):
                    matched = identity
            if matched is None:
                raise _HTTPError(401, "unauthorized")
            return matched

        def _route(self) -> tuple[int, dict]:
            path = urlsplit(self.path).path
            method = self.command
            if method == "GET" and path == "/health":
                return 200, {"ok": True, "service": "sov-agent-lite", "version": __version__}
            caller = self._caller()
            if method == "GET" and path == "/v1/me":
                return 200, {"ok": True, "caller": caller}
            if method == "GET" and path == "/v1/capacity":
                return 200, store.capacity_snapshot()
            if method == "GET" and path == "/v1/runs/metadata":
                return _parse_metadata_query(store, caller, urlsplit(self.path).query)
            if method == "POST" and path == "/v1/calls":
                return _submit(store, caller, _read_body(self, max_body_bytes))
            if method == "GET" and path.startswith("/v1/calls/") and path.endswith("/attestation"):
                cid = path[len("/v1/calls/") : -len("/attestation")]
                if not cid or "/" in cid:
                    raise _HTTPError(404, "not_found")
                att = store.get_run_attestation(cid, caller=caller)
                return (200, att) if att is not None else (404, {"ok": False, "error": "not_found"})
            if path.startswith("/v1/calls/") and method in ("GET", "DELETE"):
                cid = path[len("/v1/calls/") :]
                if not cid or "/" in cid:
                    raise _HTTPError(404, "not_found")
                run = store.get_run(cid, caller=caller) if method == "GET" else store.cancel_run(cid, caller=caller)
                return (200, run) if run is not None else (404, {"ok": False, "error": "not_found"})
            raise _HTTPError(404, "not_found")

        def _handle(self) -> None:
            self.close_connection = True
            self.connection.settimeout(5.0)
            try:
                if self.headers.get_all("Transfer-Encoding"):
                    raise _HTTPError(400, "transfer_encoding_not_supported")
                status, result = self._route()
                payload = json.dumps(result).encode("utf-8")
            except Exception as exc:  # noqa: BLE001
                status, error = 500, "internal_error"
                if isinstance(exc, _HTTPError):
                    status, error = exc.status, exc.error
                elif isinstance(exc, DailyCapExceeded):
                    status, error = 429, "daily_call_cap_exceeded"
                elif isinstance(exc, PermissionError):
                    status, error = 403, "forbidden"
                elif isinstance(exc, LookupError):
                    status, error = 503, "unavailable"
                elif isinstance(exc, ValueError):
                    status, error = 400, str(exc) or "invalid_request"
                elif isinstance(exc, RuntimeError) and str(exc) == "idempotency_conflict":
                    status, error = 409, "idempotency_conflict"
                payload = json.dumps({"ok": False, "error": error}).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                pass

        do_GET = do_POST = do_DELETE = _handle

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        daemon_threads = True

    return Server((host, port), Handler)
