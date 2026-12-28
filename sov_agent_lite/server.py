"""Loopback HTTP server for sov-agent-lite."""
from __future__ import annotations

import hmac
import json
import math
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import __version__
from .auth_gate import LoginBusyError, validate_queue_wait_s
from .privacy import MAX_BODY_BYTES
from .resilience import DailyCapExceeded
from .router import RouterStore

_ALLOWED_SUBMIT_KEYS = frozenset({
    "prompt", "select", "input_tiers", "exclude_family", "idempotency_key",
    "wait_s", "queue_wait_s", "timeout_s", "deadline_s", "resume_session_id", "effort",
    "writable_workspace", "target_repo", "target_branch", "story_id",
    "workspace_repo", "workspace_ref", "workspace_repos", "workspace_patch",
    "attachments",
})


class _HTTPError(Exception):
    def __init__(self, status: int, error: str) -> None:
        self.status = status
        self.error = error


# limit: drain rejected bodies in bounded chunks so urllib receives JSON 413/503 without BrokenPipe | says: "body_too_large"
DEFAULT_MAX_DRAIN_BYTES = 256 * 1024 * 1024
# limit: bound total HTTP request body bytes buffered concurrently to prevent OOM under parallel 20 MiB uploads | says: "too_many_bodies_in_flight"
DEFAULT_MAX_INFLIGHT_BODY_BYTES = 2 * MAX_BODY_BYTES
# limit: whole-body upload deadline stops trickling clients from holding slots or stalling readers | says: "body_read_timeout"
DEFAULT_MAX_BODY_READ_S = 15.0


def _drain_body(handler: BaseHTTPRequestHandler, length: int, cap: int, deadline: float) -> None:
    rem = min(length, cap)
    while rem > 0:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        handler.connection.settimeout(min(5.0, max(0.05, left)))
        try:
            chunk = handler.rfile.read(min(rem, 1 << 20))
        except OSError:
            break
        if not chunk:
            break
        rem -= len(chunk)


def _read_body(handler: BaseHTTPRequestHandler, limit: int, gate: list, lock: threading.Lock, inflight_cap: int, drain_cap: int, read_s: float) -> dict:
    lengths = handler.headers.get_all("Content-Length", [])
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
        raise _HTTPError(400, "invalid_content_length")
    length, deadline = int(lengths[0]), time.monotonic() + read_s
    if length > limit:
        print(f"[sov-agent] body_too_large sent={length} limit={limit} unit=bytes", file=sys.stderr, flush=True)
        _drain_body(handler, length, drain_cap, deadline)
        raise _HTTPError(413, f"body_too_large:{length}>{limit}")
    buf, reserved, tid = bytearray(), 0, threading.get_ident()
    owners = gate[1]
    try:
        while len(buf) < length:
            left = deadline - time.monotonic()
            if left <= 0:
                print(f"[sov-agent] body_read_timeout got={len(buf)} expected={length} limit_s={read_s}", file=sys.stderr, flush=True)
                raise _HTTPError(408, f"body_read_timeout:{read_s}")
            handler.connection.settimeout(max(0.05, left))
            try:
                chunk = handler.rfile.read1(min(length - len(buf), 65536)) if hasattr(handler.rfile, "read1") else handler.rfile.read(min(length - len(buf), 65536))
            except OSError:
                print(f"[sov-agent] body_read_timeout got={len(buf)} expected={length} limit_s={read_s}", file=sys.stderr, flush=True)
                raise _HTTPError(408, f"body_read_timeout:{read_s}") from None
            if not chunk:
                raise _HTTPError(400, "incomplete_body")
            with lock:
                if gate[0] > reserved and gate[0] + len(chunk) > inflight_cap:
                    cur, overflow = gate[0], True
                    gate[0] -= reserved
                    owners.pop(tid, None)
                    reserved = 0
                else:
                    gate[0] += len(chunk)
                    reserved += len(chunk)
                    owners[tid], overflow = reserved, False
            if overflow:
                print(f"[sov-agent] too_many_bodies_in_flight inflight={cur} sent={length} limit={inflight_cap} unit=bytes", file=sys.stderr, flush=True)
                _drain_body(handler, length - len(buf) - len(chunk), drain_cap, deadline)
                raise _HTTPError(503, f"too_many_bodies_in_flight:{cur + len(chunk)}>{inflight_cap}")
            buf.extend(chunk)
        try:
            data = json.loads(buf.decode("utf-8"))
        except (UnicodeError, ValueError):
            raise _HTTPError(400, "invalid_json") from None
    finally:
        with lock:
            gate[0] -= reserved
            owners.pop(tid, None)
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
    if "queue_wait_s" in data:
        validate_queue_wait_s(data["queue_wait_s"])
    wait_s = data.get("wait_s", 0.0)
    if isinstance(wait_s, bool) or not isinstance(wait_s, (int, float)) or not math.isfinite(wait_s) or not 0 <= wait_s <= 60.0:
        raise ValueError("invalid_timeout")
    body = dict(data)
    tiers = body.pop("input_tiers", None)
    if tiers is not None and (not isinstance(tiers, list) or len(tiers) > 16 or any(not isinstance(t, str) or not t.strip() for t in tiers)):
        raise ValueError("invalid_input_tiers")
    return store.submit_call(caller, **body)


DEFAULT_MAX_BODY_BYTES = MAX_BODY_BYTES


def create_server(
    store: RouterStore, tokens: dict[str, str], host: str = "127.0.0.1", port: int = 0, *,
    allow_non_loopback: bool = False, max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    max_inflight_body_bytes: int | None = None, max_drain_bytes: int | None = None,
    max_body_read_s: float | None = None,
) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost", "::1") and not (allow_non_loopback and bool(tokens)):
        raise ValueError("non_loopback_bind_refused")
    inflight_cap = max_inflight_body_bytes if max_inflight_body_bytes is not None else int(os.environ.get("SOV_AGENT_MAX_INFLIGHT_BODY_BYTES") or DEFAULT_MAX_INFLIGHT_BODY_BYTES)
    drain_cap = max_drain_bytes if max_drain_bytes is not None else int(os.environ.get("SOV_AGENT_MAX_DRAIN_BYTES") or DEFAULT_MAX_DRAIN_BYTES)
    read_s = max_body_read_s if max_body_read_s is not None else float(os.environ.get("SOV_AGENT_MAX_BODY_READ_S") or DEFAULT_MAX_BODY_READ_S)
    if inflight_cap < max_body_bytes or drain_cap < 0 or read_s <= 0:
        raise ValueError("invalid_body_limit_config")
    body_gate, body_lock = [0, {}], threading.Lock()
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
                snap = store.capacity_snapshot()
                snap.get("limits", {}).update(max_body_bytes=max_body_bytes, max_inflight_body_bytes=inflight_cap, max_body_read_s=read_s)
                return 200, snap
            if method == "POST" and path == "/v1/calls":
                return _submit(store, caller, _read_body(self, max_body_bytes, body_gate, body_lock, inflight_cap, drain_cap, read_s))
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
                body_obj: dict | None = None
                if isinstance(exc, _HTTPError):
                    status, error = exc.status, exc.error
                elif isinstance(exc, LoginBusyError):
                    status, body_obj = 429, exc.to_payload()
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
                payload = json.dumps(body_obj if body_obj is not None else {"ok": False, "error": error}).encode("utf-8")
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
