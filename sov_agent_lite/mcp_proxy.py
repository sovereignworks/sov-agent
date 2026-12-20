"""Per-call HMAC MCP token mint/verify and fail-closed loopback HTTP proxy (Pieces A/B)."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
import signal
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
DEFAULT_TIMEOUT_S = 30.0
TOKEN_EXP_MARGIN_S = 60
MCP_SERVER_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_CLAIM_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_TOKEN_CLAIMS = frozenset({"caller", "call_id", "server", "run_id", "work_id", "revision_id", "exp"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if not text or not text.isascii() or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("invalid_token_encoding")
    pad = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except (ValueError, binascii.Error):
        raise ValueError("invalid_token_encoding") from None


def _clean_claim_str(value: object, name: str, *, max_len: int = 128) -> str:
    if name == "work_id" and type(value) is int and value > 0:
        value = str(value)
    if not isinstance(value, str) or not 1 <= len(value) <= max_len or _CLAIM_ID_RE.fullmatch(value) is None:
        raise ValueError(f"invalid_claim:{name}")
    return value


def _validate_claims(claims: dict) -> dict:
    if set(claims) != _TOKEN_CLAIMS:
        raise ValueError("invalid_token_claims")
    server = _clean_claim_str(claims["server"], "server", max_len=48)
    if MCP_SERVER_NAME_RE.fullmatch(server) is None:
        raise ValueError("invalid_claim:server")
    exp = claims["exp"]
    if type(exp) is not int or exp <= 0:
        raise ValueError("invalid_claim:exp")
    return {
        "caller": _clean_claim_str(claims["caller"], "caller", max_len=64),
        "call_id": _clean_claim_str(claims["call_id"], "call_id", max_len=64),
        "server": server,
        "run_id": _clean_claim_str(claims["run_id"], "run_id", max_len=128),
        "work_id": _clean_claim_str(claims["work_id"], "work_id", max_len=64),
        "revision_id": _clean_claim_str(claims["revision_id"], "revision_id", max_len=128),
        "exp": exp,
    }


def _check_secret(secret: bytes) -> bytes:
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
        raise ValueError("invalid_hmac_secret")
    return bytes(secret)


def mint_mcp_call_token(
    secret: bytes, *, caller: str, call_id: str, server: str,
    run_id: str, work_id: str | int, revision_id: str, exp_epoch: int,
) -> str:
    key = _check_secret(secret)
    claims = _validate_claims({
        "caller": caller, "call_id": call_id, "server": server,
        "run_id": run_id, "work_id": work_id, "revision_id": revision_id, "exp": exp_epoch,
    })
    payload = _b64u_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = _b64u_encode(hmac.new(key, payload.encode("ascii"), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def verify_mcp_call_token(
    secret: bytes, token: str, *, now_epoch: int | None = None, expected_server: str | None = None,
) -> dict:
    key = _check_secret(secret)
    if not isinstance(token, str) or token.count(".") != 1:
        raise ValueError("invalid_token_format")
    payload_b64, sig_b64 = token.split(".", 1)
    expected_sig = _b64u_encode(hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("invalid_token_signature")
    try:
        raw = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except (UnicodeError, ValueError):
        raise ValueError("invalid_token_payload") from None
    if not isinstance(raw, dict):
        raise ValueError("invalid_token_payload")  # noqa: TRY004
    claims = _validate_claims(raw)
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if now >= claims["exp"]:
        raise ValueError("token_expired")
    if expected_server is not None and claims["server"] != expected_server:
        raise PermissionError("server_not_allowed")
    return claims


def _validate_upstream_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip() or any(c in url for c in ("\x00", "\r", "\n")):
        raise ValueError("invalid_upstream_url")
    clean = url.strip()
    parsed = urlsplit(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("invalid_upstream_url")
    if parsed.query or parsed.fragment:
        raise ValueError("invalid_upstream_url")
    return clean


def _read_secret_file_strict(path: str | Path) -> str:
    p = Path(path)
    if p.is_symlink():
        raise PermissionError(f"secret_symlink_forbidden:{p.name}")
    st = p.stat()
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"secret_not_regular_file:{p.name}")
    if st.st_mode & 0o077:
        raise PermissionError(f"secret_file_permissions_too_open:{p.name}")
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"secret_file_empty:{p.name}")
    return text


def _is_loopback_host(host: str) -> bool:
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _refusal(status: int, code: str, message: str | None = None) -> tuple[int, bytes]:
    body = {"error": {"code": code, "message": message or code}}
    return status, json.dumps(body, separators=(",", ":")).encode("utf-8")


def _extract_tool_call_id(raw_body: bytes) -> object | None:
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeError, ValueError):
        return None
    if isinstance(parsed, dict) and parsed.get("method") == "tools/call" and "id" in parsed:
        return parsed["id"]
    return None


def _upstream_failure(req_id: object | None, status: int, code: str) -> tuple[int, bytes]:
    if req_id is not None:
        rpc = {
            "jsonrpc": "2.0", "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": code}],
                "structuredContent": {"code": code, "message": code},
            },
        }
        return 200, json.dumps(rpc, separators=(",", ":")).encode("utf-8")
    return _refusal(status, code)


def _forward_upstream(
    opener: urllib.request.OpenerDirector, url: str, body: bytes, headers: dict[str, str],
    *, timeout_s: float, max_response_bytes: int, req_id: object | None,
) -> tuple[int, bytes, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            data = resp.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                st, payload = _upstream_failure(req_id, 502, "response_too_large")
                return st, payload, "response_too_large"
            return int(resp.status), data, "ok"
    except urllib.error.HTTPError as exc:
        try:
            if 300 <= exc.code < 400:
                st, payload = _upstream_failure(req_id, 502, "upstream_redirect_blocked")
                return st, payload, "upstream_redirect_blocked"
            data = exc.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                st, payload = _upstream_failure(req_id, 502, "response_too_large")
                return st, payload, "response_too_large"
            return int(exc.code), data, f"upstream_http_{exc.code}"
        finally:
            exc.close()
    except TimeoutError:
        st, payload = _upstream_failure(req_id, 504, "upstream_timeout")
        return st, payload, "upstream_timeout"
    except (urllib.error.URLError, OSError) as exc:
        if isinstance(getattr(exc, "reason", None), TimeoutError):
            st, payload = _upstream_failure(req_id, 504, "upstream_timeout")
            return st, payload, "upstream_timeout"
        st, payload = _upstream_failure(req_id, 502, "upstream_unavailable")
        return st, payload, "upstream_unavailable"


def create_mcp_proxy_server(
    *,
    server_name: str,
    upstream_url: str,
    hmac_secret: bytes,
    upstream_token: str,
    host: str = "127.0.0.1",
    port: int = 0,
    listen_path: str = "/mcp",
    max_request_bytes: int = MAX_REQUEST_BYTES,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    ca_file: str | None = None,
    clock: Callable[[], float] | None = None,
    on_log: Callable[[dict], None] | None = None,
) -> ThreadingHTTPServer:
    if not _is_loopback_host(host):
        raise ValueError("non_loopback_bind_refused")
    if MCP_SERVER_NAME_RE.fullmatch(server_name) is None:
        raise ValueError("invalid_server_name")
    pinned_url = _validate_upstream_url(upstream_url)
    secret = _check_secret(hmac_secret)
    if not isinstance(upstream_token, str) or not upstream_token.strip() or any(c in upstream_token for c in ("\r", "\n", "\x00")):
        raise ValueError("invalid_upstream_token")
    up_tok = upstream_token.strip()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.ProxyHandler({}), _NoRedirectHandler()]
    if ca_file:
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    opener = urllib.request.build_opener(*handlers)
    now_fn = clock or time.time

    class ProxyHandler(BaseHTTPRequestHandler):
        timeout = timeout_s + 5.0

        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def _emit_log(self, status: int, code: str, req_bytes: int, resp_bytes: int, claims: dict | None = None) -> None:
            if on_log is None:
                return
            entry: dict = {"ts": now_fn(), "server": server_name, "status": status, "outcome": code, "req_bytes": req_bytes, "resp_bytes": resp_bytes}
            if claims:
                entry.update(caller=claims["caller"], call_id=claims["call_id"], run_id=claims["run_id"])
            on_log(entry)

        def _send(self, status: int, payload: bytes) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                pass

        def _handle(self) -> None:
            self.close_connection = True
            self.connection.settimeout(timeout_s + 5.0)
            req_bytes = 0
            claims: dict | None = None
            path = urlsplit(self.path).path
            if path != listen_path:
                st, payload = _refusal(404, "not_found")
                self._emit_log(st, "not_found", 0, len(payload))
                return self._send(st, payload)
            if self.command != "POST":
                st, payload = _refusal(405, "method_not_allowed")
                self._emit_log(st, "method_not_allowed", 0, len(payload))
                return self._send(st, payload)
            if self.headers.get_all("Transfer-Encoding"):
                st, payload = _refusal(400, "transfer_encoding_not_supported")
                self._emit_log(st, "transfer_encoding_not_supported", 0, len(payload))
                return self._send(st, payload)
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                st, payload = _refusal(400, "invalid_content_length")
                self._emit_log(st, "invalid_content_length", 0, len(payload))
                return self._send(st, payload)
            req_bytes = int(lengths[0])
            if req_bytes > max_request_bytes:
                st, payload = _refusal(413, "request_too_large")
                self._emit_log(st, "request_too_large", req_bytes, len(payload))
                return self._send(st, payload)
            body = self.rfile.read(req_bytes)
            if len(body) != req_bytes:
                st, payload = _refusal(400, "incomplete_body")
                self._emit_log(st, "incomplete_body", len(body), len(payload))
                return self._send(st, payload)
            auths = self.headers.get_all("Authorization", [])
            if len(auths) != 1:
                st, payload = _refusal(401, "unauthenticated")
                self._emit_log(st, "unauthenticated", req_bytes, len(payload))
                return self._send(st, payload)
            parts = auths[0].split()
            if len(parts) != 2 or parts[0].lower() != "bearer":
                st, payload = _refusal(401, "unauthenticated")
                self._emit_log(st, "unauthenticated", req_bytes, len(payload))
                return self._send(st, payload)
            try:
                claims = verify_mcp_call_token(secret, parts[1], now_epoch=int(now_fn()), expected_server=server_name)
            except PermissionError:
                st, payload = _refusal(403, "server_not_allowed")
                self._emit_log(st, "server_not_allowed", req_bytes, len(payload))
                return self._send(st, payload)
            except ValueError as exc:
                st, payload = _refusal(401, "unauthenticated", str(exc))
                self._emit_log(st, str(exc), req_bytes, len(payload))
                return self._send(st, payload)
            up_headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Content-Length": str(len(body)),
                "Authorization": f"Bearer {up_tok}",
                "X-Sov-Caller": claims["caller"],
                "X-Sov-Call-Id": claims["call_id"],
                "X-Pub-Run-Id": claims["run_id"],
                "X-Pub-Work-Id": claims["work_id"],
                "X-Pub-Revision-Id": claims["revision_id"],
                "X-Sov-Mcp-Server": claims["server"],
            }
            req_id = _extract_tool_call_id(body)
            st, payload, outcome = _forward_upstream(
                opener, pinned_url, body, up_headers,
                timeout_s=timeout_s, max_response_bytes=max_response_bytes, req_id=req_id,
            )
            self._emit_log(st, outcome, req_bytes, len(payload), claims)
            return self._send(st, payload)

        do_GET = do_POST = do_DELETE = do_PUT = _handle

    class ProxyServer(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        daemon_threads = True

    return ProxyServer((host, port), ProxyHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-mcp-proxy")
    parser.add_argument("--server-name", required=True)
    parser.add_argument("--upstream-url", required=True)
    parser.add_argument("--hmac-secret-file", required=True)
    parser.add_argument("--upstream-token-file", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18785)
    parser.add_argument("--listen-path", default="/mcp")
    parser.add_argument("--timeout-s", type=float, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--ca-file", default=None)
    args = parser.parse_args(argv)
    hmac_secret = _read_secret_file_strict(args.hmac_secret_file).encode("utf-8")
    upstream_token = _read_secret_file_strict(args.upstream_token_file)

    def _log(entry: dict) -> None:
        print(json.dumps(entry, separators=(",", ":")), file=sys.stderr, flush=True)

    srv = create_mcp_proxy_server(
        server_name=args.server_name, upstream_url=args.upstream_url,
        hmac_secret=hmac_secret, upstream_token=upstream_token,
        host=args.host, port=args.port, listen_path=args.listen_path,
        timeout_s=args.timeout_s, ca_file=args.ca_file, on_log=_log,
    )
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: threading.Thread(target=srv.shutdown, daemon=True).start())
    try:
        srv.serve_forever(poll_interval=0.2)
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
