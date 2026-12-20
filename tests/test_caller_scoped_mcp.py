"""Piece D synthetic tests for caller-scoped MCP allowlist, HMAC tokens, and fail-closed proxy."""
from __future__ import annotations

import concurrent.futures
import hashlib
import http.server
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import ExitStack
from pathlib import Path

from sov_agent_lite.mcp_inject import (
    authorize_call_mcp_servers,
    mint_call_mcp_entries,
    normalize_mcp_servers_config,
    prepare_cli_mcp,
)
from sov_agent_lite.mcp_proxy import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    create_mcp_proxy_server,
    mint_mcp_call_token,
    verify_mcp_call_token,
)
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane

_SECRET = b"0123456789abcdef0123456789abcdef"
_UPSTREAM_TOK = "upstream-service-secret-32-bytes-ok"
_REV_1 = "rev_" + hashlib.sha256(b"lantern-ferry-v1").hexdigest()[:24]
_REV_2 = "rev_" + hashlib.sha256(b"second-work-v1").hexdigest()[:24]
_BOOKS = {
    "9001": {"title": "The Lantern Ferry", "rev": _REV_1, "sections": {"102": {"c1-p2": "the the lantern"}, "103": {"c2-p3": "Marin waited"}, "104": {"c3-p2": "ain't right"}}},
    "9002": {"title": "Second Work", "rev": _REV_2, "sections": {"201": {"o1-p1": "other work text"}}},
}


def _http_post(url: str, body: bytes, headers: dict[str, str], timeout: float = 5.0) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        finally:
            exc.close()


def _rpc_tool(name: str, args: dict, req_id: int = 1) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}).encode("utf-8")


def _make_stub_upstream():
    state = {
        "seen_headers": [],
        "runs": {
            "run-1": {"caller": "publishing", "work_id": "9001", "revision_id": _REV_1, "closed": False, "call_ids": set()},
            "run-2": {"caller": "publishing", "work_id": "9002", "revision_id": _REV_2, "closed": False, "call_ids": set()},
        },
        "proposals": {},
        "lock": threading.Lock(),
        "mode": "normal",
    }
    tok_sha = hashlib.sha256(_UPSTREAM_TOK.encode("utf-8")).hexdigest()

    class StubHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            _ = (format, args)

        def _send(self, code: int, obj: dict, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            try:
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            mode = state["mode"]
            if mode in ("redirect_302", "redirect_308"):
                code = 302 if mode == "redirect_302" else 308
                return self._send(code, {"moved": True}, {"Location": "http://127.0.0.1:9/evil"})
            if mode == "slow":
                time.sleep(0.5)
            if mode == "oversize":
                return self._send(200, {"jsonrpc": "2.0", "id": 1, "result": {"blob": "x" * (MAX_RESPONSE_BYTES + 128)}})
            if length > MAX_REQUEST_BYTES:
                return self._send(413, {"error": {"code": "request_too_large", "message": "too large"}})
            auth = self.headers.get("Authorization", "")
            cand = auth.split(" ", 1)[1] if auth.startswith("Bearer ") else ""
            if hashlib.sha256(cand.encode("utf-8")).hexdigest() != tok_sha:
                return self._send(401, {"error": {"code": "unauthenticated", "message": "bad token"}})
            req_hdrs = {k: self.headers.get(k) for k in ("X-Sov-Caller", "X-Sov-Call-Id", "X-Pub-Run-Id", "X-Pub-Work-Id", "X-Pub-Revision-Id", "X-Sov-Mcp-Server")}
            if any(not req_hdrs[k] for k in ("X-Sov-Caller", "X-Sov-Call-Id", "X-Pub-Run-Id", "X-Pub-Work-Id", "X-Pub-Revision-Id")):
                return self._send(400, {"error": {"code": "missing_header", "message": "missing"}})
            if req_hdrs["X-Sov-Mcp-Server"] != "publishing_editor":
                return self._send(403, {"error": {"code": "server_not_allowed", "message": "wrong server"}})
            with state["lock"]:
                state["seen_headers"].append(dict(req_hdrs))
                run = state["runs"].get(req_hdrs["X-Pub-Run-Id"] or "")
                if not run:
                    return self._send(403, {"error": {"code": "unknown_run", "message": "unknown"}})
                if run["closed"]:
                    return self._send(403, {"error": {"code": "run_closed", "message": "closed"}})
                if req_hdrs["X-Sov-Caller"] != run["caller"]:
                    return self._send(403, {"error": {"code": "caller_mismatch", "message": "caller"}})
                if req_hdrs["X-Pub-Work-Id"] != run["work_id"]:
                    return self._send(403, {"error": {"code": "work_mismatch", "message": "work"}})
                if req_hdrs["X-Pub-Revision-Id"] != run["revision_id"]:
                    return self._send(403, {"error": {"code": "revision_mismatch", "message": "rev"}})
                run["call_ids"].add(req_hdrs["X-Sov-Call-Id"])
                if len(run["call_ids"]) > 12:
                    return self._send(403, {"error": {"code": "call_cap", "message": "cap"}})
            body = json.loads(raw.decode("utf-8"))
            params = body.get("params") or {}
            tool, args = params.get("name"), params.get("arguments") or {}
            book = _BOOKS[run["work_id"]]
            if tool == "get_section":
                sec = book["sections"].get(str(args.get("section_id")))
                if sec is None:
                    return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"isError": True, "structuredContent": {"code": "not_found"}}})
                return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"work_id": run["work_id"], "revision_id": run["revision_id"], "call_id": req_hdrs["X-Sov-Call-Id"], "paragraphs": sec}})
            if tool == "render_page":
                return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"isError": True, "structuredContent": {"code": "not_rendered"}}})
            if tool == "propose_correction":
                key = (req_hdrs["X-Pub-Run-Id"], args["client_ref"])
                with state["lock"]:
                    if key in state["proposals"]:
                        prev = state["proposals"][key]
                        return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": {**prev, "status": "duplicate"}})
                    status, reason = ("rejected", "voice_list") if "ain't" in str(args.get("find", "")) else ("recorded", "ok")
                    rec = {"proposal_id": f"prop_{len(state['proposals']) + 1}", "status": status, "reason": reason}
                    state["proposals"][key] = rec
                    return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": rec})
            return self._send(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"isError": True, "structuredContent": {"code": "invalid_arguments"}}})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


class TestCallerScopedMcp(unittest.TestCase):
    def test_hmac_token_mint_verify_and_rejects(self):
        tok = mint_mcp_call_token(
            _SECRET, caller="publishing", call_id="c1", server="publishing_editor",
            run_id="run-1", work_id=9001, revision_id=_REV_1, exp_epoch=1000,
        )
        claims = verify_mcp_call_token(_SECRET, tok, now_epoch=999, expected_server="publishing_editor")
        self.assertEqual(claims, {"caller": "publishing", "call_id": "c1", "server": "publishing_editor", "run_id": "run-1", "work_id": "9001", "revision_id": _REV_1, "exp": 1000})
        with self.assertRaisesRegex(ValueError, "token_expired"):
            verify_mcp_call_token(_SECRET, tok, now_epoch=1000)
        with self.assertRaisesRegex(PermissionError, "server_not_allowed"):
            verify_mcp_call_token(_SECRET, tok, now_epoch=999, expected_server="other_srv")
        with self.assertRaisesRegex(ValueError, "invalid_token_signature"):
            verify_mcp_call_token(_SECRET, tok[:-1] + ("A" if tok[-1] != "A" else "B"), now_epoch=999)
        with self.assertRaisesRegex(ValueError, "invalid_token_signature"):
            verify_mcp_call_token(b"different-secret-0123456789abcdef", tok, now_epoch=999)
        with self.assertRaisesRegex(ValueError, "invalid_hmac_secret"):
            mint_mcp_call_token(b"short", caller="p", call_id="c", server="pub", run_id="r", work_id=1, revision_id="v", exp_epoch=10)

    def test_allowlist_config_and_all_five_clients_injection(self):
        with self.assertRaisesRegex(PermissionError, "mcp_server_requires_loopback_url"):
            normalize_mcp_servers_config({"publishing_editor": {"url": "https://example.com/mcp", "hmac_secret_file": "/s"}})
        with self.assertRaisesRegex(PermissionError, "forbidden_mcp_server"):
            normalize_mcp_servers_config({"sov_agile": {"url": "http://127.0.0.1:1/mcp", "hmac_secret_file": "/s"}})

        with tempfile.TemporaryDirectory() as td:
            sec_path = Path(td) / "hmac.key"
            sec_path.write_text(_SECRET.decode("ascii"), encoding="utf-8")
            os.chmod(sec_path, 0o400)
            cfg = normalize_mcp_servers_config({
                "publishing_editor": {"url": "http://127.0.0.1:18785/mcp", "hmac_secret_file": str(sec_path), "allowed_callers": ["publishing"], "allow_without_workspace": True},
            })
            scope = {"run_id": "run-1", "work_id": 9001, "revision_id": _REV_1}
            with self.assertRaisesRegex(PermissionError, "mcp_server_not_allowed"):
                authorize_call_mcp_servers(cfg, caller="other", policy={"allowed_mcp_servers": ["publishing_editor"]}, requested_servers=["publishing_editor"], mcp_scope=scope)
            with self.assertRaisesRegex(PermissionError, "mcp_server_not_allowed"):
                authorize_call_mcp_servers(cfg, caller="publishing", policy={}, requested_servers=["publishing_editor"], mcp_scope=scope)
            with self.assertRaisesRegex(ValueError, "invalid_mcp_scope"):
                authorize_call_mcp_servers(cfg, caller="publishing", policy={"allowed_mcp_servers": ["publishing_editor"]}, requested_servers=["publishing_editor"], mcp_scope={**scope, "extra": "bad"})
            auth = authorize_call_mcp_servers(cfg, caller="publishing", policy={"allowed_mcp_servers": ["publishing_editor"]}, requested_servers=["publishing_editor"], mcp_scope=scope)
            entries = mint_call_mcp_entries(auth, caller="publishing", call_id="call-42", deadline_s=120, now_epoch=1000)
            self.assertEqual(entries[0]["env_var"], "SOV_MCP_PUBLISHING_EDITOR_TOKEN")
            tok = entries[0]["token"]
            self.assertEqual(verify_mcp_call_token(_SECRET, tok, now_epoch=1000)["exp"], 1180)

            with ExitStack() as stack:
                for client, model in (("codex", "gpt-6.2-sol"), ("claude", "claude-fable-5-2"), ("agy", "gemini-4-neon-high"), ("grok", "grok-4.7"), ("muse", "muse-wonder-1.0")):
                    prep = prepare_cli_mcp(client, None, stack, named_mcps=entries)
                    self.assertTrue(prep["mcp_enabled"])
                    self.assertEqual(prep["extra_env"]["SOV_MCP_PUBLISHING_EDITOR_TOKEN"], tok)
                    argv = build_vendor_argv(
                        client, model, workspace=td, workspace_mode="none",
                        mcp_url=prep["mcp_url"], mcp_config_path=prep["mcp_config_path"],
                        mcp_enabled=True, named_mcp_urls=prep["named_mcp_urls"], mcp_server_names=prep["mcp_server_names"],
                    )
                    joined = " ".join(argv)
                    self.assertNotIn(tok, joined)
                    if client == "codex":
                        self.assertIn("mcp_servers.publishing_editor.bearer_token_env_var", joined)
                    if client == "claude":
                        self.assertIn("mcp__publishing_editor__*", joined)
                        self.assertNotIn(tok, Path(prep["mcp_config_path"]).read_text(encoding="utf-8"))
                    if client == "agy":
                        self.assertIn("mcp(publishing_editor/*)", joined)
                    if client == "grok":
                        self.assertIn("[mcp_servers.publishing_editor]", Path(prep["mcp_config_path"]).read_text(encoding="utf-8"))
                    if client == "muse":
                        self.assertNotIn(tok, Path(prep["mcp_config_path"]).read_text(encoding="utf-8"))

            res_local = execute_vendor_lane(LaneSpec(client="local", service="lm", model="m", endpoint="http://127.0.0.1:9/v1"), "hi", named_mcps=entries)
            self.assertFalse(res_local["ok"])
            self.assertIn("local_lane_stateless_only", res_local["error"])

    def test_proxy_end_to_end_concurrent_resumes_and_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "non_loopback_bind_refused"):
            create_mcp_proxy_server(server_name="publishing_editor", upstream_url="http://127.0.0.1:9/mcp", hmac_secret=_SECRET, upstream_token=_UPSTREAM_TOK, host="0.0.0.0")

        up_srv, up_state = _make_stub_upstream()
        logs: list[dict] = []
        proxy = create_mcp_proxy_server(
            server_name="publishing_editor",
            upstream_url=f"http://127.0.0.1:{up_srv.server_address[1]}/mcp",
            hmac_secret=_SECRET, upstream_token=_UPSTREAM_TOK,
            timeout_s=0.25, on_log=logs.append,
        )
        pt = threading.Thread(target=proxy.serve_forever, daemon=True)
        pt.start()
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
        try:
            now = int(time.time())
            def mk_tok(caller, call_id, run_id, work_id, rev, *, server="publishing_editor", exp=None):
                return mint_mcp_call_token(_SECRET, caller=caller, call_id=call_id, server=server, run_id=run_id, work_id=work_id, revision_id=rev, exp_epoch=now + 60 if exp is None else exp)

            t1 = mk_tok("publishing", "pass-1", "run-1", 9001, _REV_1)
            t1_resumed = mk_tok("publishing", "pass-2", "run-1", 9001, _REV_1)
            t2 = mk_tok("publishing", "other-1", "run-2", 9002, _REV_2)

            # Spoofed identity headers from caller MUST be stripped and replaced with token claims.
            hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {t1}", "X-Pub-Work-Id": "9002", "X-Sov-Caller": "evil"}
            st, data = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": "102"}), hdrs)
            self.assertEqual((st, data["result"]["work_id"], data["result"]["call_id"]), (200, "9001", "pass-1"))
            self.assertEqual(up_state["seen_headers"][-1]["X-Sov-Mcp-Server"], "publishing_editor")
            self.assertEqual(up_state["seen_headers"][-1]["X-Pub-Work-Id"], "9001")

            # Cross-work section id returns not_found identically to nonexistent id; render_page returns not_rendered.
            _, cross = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": "201"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
            _, miss = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": "999"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
            self.assertEqual(cross["result"]["structuredContent"], {"code": "not_found"})
            self.assertEqual(cross["result"], miss["result"])
            _, rnd = _http_post(proxy_url, _rpc_tool("render_page", {"format": "print_6x9", "page": 1}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
            self.assertEqual(rnd["result"]["structuredContent"], {"code": "not_rendered"})

            # Resume across 2 calls keeps run_id proposals and client_ref dedup; voice-list term is rejected.
            _, p1 = _http_post(proxy_url, _rpc_tool("propose_correction", {"find": "the the", "replace": "the", "client_ref": "fix-1"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
            _, p2 = _http_post(proxy_url, _rpc_tool("propose_correction", {"find": "the the", "replace": "the", "client_ref": "fix-1"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1_resumed}"})
            _, p3 = _http_post(proxy_url, _rpc_tool("propose_correction", {"find": "ain't", "replace": "is not", "client_ref": "fix-voice"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1_resumed}"})
            self.assertEqual((p1["result"]["status"], p2["result"]["status"], p2["result"]["proposal_id"]), ("recorded", "duplicate", p1["result"]["proposal_id"]))
            self.assertEqual((p3["result"]["status"], p3["result"]["reason"]), ("rejected", "voice_list"))

            # Concurrent workers=2 isolation: run-1 and run-2 never cross call_id/work_id/revision_id.
            def worker_call(idx: int) -> tuple[str, str, str]:
                is_one = idx % 2 == 0
                tok = t1 if is_one else t2
                sec = "102" if is_one else "201"
                _, resp = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": sec}), {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
                r = resp["result"]
                return r["work_id"], r["revision_id"], r["call_id"]

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(worker_call, range(12)))
            for idx, (wid, rev, cid) in enumerate(results):
                self.assertEqual((wid, rev, cid), ("9001", _REV_1, "pass-1") if idx % 2 == 0 else ("9002", _REV_2, "other-1"))

            # Binding refusals (403) + expired/tampered/wrong-server tokens + 413 oversize request.
            for bad_tok, exp_status in (
                (mk_tok("other", "c", "run-1", 9001, _REV_1), 403),
                (mk_tok("publishing", "c", "run-1", 9002, _REV_1), 403),
                (mk_tok("publishing", "c", "run-1", 9001, _REV_2), 403),
                (mk_tok("publishing", "c", "no-such-run", 9001, _REV_1), 403),
                (mk_tok("publishing", "c", "run-1", 9001, _REV_1, server="other_mcp"), 403),
                (mk_tok("publishing", "c", "run-1", 9001, _REV_1, exp=now - 5), 401),
                ("bad.token", 401),
            ):
                st_b, _ = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": "102"}), {"Content-Type": "application/json", "Authorization": f"Bearer {bad_tok}"})
                self.assertEqual(st_b, exp_status)
            st_big, data_big = _http_post(proxy_url, b"a" * (MAX_REQUEST_BYTES + 1), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
            self.assertEqual((st_big, data_big["error"]["code"]), (413, "request_too_large"))

            # Redirects (302, 308), oversize response, and timeout return tool-level isError=True.
            for mode, code in (("redirect_302", "upstream_redirect_blocked"), ("redirect_308", "upstream_redirect_blocked"), ("oversize", "response_too_large"), ("slow", "upstream_timeout")):
                up_state["mode"] = mode
                st_m, dm = _http_post(proxy_url, _rpc_tool("get_section", {"section_id": "102"}), {"Content-Type": "application/json", "Authorization": f"Bearer {t1}"})
                self.assertEqual((st_m, dm["result"]["isError"], dm["result"]["structuredContent"]["code"]), (200, True, code))
            up_state["mode"] = "normal"

            # Logs are metadata-only: zero book text, zero tokens.
            log_blob = json.dumps(logs)
            for forbidden in ("the the lantern", _UPSTREAM_TOK, t1, _SECRET.decode("ascii")):
                self.assertNotIn(forbidden, log_blob)
        finally:
            proxy.shutdown()
            proxy.server_close()
            up_srv.shutdown()
            up_srv.server_close()

        # Upstream down fails closed with tool-level error.
        dead_proxy = create_mcp_proxy_server(server_name="publishing_editor", upstream_url="http://127.0.0.1:9/mcp", hmac_secret=_SECRET, upstream_token=_UPSTREAM_TOK, timeout_s=0.3)
        dt = threading.Thread(target=dead_proxy.serve_forever, daemon=True)
        dt.start()
        try:
            tok = mint_mcp_call_token(_SECRET, caller="publishing", call_id="d1", server="publishing_editor", run_id="run-1", work_id=9001, revision_id=_REV_1, exp_epoch=int(time.time()) + 60)
            st_d, dd = _http_post(f"http://127.0.0.1:{dead_proxy.server_address[1]}/mcp", _rpc_tool("get_section", {"section_id": "102"}), {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
            self.assertEqual((st_d, dd["result"]["isError"], dd["result"]["structuredContent"]["code"]), (200, True, "upstream_unavailable"))
        finally:
            dead_proxy.shutdown()
            dead_proxy.server_close()

    def test_broker_http_submit_enforces_allowlist_and_idempotency(self):
        with tempfile.TemporaryDirectory() as td:
            sec_path = Path(td) / "hmac.key"
            sec_path.write_text(_SECRET.decode("ascii"), encoding="utf-8")
            os.chmod(sec_path, 0o400)
            seen_mcps: list[tuple[dict, ...]] = []

            def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
                seen_mcps.append(kw.get("named_mcps", ()))
                return {"ok": True, "state": "done", "answer": lane.model}

            store = RouterStore(
                ":memory:",
                [LaneSpec(client="local", service="lm", model="local-m", endpoint="http://127.0.0.1:9/v1"), LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol")],
                executor=fake_exec,
                mcp_servers={"publishing_editor": {"url": "http://127.0.0.1:18785/mcp", "hmac_secret_file": str(sec_path), "allowed_callers": ["publishing"], "allow_without_workspace": True}},
                caller_policies={"publishing": {"allowed_mcp_servers": ["publishing_editor"]}, "other": {}},
            )
            srv = create_server(store, {"tok-pub": "publishing", "tok-oth": "other"})
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{srv.server_address[1]}/v1/calls"
            try:
                body_ok = {"prompt": "edit", "wait_s": 5.0, "idempotency_key": "k1", "mcp_servers": ["publishing_editor"], "mcp_scope": {"run_id": "run-1", "work_id": 9001, "revision_id": _REV_1}}
                st, res = _http_post(base, json.dumps(body_ok).encode(), {"Content-Type": "application/json", "Authorization": "Bearer tok-pub"})
                self.assertEqual((st, res["state"], res["answer"]), (200, "done", "gpt-6.2-sol"))
                self.assertEqual(verify_mcp_call_token(_SECRET, seen_mcps[0][0]["token"])["call_id"], res["id"])

                st_forb, _ = _http_post(base, json.dumps({**body_ok, "idempotency_key": "k2"}).encode(), {"Content-Type": "application/json", "Authorization": "Bearer tok-oth"})
                self.assertEqual(st_forb, 403)

                body_conflict = {**body_ok, "mcp_scope": {"run_id": "run-1", "work_id": 9002, "revision_id": _REV_2}}
                st_c, _ = _http_post(base, json.dumps(body_conflict).encode(), {"Content-Type": "application/json", "Authorization": "Bearer tok-pub"})
                self.assertEqual(st_c, 409)
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()


if __name__ == "__main__":
    unittest.main()
