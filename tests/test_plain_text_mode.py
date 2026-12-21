"""Synthetic tests for explicit tool-free plain_text mode and 99/99 eligible caller/model routes."""
from __future__ import annotations

import hashlib
import json
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane

_ALLOWED_CLIENTS = ["codex", "claude", "grok", "agy", "local"]
_ALLOWED_MODELS = [
    "gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-luna",
    "claude-fable-5-2", "claude-opus-5-5",
    "grok-4.7",
    "gemini-4-neon-high", "gemini-helium-high",
    "qwen4-35b-a3b",
]
_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII="


def _lanes() -> list[LaneSpec]:
    return [
        LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", allowed_roles=("author", "review", "council", "po")),
        LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol", allowed_roles=("author", "review", "council", "po")),
        LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna", allowed_roles=("author",)),
        LaneSpec(client="claude", service="anthropic-sub", model="claude-fable-5-2", allowed_roles=("author", "review", "council", "po")),
        LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", allowed_roles=("review", "council", "po")),
        LaneSpec(client="grok", service="xai-sub", model="grok-4.7", allowed_roles=("author", "review", "council", "po")),
        LaneSpec(client="agy", service="google-sub", model="gemini-4-neon-high", allowed_roles=("review", "council", "po")),
        LaneSpec(client="agy", service="google-sub", model="gemini-helium-high", allowed_roles=("review", "council", "po")),
        LaneSpec(client="local", service="aule-llama", model="qwen4-35b-a3b", endpoint="http://127.0.0.1:9/v1"),
        LaneSpec(client="muse", service="muse-sub", model="muse-wonder-1.0", allowed_roles=("author", "review", "council")),
        LaneSpec(client="muse", service="muse-sub", model="muse-ember-1.1", allowed_roles=("author",)),
    ]


def _policies() -> dict[str, dict]:
    base = {"allowed_clients": list(_ALLOWED_CLIENTS), "allowed_models": list(_ALLOWED_MODELS)}
    return {
        "neon": {**base, "allow_writable_workspace": True, "allow_extended_deadline": True, "max_deadline_s": 1800},
        "sovworks-author": {**base, "allow_writable_workspace": True, "allow_extended_deadline": True, "max_deadline_s": 1800, "agile_mcp_role": "factory"},
        "sovworks-review": {**base, "allow_writable_workspace": False, "allow_extended_deadline": True, "max_deadline_s": 900, "agile_mcp_role": "factory"},
        "sovworks-ship": {**base, "allow_writable_workspace": False, "allow_extended_deadline": True, "max_deadline_s": 900, "agile_mcp_role": "reader"},
        "sovworks-po": {**base, "allow_writable_workspace": True, "allow_extended_deadline": True, "max_deadline_s": 1800, "agile_mcp_role": "po", "allow_po_mcp": True},
        "publishing": {**base, "allow_workspace": False, "allow_writable_workspace": False, "max_deadline_s": 300, "daily_call_cap": 200},
        "hq-director": {**base, "allow_workspace": False, "allow_writable_workspace": False, "max_deadline_s": 300, "daily_call_cap": 100},
        "story-coach": {**base, "allow_workspace": False, "allow_writable_workspace": False, "max_deadline_s": 180, "daily_call_cap": 60},
        "publishing-review": {**base, "allow_workspace": False, "allow_writable_workspace": False, "max_deadline_s": 300, "daily_call_cap": 100},
        "filmstudio": {**base, "allow_workspace": True, "allow_writable_workspace": True, "allow_extended_deadline": True, "max_deadline_s": 1800, "daily_call_cap": 400},
        "filmstudio-prime": {**base, "allow_workspace": True, "allow_writable_workspace": True, "allow_extended_deadline": True, "max_deadline_s": 1800, "daily_call_cap": 400},
    }


def _http_post(url: str, body: dict, token: str) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode("utf-8"))
        finally:
            e.close()


class TestPlainTextMode(unittest.TestCase):
    def test_99_of_99_eligible_routes_and_no_implicit_po_downgrade(self):
        seen: list[dict] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            seen.append({"lane": lane.key, "agile_mcp": kw.get("agile_mcp"), "plain_text": kw.get("plain_text"), "ws": kw.get("workspace_dir")})
            return {"ok": True, "state": "done", "answer": "OK"}

        agile_cfg = {"url": "http://127.0.0.1:18780/mcp", "role_tokens": {"po": "/p", "factory": "/f", "reader": "/r"}}
        store = RouterStore(":memory:", _lanes(), caller_policies=_policies(), agile_mcp=agile_cfg, executor=fake_exec)
        try:
            eligible = [(ln.client, ln.model) for ln in _lanes() if ln.client != "muse"]
            ok_count = 0
            for caller in _policies():
                for cli, mod in eligible:
                    use_plain = caller == "sovworks-po" and mod in ("qwen4-35b-a3b", "gpt-6-luna")
                    if use_plain:
                        # Normal PO call MUST NOT implicitly downgrade to plain text.
                        with self.assertRaises(LookupError):
                            store.submit_call(caller, "hi", select={"client": cli, "model": mod}, wait_s=5.0)
                    st, row = store.submit_call(caller, "hi", select={"client": cli, "model": mod}, plain_text=use_plain, wait_s=5.0)
                    self.assertEqual((st, row["state"]), (200, "done"), (caller, cli, mod))
                    if use_plain:
                        self.assertIsNone(seen[-1]["agile_mcp"])
                        self.assertIsNone(seen[-1]["ws"])
                        self.assertTrue(seen[-1]["plain_text"])
                    ok_count += 1
            self.assertEqual(ok_count, 99)

            # Normal PO call on PO-allowed lane keeps full PO MCP behavior & byte-identical legacy request hash!
            st_po, row_po = store.submit_call("sovworks-po", "plan", select={"client": "codex", "model": "gpt-6.3-astra"}, idempotency_key="po-norm", wait_s=5.0)
            self.assertEqual((st_po, seen[-1]["agile_mcp"]["role"], seen[-1]["plain_text"]), (200, "po", False))
            expected_hash = hashlib.sha256(json.dumps({"p": "plan", "s": {"client": "codex", "model": "gpt-6.3-astra"}, "w": False, "ws": None}, sort_keys=True).encode()).hexdigest()
            self.assertEqual(store._conn.execute("SELECT request_hash FROM runs WHERE id=?", (row_po["id"],)).fetchone()["request_hash"], expected_hash)

            # Toggling plain_text on same idempotency_key raises idempotency_conflict!
            with self.assertRaisesRegex(RuntimeError, "idempotency_conflict"):
                store.submit_call("sovworks-po", "plan", select={"client": "codex", "model": "gpt-6.3-astra"}, idempotency_key="po-norm", plain_text=True, wait_s=5.0)

            # Unsupported client with plain_text fails closed; direct Muse blocked 403 for all callers.
            with self.assertRaises(LookupError):
                store.submit_call("sovworks-po", "hi", select={"client": "claude", "model": "claude-opus-5-5"}, plain_text=True, wait_s=5.0)
            with self.assertRaisesRegex(PermissionError, "lane_not_allowed_for_caller"):
                store.submit_call("hq-director", "hi", select={"client": "muse"}, wait_s=5.0)
        finally:
            store.close()

    def test_codex_plain_text_argv_and_http_conflicts(self):
        argv = build_vendor_argv("codex", "gpt-6-luna", workspace_mode="none", plain_text=True)
        joined = " ".join(argv)
        for token in ("--ephemeral", "--ignore-user-config", "--ignore-rules", "shell_tool", "code_mode_host", "incremental_tools", "view_image", 'web_search="disabled"'):
            self.assertIn(token, joined)
        self.assertNotIn("mcp_servers", joined)
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", joined)

        for bad_kw in (
            {"workspace_mode": "read_only"},
            {"resume_session_id": "sess_12345678"},
            {"mcp_enabled": True},
            {"image_files": [("/tmp/a.png", "image/png")]},
        ):
            with self.assertRaisesRegex(ValueError, "plain_text_conflict"):
                build_vendor_argv("codex", "gpt-6-luna", plain_text=True, **bad_kw)
        with self.assertRaisesRegex(ValueError, "plain_text_conflict"):
            build_vendor_argv("claude", "claude-opus-5-5", workspace_mode="none", plain_text=True)

        # execute_vendor_lane skips GH_TOKEN and MCP in plain_text mode.
        captured_env: list[dict] = []
        with mock.patch("sov_agent_lite.vendor_adapters._sandbox_argv", side_effect=lambda a, c, r, w, p, **kw: (captured_env.append(kw.get("credential_env") or {}), (a, {}))[1]), \
             mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", return_value={"ok": True, "state": "done", "answer": '{"type":"item.completed","item":{"type":"agent_message","text":"OK"}}'}):
            res = execute_vendor_lane(LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna"), "hi", plain_text=True)
        self.assertTrue(res["ok"])
        self.assertNotIn("GH_TOKEN", captured_env[0])

        # HTTP server rejects invalid types and conflicts before dispatch.
        store = RouterStore(":memory:", _lanes(), caller_policies=_policies(), executor=lambda l, p, t, s, **kw: {"ok": True, "state": "done", "answer": "OK"})
        srv = create_server(store, {"tok-po": "sovworks-po"})
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/v1/calls"
        try:
            for bad_body in (
                {"prompt": "hi", "plain_text": "yes"},
                {"prompt": "hi", "plain_text": True, "writable_workspace": True},
                {"prompt": "hi", "plain_text": True, "resume_session_id": "sess_12345678"},
                {"prompt": "hi", "plain_text": True, "attachments": [{"mime": "image/png", "data_b64": _PNG_B64}]},
                {"prompt": "hi", "plain_text": True, "workspace_repo": "sovereignworks/sov-qa"},
            ):
                st, _ = _http_post(url, bad_body, "tok-po")
                self.assertEqual(st, 400, bad_body)
            st_ok, row_ok = _http_post(url, {"prompt": "hi", "plain_text": True, "select": {"client": "codex", "model": "gpt-6-luna"}, "wait_s": 5.0}, "tok-po")
            self.assertEqual((st_ok, row_ok["state"], row_ok["lane_key"]), (200, "done", "codex/openai-sub/gpt-6-luna"))
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
