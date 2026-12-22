"""Tests for per-caller daily_call_cap, allowed_models, and allow_workspace=false (Phase A)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from sov_agent_lite import resilience
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


class TestCallerPolicyCaps(unittest.TestCase):
    def _start_server(self, *, ws_root: str | None = None, mirror_root: str | None = None):
        calls: list[tuple[str, str]] = []

        def tracked_exec(lane, prompt, timeout_s, on_spawn, **kw):
            del timeout_s, on_spawn, kw
            calls.append((lane.client, lane.model))
            return {"ok": True, "state": "done", "answer": f"ok:{lane.model}:{prompt}"}

        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol", family="openai", workers=2, review_tier="top", allowed_roles=("author", "review")),
            LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna", family="openai", workers=2, review_tier="standard", allowed_roles=("author",)),
            LaneSpec(client="codex", service="openai-sub", model="gpt-6-pro-disallowed", family="openai", workers=2, review_tier="top", allowed_roles=("author",)),
            LaneSpec(client="grok", service="xai-sub", model="grok-4.7", family="xai", workers=2, review_tier="top", allowed_roles=("author", "review")),
            LaneSpec(client="cursor", service="cursor-sub", model="grok-4.7-low", family="xai", workers=1, review_tier="standard", allowed_roles=("author", "review")),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", workers=2, review_tier="top", allowed_roles=("review",)),
            LaneSpec(client="agy", service="google-sub", model="gemini-4-neon-high", family="google", workers=2, review_tier="top", allowed_roles=("review",)),
        ]
        policies = {
            "publishing": {"allowed_clients": ["codex", "grok"], "allow_workspace": False, "allow_writable_workspace": True, "daily_call_cap": 2},
            "hq-director": {"allowed_clients": ["codex", "cursor", "claude"], "allowed_models": ["gpt-6.2-sol", "gpt-6-luna", "grok-4.7-low", "claude-opus-5-5"], "allow_workspace": False, "daily_call_cap": 2},
        }
        store = RouterStore(":memory:", lanes, executor=tracked_exec, workspace_root=ws_root, mirror_root=mirror_root, caller_policies=policies)
        srv = create_server(store, {"tok_pub_test_123456": "publishing", "tok_hq_test_123456": "hq-director"}, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return store, srv, srv.server_address[1], calls

    def _req(self, port: int, method: str, path: str, token: str, body: dict | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_daily_call_cap_returns_429_and_allows_idempotent_replay(self) -> None:
        store, srv, port, _calls = self._start_server()
        try:
            st_me, me = self._req(port, "GET", "/v1/me", "tok_pub_test_123456")
            st1, r1 = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "one", "select": {"client": "grok"}, "idempotency_key": "k1", "wait_s": 2})
            st2, _ = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "two", "select": {"client": "codex"}, "idempotency_key": "k2", "wait_s": 2})
            st3, r3 = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "three", "select": {"client": "grok"}, "idempotency_key": "k3", "wait_s": 2})
            st_rep, rep = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "one", "select": {"client": "grok"}, "idempotency_key": "k1", "wait_s": 2})
            st_cap, cap = self._req(port, "GET", "/v1/capacity", "tok_pub_test_123456")
            self.assertEqual((st_me, me["caller"], st1, st2, st3, r3["error"], st_rep, rep["id"]), (200, "publishing", 200, 200, 429, "daily_call_cap_exceeded", 200, r1["id"]))
            self.assertEqual((st_cap, cap["caller_usage"]["publishing"]), (200, {"calls_today": 2, "daily_call_cap": 2}))
            self.assertNotIn("tok_pub_test_123456", json.dumps(cap))
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_allowed_models_clients_and_workspace_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as ws_root, tempfile.TemporaryDirectory() as mirror_root:
            store, srv, port, calls = self._start_server(ws_root=ws_root, mirror_root=mirror_root)
            try:
                for client in ("claude", "agy"):
                    self.assertEqual(self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": client}, "wait_s": 1})[0], 403)
                with self.assertRaisesRegex(PermissionError, "workspace_forbidden_for_caller"):
                    store.submit_call("publishing", "hi", select={"client": "codex"}, workspace_repo="sovereignworks/sov-agent", workspace_ref="main")
                with self.assertRaisesRegex(PermissionError, "workspace_forbidden_for_caller"):
                    store.submit_call("publishing", "hi", select={"client": "codex"}, writable_workspace=True)
                st_ws, _ = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": "codex"}, "workspace_repo": "sovereignworks/sov-agent", "workspace_ref": "main"})
                st_wr, _ = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": "codex"}, "writable_workspace": True})
                # Unconfigured (client, model) pairs like cursor/claude-opus-5-5 -> 403 with zero provider calls
                st_pair, err_pair = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "cursor", "model": "claude-opus-5-5"}, "wait_s": 1})
                st_auto, err_auto = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "cursor", "model": "auto"}, "wait_s": 1})
                st_model_no, err_m = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-pro-disallowed"}, "wait_s": 1})
                self.assertEqual((st_ws, st_wr, st_pair, err_pair["error"], st_auto, err_auto["error"], st_model_no, err_m["error"], calls), (403, 403, 403, "forbidden", 403, "forbidden", 403, "forbidden", []))
                # Genuine temporary unavailability (backoff / exclude_family) still returns 503 with zero provider calls
                resilience.record_lane_backoff(store._conn, "cursor/cursor-sub/grok-4.7-low", 60.0)
                st_bo, err_bo = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "cursor", "model": "grok-4.7-low"}, "wait_s": 1})
                st_ex, err_ex = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-luna"}, "exclude_family": "openai", "wait_s": 1})
                self.assertEqual((st_bo, err_bo["error"], st_ex, err_ex["error"], calls), (503, "unavailable", 503, "unavailable", []))
                # Allowed pair succeeds and daily_call_cap=2 still applies (rejected 403/503 did not burn quota)
                st_ok, ok_body = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-luna"}, "wait_s": 2})
                st_tiers_bad, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "input_tiers": {"bad": 1}, "wait_s": 1})
                st_i1, b_i1 = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "A", "idempotency_key": "k-bind", "wait_s": 2})
                st_i2, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "B", "idempotency_key": "k-bind", "wait_s": 2})
                st_i3, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "A", "exclude_family": "openai", "idempotency_key": "k-bind", "wait_s": 2})
                st_cap, err_cap = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "third", "select": {"client": "codex", "model": "gpt-6-luna"}, "wait_s": 2})
                self.assertEqual((st_ok, ok_body["answer"], st_tiers_bad, st_i1, b_i1["state"], st_i2, st_i3, st_cap, err_cap["error"], len(calls)), (200, "ok:gpt-6-luna:plan", 400, 200, "done", 409, 409, 429, "daily_call_cap_exceeded", 2))
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()


if __name__ == "__main__":
    unittest.main()
