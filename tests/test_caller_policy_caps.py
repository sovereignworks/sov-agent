"""Tests for per-caller daily_call_cap, allowed_models, and allow_workspace=false (Phase A)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


def _ok_exec(lane, prompt, timeout_s, on_spawn, **kw):
    _ = (timeout_s, on_spawn, kw)
    return {"ok": True, "state": "done", "answer": f"ok:{lane.model}:{prompt}"}


class TestCallerPolicyCaps(unittest.TestCase):
    def _start_server(self, *, ws_root: str | None = None, mirror_root: str | None = None):
        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol", family="openai", workers=2, review_tier="top", allowed_roles=("author", "review")),
            LaneSpec(client="codex", service="openai-sub", model="gpt-6-luna", family="openai", workers=2, review_tier="standard", allowed_roles=("author",)),
            LaneSpec(client="codex", service="openai-sub", model="gpt-6-pro-disallowed", family="openai", workers=2, review_tier="top", allowed_roles=("author",)),
            LaneSpec(client="grok", service="xai-sub", model="grok-4.7", family="xai", workers=2, review_tier="top", allowed_roles=("author", "review")),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", workers=2, review_tier="top", allowed_roles=("review",)),
            LaneSpec(client="agy", service="google-sub", model="gemini-4-neon-high", family="google", workers=2, review_tier="top", allowed_roles=("review",)),
        ]
        policies = {
            "publishing": {"allowed_clients": ["codex", "grok"], "allow_workspace": False, "allow_writable_workspace": True, "daily_call_cap": 2},
            "hq-director": {"allowed_clients": ["codex"], "allowed_models": ["gpt-6.2-sol", "gpt-6-luna"], "allow_workspace": False, "daily_call_cap": 2},
        }
        store = RouterStore(":memory:", lanes, executor=_ok_exec, workspace_root=ws_root, mirror_root=mirror_root, caller_policies=policies)
        tokens = {"tok_pub_test_123456": "publishing", "tok_hq_test_123456": "hq-director"}
        srv = create_server(store, tokens, "127.0.0.1", 0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        return store, srv, port

    def _req(self, port: int, method: str, path: str, token: str, body: dict | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_daily_call_cap_returns_429_and_allows_idempotent_replay(self) -> None:
        store, srv, port = self._start_server()
        try:
            st_me, me = self._req(port, "GET", "/v1/me", "tok_pub_test_123456")
            self.assertEqual((st_me, me["caller"]), (200, "publishing"))

            st1, r1 = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "one", "select": {"client": "grok"}, "idempotency_key": "k1", "wait_s": 2})
            st2, _r2 = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "two", "select": {"client": "codex"}, "idempotency_key": "k2", "wait_s": 2})
            self.assertEqual((st1, st2), (200, 200))

            # Third distinct call exceeds daily_call_cap=2 -> 429
            st3, r3 = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "three", "select": {"client": "grok"}, "idempotency_key": "k3", "wait_s": 2})
            self.assertEqual((st3, r3["error"]), (429, "daily_call_cap_exceeded"))

            # Idempotent replay of k1 still succeeds at cap
            st_rep, rep = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "one", "select": {"client": "grok"}, "idempotency_key": "k1", "wait_s": 2})
            self.assertEqual((st_rep, rep["id"]), (200, r1["id"]))

            # /v1/capacity reports caller_usage with zero tokens
            st_cap, cap = self._req(port, "GET", "/v1/capacity", "tok_pub_test_123456")
            self.assertEqual(st_cap, 200)
            self.assertEqual(cap["caller_usage"]["publishing"], {"calls_today": 2, "daily_call_cap": 2})
            self.assertNotIn("tok_pub_test_123456", json.dumps(cap))
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_allowed_models_clients_and_workspace_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as ws_root, tempfile.TemporaryDirectory() as mirror_root:
            store, srv, port = self._start_server(ws_root=ws_root, mirror_root=mirror_root)
            try:
                # Publishing denied Claude and Gemini (agy)
                for client in ("claude", "agy"):
                    st, err = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": client}, "wait_s": 1})
                    self.assertEqual((st, err["error"]), (403, "forbidden"))

                # allow_workspace=False blocks read-only & writable workspaces even when roots & allow_writable_workspace are set
                with self.assertRaisesRegex(PermissionError, "workspace_forbidden_for_caller"):
                    store.submit_call("publishing", "hi", select={"client": "codex"}, workspace_repo="sovereignworks/sov-agent", workspace_ref="main")
                with self.assertRaisesRegex(PermissionError, "workspace_forbidden_for_caller"):
                    store.submit_call("publishing", "hi", select={"client": "codex"}, writable_workspace=True)
                st_ws, _ = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": "codex"}, "workspace_repo": "sovereignworks/sov-agent", "workspace_ref": "main"})
                st_wr, _ = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "hi", "select": {"client": "codex"}, "writable_workspace": True})
                self.assertEqual((st_ws, st_wr), (403, 403))

                # hq-director allowed gpt-6-luna, but denied gpt-6-pro-disallowed (same allowed client 'codex', disallowed model!)
                st_ok, ok_body = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-luna"}, "wait_s": 2})
                self.assertEqual((st_ok, ok_body["answer"]), (200, "ok:gpt-6-luna:plan"))

                st_model_no, err_m = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-pro-disallowed"}, "wait_s": 1})
                self.assertEqual((st_model_no, err_m["error"]), (403, "forbidden"))
                # Unconfigured (client, model) pair where each half is allowed independently -> 403 forbidden (not 503 outage)
                st_pair_no, err_pair = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "grok-4.7"}, "wait_s": 1})
                self.assertEqual((st_pair_no, err_pair["error"]), (403, "forbidden"))
                with self.assertRaisesRegex(PermissionError, "lane_not_configured"):
                    store.submit_call("publishing", "plan", select={"client": "codex", "model": "grok-4.7"})
                # Configured pair excluded by exclude_family still returns 503 unavailable (not 403)
                st_excl, err_excl = self._req(port, "POST", "/v1/calls", "tok_pub_test_123456", {"prompt": "plan", "select": {"client": "codex", "model": "gpt-6-luna"}, "exclude_family": "openai", "wait_s": 1})
                self.assertEqual((st_excl, err_excl["error"]), (503, "unavailable"))
                st_tiers_bad, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "plan", "input_tiers": {"bad": 1}, "wait_s": 1})
                self.assertEqual(st_tiers_bad, 400)
                st_i1, b_i1 = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "A", "idempotency_key": "k-bind", "wait_s": 2})
                st_i2, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "B", "idempotency_key": "k-bind", "wait_s": 2})
                st_i3, _ = self._req(port, "POST", "/v1/calls", "tok_hq_test_123456", {"prompt": "p", "story_id": "A", "exclude_family": "openai", "idempotency_key": "k-bind", "wait_s": 2})
                self.assertEqual((st_i1, b_i1["state"], st_i2, st_i3), (200, "done", 409, 409))
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_unconfigured_cursor_model_pair_returns_403_with_zero_provider_calls(self) -> None:
        provider_calls: list[tuple[str, str]] = []
        started = threading.Event()
        release = threading.Event()

        def tracked_exec(lane, prompt, timeout_s, on_spawn, **kw):
            _ = (timeout_s, on_spawn, kw)
            provider_calls.append((lane.client, lane.model))
            if prompt == "hold-slot":
                started.set()
                release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{lane.client}:{lane.model}"}

        lanes = [
            LaneSpec(client="cursor", service="cursor-sub", model="grok-4.7-low", family="xai", workers=1, review_tier="standard", allowed_roles=("author", "review")),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", workers=1, review_tier="top", allowed_roles=("review",)),
        ]
        policies = {
            "hq-director": {
                "allowed_clients": ["cursor", "claude"],
                "allowed_models": ["grok-4.7-low", "claude-opus-5-5"],
                "allow_workspace": False,
                "daily_call_cap": 2,
            },
        }
        store = RouterStore(":memory:", lanes, executor=tracked_exec, caller_policies=policies)
        srv = create_server(store, {"tok_hq_cursor": "hq-director"}, "127.0.0.1", 0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            # Unconfigured pair where both client and model are allowed independently -> 403, zero provider calls.
            st_pair, err_pair = self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "hi", "select": {"client": "cursor", "model": "claude-opus-5-5"}, "wait_s": 1})
            st_auto, err_auto = self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "hi", "select": {"client": "cursor", "model": "auto"}, "wait_s": 1})
            self.assertEqual((st_pair, err_pair["error"]), (403, "forbidden"))
            self.assertEqual((st_auto, err_auto["error"]), (403, "forbidden"))
            self.assertEqual(provider_calls, [])

            # Genuine temporary unavailability (sole worker busy) still returns 503 unavailable.
            holder_out: list[tuple[int, dict]] = []
            t = threading.Thread(
                target=lambda: holder_out.append(
                    self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "hold-slot", "select": {"client": "cursor", "model": "grok-4.7-low"}, "wait_s": 5})
                ),
            )
            t.start()
            self.assertTrue(started.wait(timeout=3.0))
            st_busy, err_busy = self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "second", "select": {"client": "cursor", "model": "grok-4.7-low"}, "wait_s": 1})
            self.assertEqual((st_busy, err_busy["error"]), (503, "unavailable"))
            release.set()
            t.join(timeout=5.0)
            self.assertEqual((holder_out[0][0], holder_out[0][1]["state"]), (200, "done"))

            # Daily cap still enforced (rejected 403/503 calls did not consume quota; 2nd real call hits cap on 3rd).
            st_ok2, ok2 = self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "real2", "select": {"client": "cursor", "model": "grok-4.7-low"}, "wait_s": 2})
            st_cap, err_cap = self._req(port, "POST", "/v1/calls", "tok_hq_cursor", {"prompt": "real3", "select": {"client": "cursor", "model": "grok-4.7-low"}, "wait_s": 2})
            self.assertEqual((st_ok2, ok2["state"], st_cap, err_cap["error"]), (200, "done", 429, "daily_call_cap_exceeded"))
            self.assertEqual(provider_calls, [("cursor", "grok-4.7-low"), ("cursor", "grok-4.7-low")])
        finally:
            release.set()
            srv.shutdown()
            srv.server_close()
            store.close()


if __name__ == "__main__":
    unittest.main()
