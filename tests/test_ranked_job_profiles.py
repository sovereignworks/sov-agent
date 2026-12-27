"""Unit and adversarial tests for configurable ranked job-profile aliases."""
from __future__ import annotations

import hashlib
import json
import threading
import unittest
import urllib.error
import urllib.request

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


def _sample_lanes() -> list[LaneSpec]:
    return [
        LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", workers=1, review_tier="top", allowed_roles=("review", "council", "po")),
        LaneSpec(client="claude", service="anthropic-sub", model="claude-fable-5-2", workers=1, review_tier="top", allowed_roles=("author", "review", "council")),
        LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol", workers=1, review_tier="top", allowed_roles=("author", "review", "council")),
        LaneSpec(client="grok", service="xai-sub", model="grok-4.7", workers=1, review_tier="top", allowed_roles=("author", "review", "council")),
    ]


def _sample_aliases() -> dict:
    return {
        "review_standard": [
            {"family": "anthropic", "model": "claude-opus-5-5"},
            {"family": "openai", "model": "gpt-6.2-sol"},
            {"family": "xai", "model": "grok-4.7"},
        ],
        "review_security": [
            {"family": "anthropic", "model": "claude-fable-5-2"},
            {"family": "anthropic", "model": "claude-opus-5-5"},
        ],
        "legacy_single": {"family": "xai", "model": "grok-4.7"},
        "restricted_chain": [
            {"client": "claude", "model": "claude-opus-5-5"},
            {"client": "codex", "model": "gpt-6.2-sol"},
        ],
        "mixed_chain": [
            {"client": "claude", "model": "claude-opus-5-5"},
            {"family": "openai"},
        ],
    }


class TestRankedJobProfiles(unittest.TestCase):
    def test_ranked_fallback_and_cross_family_exclusion(self) -> None:
        def ok_exec(lane, prompt, timeout_s, on_spawn, **kw):
            return {"ok": True, "answer": f"ran:{lane.key}"}

        store = RouterStore(":memory:", _sample_lanes(), executor=ok_exec, aliases=_sample_aliases())
        try:
            # Default picks #1 in ranked chain (claude-opus-5-5)
            code, r1 = store.submit_call("neon", "review A", select={"alias": "review_standard"}, wait_s=2.0)
            self.assertEqual(code, 200)
            self.assertEqual(r1["lane_key"], "claude/anthropic-sub/claude-opus-5-5")

            # Cross-family exclusion skips Anthropic (#1) and automatically routes to OpenAI (#2)
            code, r2 = store.submit_call(
                "neon", "review B", select={"alias": "review_standard"}, exclude_family="anthropic", wait_s=2.0
            )
            self.assertEqual(code, 200)
            self.assertEqual(r2["lane_key"], "codex/openai-sub/gpt-6.2-sol")

            # Backward-compatible single-dict alias still works
            code, r3 = store.submit_call("neon", "review C", select={"alias": "legacy_single"}, wait_s=2.0)
            self.assertEqual(code, 200)
            self.assertEqual(r3["lane_key"], "grok/xai-sub/grok-4.7")

            # Missing primary model in chain cleanly falls back to #2
            store_missing = RouterStore(
                ":memory:", _sample_lanes(), executor=ok_exec,
                aliases={"p": [{"model": "retired-model-1"}, {"model": "grok-4.7"}]},
            )
            try:
                _, r4 = store_missing.submit_call("neon", "hi", select={"alias": "p"}, wait_s=2.0)
                self.assertEqual(r4["lane_key"], "grok/xai-sub/grok-4.7")
            finally:
                store_missing.close()
        finally:
            store.close()

    def test_capacity_failover_selects_second_ranked_lane(self) -> None:
        gate = threading.Event()
        started = threading.Event()

        def slow_exec(lane, prompt, timeout_s, on_spawn, **kw):
            if lane.model == "claude-opus-5-5":
                started.set()
                gate.wait(timeout=3.0)
            return {"ok": True, "answer": lane.model}

        store = RouterStore(":memory:", _sample_lanes(), executor=slow_exec, aliases=_sample_aliases())
        try:
            code1, r1 = store.submit_call("neon", "job 1", select={"alias": "review_standard"}, wait_s=0.0)
            self.assertEqual(code1, 202)
            self.assertEqual(r1["lane_key"], "claude/anthropic-sub/claude-opus-5-5")
            self.assertTrue(started.wait(timeout=2.0))

            # Opus worker (workers=1) is occupied -> automatically fails over to gpt-6.2-sol (#2)
            code2, r2 = store.submit_call("neon", "job 2", select={"alias": "review_standard"}, wait_s=2.0)
            self.assertEqual(code2, 200)
            self.assertEqual(r2["lane_key"], "codex/openai-sub/gpt-6.2-sol")
        finally:
            gate.set()
            store.close()

    def test_caller_allowed_clients_restriction_and_http_403_mapping(self) -> None:
        gate = threading.Event()
        started = threading.Event()

        def ok_exec(lane, prompt, timeout_s, on_spawn, **kw):
            if prompt == "hold_grok":
                started.set()
                gate.wait(timeout=3.0)
            return {"ok": True, "answer": lane.key}

        policies = {
            "codex_only": {"allowed_clients": ["codex"]},
            "grok_only": {"allowed_clients": ["grok"]},
        }
        store = RouterStore(
            ":memory:", _sample_lanes(), executor=ok_exec, aliases=_sample_aliases(), caller_policies=policies
        )
        srv = create_server(store, {"tok_codex": "codex_only", "tok_grok": "grok_only"}, host="127.0.0.1", port=0)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            # Primary candidate (claude) is disallowed for codex_only -> falls back to permitted #2 (codex)
            code, r1 = store.submit_call("codex_only", "run", select={"alias": "restricted_chain"}, wait_s=2.0)
            self.assertEqual(code, 200)
            self.assertEqual(r1["lane_key"], "codex/openai-sub/gpt-6.2-sol")

            # Explicit client-only, mixed client+family, and family-only chains all map to HTTP 403
            for tok, alias in (("tok_grok", "restricted_chain"), ("tok_grok", "mixed_chain"), ("tok_codex", "review_security")):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/calls",
                    data=json.dumps({"prompt": "run", "select": {"alias": alias}}).encode(),
                    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
                self.assertIn("forbidden", ctx.exception.read().decode())

            # When an allowed lane matches but is full, caller gets HTTP 429 login_busy (never 503 unavailable or 403)
            code_hold, _ = store.submit_call("grok_only", "hold_grok", select={"alias": "legacy_single"}, wait_s=0.0)
            self.assertEqual(code_hold, 202)
            self.assertTrue(started.wait(timeout=2.0))
            full_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/calls",
                data=json.dumps({"prompt": "second", "select": {"alias": "legacy_single"}}).encode(),
                headers={"Authorization": "Bearer tok_grok", "Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(full_req, timeout=5)
            self.assertEqual(ctx.exception.code, 429)
            body = json.loads(ctx.exception.read().decode())
            ctx.exception.close()
            self.assertEqual(body["error"], "login_busy")
        finally:
            gate.set()
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3.0)
            store.close()

    def test_idempotency_hash_compat_and_ranked_replay_conflict(self) -> None:
        calls: list[str] = []

        def ok_exec(lane, prompt, timeout_s, on_spawn, **kw):
            calls.append(prompt)
            return {"ok": True, "answer": lane.key}

        store = RouterStore(":memory:", _sample_lanes(), executor=ok_exec, aliases=_sample_aliases())
        try:
            # Pin legacy req_hash shape for None, plain selector, and single-dict alias
            _, r_none = store.submit_call("neon", "p0", select=None, idempotency_key="k0", wait_s=2.0)
            _, r_plain = store.submit_call("neon", "p1", select={"family": "xai"}, idempotency_key="k1", wait_s=2.0)
            _, r_single = store.submit_call("neon", "p2", select={"alias": "legacy_single"}, idempotency_key="k2", wait_s=2.0)
            for run, prompt, expected_s in (
                (r_none, "p0", None),
                (r_plain, "p1", {"family": "xai"}),
                (r_single, "p2", {"family": "xai", "model": "grok-4.7"}),
            ):
                row = store._conn.execute("SELECT request_hash FROM runs WHERE id=?", (run["id"],)).fetchone()
                want = hashlib.sha256(json.dumps({"p": prompt, "s": expected_s, "w": False, "ws": None}, sort_keys=True).encode()).hexdigest()
                self.assertEqual(row["request_hash"], want)

            # Ranked alias idempotency replay returns same run; different prompt raises conflict
            _, r_rank1 = store.submit_call("neon", "rev", select={"alias": "review_standard"}, idempotency_key="kr", wait_s=2.0)
            _, r_rank2 = store.submit_call("neon", "rev", select={"alias": "review_standard"}, idempotency_key="kr", wait_s=2.0)
            self.assertEqual(r_rank1["id"], r_rank2["id"])
            with self.assertRaises(RuntimeError) as ctx:
                store.submit_call("neon", "rev_other", select={"alias": "review_standard"}, idempotency_key="kr", wait_s=0.0)
            self.assertEqual(str(ctx.exception), "idempotency_conflict")

            # Deduplicate identical candidates produced by overrides while preserving order
            deduped = store.resolve_select_candidates({"alias": "review_security", "model": "claude-opus-5-5"})
            self.assertEqual(deduped, ({"family": "anthropic", "model": "claude-opus-5-5"},))
        finally:
            store.close()

    def test_invalid_alias_config_unknown_alias_400_and_capacity_snapshot(self) -> None:
        for bad in (
            [],
            "",
            0,
            {"": {"model": "x"}},
            {"dup": {"model": "x"}, "dup ": {"model": "y"}},
            {"empty": []},
            {"badkey": [{"secret": "nope"}]},
            {"badval": [{"model": "  "}]},
        ):
            with self.assertRaises(ValueError):
                RouterStore(":memory:", _sample_lanes(), aliases=bad)  # type: ignore[arg-type]

        lanes = [
            LaneSpec(
                client="claude", service="anthropic-sub", model="claude-opus-5-5",
                review_tier="top", credential_env=(("ANTHROPIC_API_KEY", "SUPER_SECRET_TOKEN"),),
            )
        ]
        store = RouterStore(":memory:", lanes, aliases=_sample_aliases())
        srv = create_server(store, {"tok123": "neon"}, host="127.0.0.1", port=0)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            # GET /v1/capacity exposes ranked aliases and zero secrets
            req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/capacity", headers={"Authorization": "Bearer tok123"})
            with urllib.request.urlopen(req, timeout=5) as r:
                body = r.read().decode()
            self.assertNotIn("SUPER_SECRET_TOKEN", body)
            snap = json.loads(body)
            self.assertEqual(len(snap["aliases"]["review_standard"]), 3)
            self.assertEqual(snap["aliases"]["legacy_single"], [{"family": "xai", "model": "grok-4.7"}])

            # Unknown or non-string alias returns HTTP 400
            for bad_alias in ("does_not_exist", 123, ["review_standard"]):
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/calls",
                    data=json.dumps({"prompt": "hi", "select": {"alias": bad_alias}}).encode(),
                    headers={"Authorization": "Bearer tok123", "Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 400)
                self.assertIn("unknown_alias", ctx.exception.read().decode())
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3.0)
            store.close()


if __name__ == "__main__":
    unittest.main()
