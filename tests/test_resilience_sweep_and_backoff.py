"""Tests for stale in_doubt sweep, daily per-lane call counts, and reactive quota/ban backoffs."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from sov_agent_lite.resilience import (
    BAN_BACKOFF_S,
    QUOTA_BACKOFF_S,
    classify_quota_backoff_s,
)
from sov_agent_lite.router import LaneSpec, RouterStore


class ResilienceSweepAndBackoffTest(unittest.TestCase):
    def test_classify_quota_and_ban_errors(self) -> None:
        self.assertEqual(classify_quota_backoff_s("HTTP 429 Too Many Requests"), QUOTA_BACKOFF_S)
        self.assertEqual(classify_quota_backoff_s("", "You hit your limit for this window"), QUOTA_BACKOFF_S)
        self.assertEqual(classify_quota_backoff_s("account suspended by provider"), BAN_BACKOFF_S)
        self.assertIsNone(classify_quota_backoff_s("syntax error in python file"))

    def test_stale_in_doubt_sweep_preserves_trace_and_settles_only_expired(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "ledger.sqlite")
            trace = Path(td) / "stale.jsonl"
            trace.write_text('{"event":"start"}\n', encoding="utf-8")
            lanes = [
                LaneSpec(
                    client="claude",
                    service="sub",
                    model="opus",
                    family="anthropic",
                    workers=1,
                    review_tier="top",
                    allowed_roles=("review",),
                )
            ]
            store = RouterStore(db, lanes)
            try:
                now = time.time()
                with store.lock:
                    store._conn.execute(
                        "INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, error, lease_until, created_at, updated_at, trace_path) "
                        "VALUES ('stale1','neon','h1','claude/sub/opus','anthropic','top','in_doubt','a1','timeout',?,?,?,?)",
                        (now - 900, now - 1200, now - 900, str(trace)),
                    )
                    store._conn.execute(
                        "INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, error, lease_until, created_at, updated_at) "
                        "VALUES ('fresh1','neon','h2','claude/sub/opus','anthropic','top','in_doubt','a2','timeout',?,?,?)",
                        (now - 10, now - 60, now - 10),
                    )
                    store._conn.execute(
                        "INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, created_at, updated_at) "
                        "VALUES ('orphan1','neon','h3','claude/sub/opus','anthropic','top','running','a3',?,?,?)",
                        (now - 900, now - 1200, now - 900),
                    )
                reaped_or_settled = store.reap_orphans()
                self.assertEqual(reaped_or_settled, 2)
                r_stale = store.get_run("stale1")
                r_fresh = store.get_run("fresh1")
                r_orphan = store.get_run("orphan1")
                assert r_stale is not None and r_fresh is not None and r_orphan is not None
                self.assertEqual(r_stale["state"], "failed")
                self.assertIn("settled_stale_in_doubt", r_stale["error"])
                self.assertEqual(r_fresh["state"], "in_doubt")
                # Freshly reaped orphan stays in_doubt for grace_s instead of skipping straight to failed
                self.assertEqual(r_orphan["state"], "in_doubt")
                self.assertEqual(r_orphan["error"], "orphan_lease_expired")
                lines = [json.loads(ln) for ln in trace.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(lines[-1]["event"], "settled_stale_in_doubt")
                with store.lock:
                    store._conn.execute("INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, created_at, updated_at) VALUES ('live_at_crash','neon','h4','claude/sub/opus','anthropic','top','running','a4',?,?,?)", (now + 3600, now, now))
                self.assertEqual(store.reap_orphans(force_all=True), 1)
                self.assertEqual(store.get_run("live_at_crash")["error"], "startup_orphan_reaped")
            finally:
                store.close()

    def test_quota_error_pauses_lane_and_fails_over_ranked_alias_with_daily_counts(self) -> None:
        calls: list[str] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            calls.append(lane.key)
            if lane.key == "claude/sub/opus":
                return {"ok": False, "state": "failed", "answer": "", "error": "HTTP 429 rate limit exceeded"}
            return {"ok": True, "state": "done", "answer": f"ok:{lane.key}"}

        lanes = [
            LaneSpec(client="claude", service="sub", model="opus", family="anthropic", workers=1, review_tier="top", allowed_roles=("review",)),
            LaneSpec(client="codex", service="sub", model="sol", family="openai", workers=1, review_tier="top", allowed_roles=("review",)),
        ]
        aliases = {"review_standard": [{"family": "anthropic"}, {"family": "openai"}]}
        store = RouterStore(":memory:", lanes, aliases=aliases, executor=fake_exec)
        try:
            code1, run1 = store.submit_call("neon", "first", select={"alias": "review_standard"}, wait_s=5.0)
            self.assertEqual((code1, run1["state"], run1["lane_key"]), (200, "failed", "claude/sub/opus"))
            cap = store.capacity_snapshot()
            self.assertEqual(cap["lanes"]["claude/sub/opus"]["calls_today"], 1)
            self.assertIsNotNone(cap["lanes"]["claude/sub/opus"]["paused_until"])

            # Expired running orphan on full lane is auto-reaped during admission instead of stranding capacity
            past = time.time() - 120
            with store.lock:
                store._conn.execute(
                    "INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, created_at, updated_at) "
                    "VALUES ('stranded','neon','hx','codex/sub/sol','openai','top','running','ax',?,?,?)",
                    (past, past - 60, past),
                )
            code2, run2 = store.submit_call("neon", "second", select={"alias": "review_standard"}, wait_s=5.0)
            self.assertEqual((code2, run2["state"], run2["lane_key"]), (200, "done", "codex/sub/sol"))
            self.assertEqual(store.get_run("stranded")["state"], "in_doubt")
            self.assertEqual(calls, ["claude/sub/opus", "codex/sub/sol"])
            # Late worker completion must NOT overwrite a run already reaped to in_doubt
            def late_exec(lane, prompt, timeout_s, on_spawn, **kw):
                with store.lock:
                    store._conn.execute("UPDATE runs SET state='in_doubt', error='orphan_lease_expired' WHERE state='running'")
                return {"ok": True, "state": "done", "answer": "too late"}
            store.executor = late_exec
            _, late_run = store.submit_call("neon", "fenced", select={"client": "codex", "model": "sol"}, wait_s=5.0)
            self.assertEqual(late_run["state"], "in_doubt")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
