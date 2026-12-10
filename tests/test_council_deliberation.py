"""Real-boundary tests for SOTA 3-stage multi-family Council deliberation."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sov_agent_lite.council import (
    format_deliberation_markdown,
    run_deliberative_council,
)
from sov_agent_lite.council_deliberation import (
    anonymize_and_shuffle_seats,
    build_peer_review_prompt,
    compute_borda_leaderboard,
    parse_peer_ranking,
)


class TestCouncilDeliberation(unittest.TestCase):
    def test_anonymize_redacts_identities_and_is_input_order_invariant(self) -> None:
        seats_a = [
            {"family": "openai", "ok": True, "answer": "As GPT-6.2-sol from OpenAI, check codex locks."},
            {"family": "anthropic", "ok": True, "answer": "As Claude Opus, check auth."},
            {"family": "xai", "ok": True, "answer": "Grok here: check SQL."},
            {"family": "meta", "ok": True, "answer": "As Llama-4.1 from Meta, check CSRF."},
            {"family": "google", "ok": False, "answer": ""},
        ]
        seats_b = list(reversed(seats_a))
        labeled1, map1 = anonymize_and_shuffle_seats(seats_a, reviewer_family="anthropic", seed="seed42")
        labeled2, map2 = anonymize_and_shuffle_seats(seats_b, reviewer_family="anthropic", seed="seed42")
        self.assertEqual(labeled1, labeled2)
        self.assertEqual(map1, map2)
        self.assertEqual(set(map1.values()), {"openai", "xai", "meta"})
        prompt = build_peer_review_prompt(topic="Security", labeled_responses=labeled1)
        self.assertIn("<BEGIN_CANDIDATE_", prompt)
        self.assertIn("codex locks", prompt)
        self.assertIn("Meta", prompt)
        for leaked in ("openai", "gpt-6.2-sol", ".2-sol", "grok", "llama"):
            self.assertNotIn(leaked, prompt.lower())

    def test_parse_peer_ranking_handles_bad_types_nan_and_partial_borda(self) -> None:
        valid = {"Response A", "Response B", "Response C", "Response D"}
        # Bad types, NaN, and 400-digit OverflowError ints must never crash or award 10.0
        huge_int = "9" * 400
        weird = f'{{"rankings": 5, "scores": {{"Response A": NaN, "Response B": 0, "Response C": 9, "Response D": {huge_int}}}, "unique_catches": "abc", "disagreements": 12}}'
        p_weird = parse_peer_ranking(weird, valid)
        self.assertTrue(p_weird["ok"])
        self.assertEqual(p_weird["rankings"], [])
        self.assertEqual(p_weird["scores"], {"Response B": 1.0, "Response C": 9.0})
        self.assertEqual(p_weird["unique_catches"], [])
        self.assertEqual(p_weird["disagreements"], [])

        # Partial ranking out of 4 candidates awards 4 points (1st of 4), not 1 point
        board = compute_borda_leaderboard([
            {
                "ok": True,
                "label_to_family": {"Response A": "openai", "Response B": "anthropic", "Response C": "xai", "Response D": "google"},
                "rankings": ["Response C"],
                "scores": {"Response C": 9.0},
            },
            {
                "ok": True,
                "label_to_family": {"Response A": "anthropic", "Response B": "xai"},
                "rankings": [],
                "scores": {"Response A": 8.0},
            },
        ])
        by_fam = {r["family"]: r for r in board}
        self.assertEqual(by_fam["xai"]["borda_points"], 4)
        self.assertEqual(by_fam["anthropic"]["peer_votes"], 1)

    def test_end_to_end_deliberative_council_and_failed_chairman_visibility(self) -> None:
        calls: list[dict] = []
        fail_chair = {"flag": False}

        class BrokerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                calls.append(body)
                sel = body.get("select") or {}
                prompt = str(body.get("prompt") or "")
                idx = len(calls)
                if "blind multi-family engineering council" in prompt:
                    ans = json.dumps({
                        "rankings": ["Response A", "Response B"],
                        "scores": {"Response A": 9, "Response B": 7},
                        "unique_catches": ["Solitary red-team catch: check symlink O_NOFOLLOW"],
                        "disagreements": ["Caching TTL"],
                    })
                    lane = f"{sel.get('family')}/peer"
                    state, err = "done", ""
                elif "You are the Chairman" in prompt:
                    if fail_chair["flag"]:
                        ans, lane, state, err = "", "claude/opus", "failed", "provider_backoff"
                    else:
                        ans = "## 1. Consensus Verdict\nKeep it simple.\n\n## 2. Resolved Contradictions\nShort TTL.\n\n## 3. Explicit Minority Report\n- Single seat warned about O_NOFOLLOW."
                        lane, state, err = "claude/anthropic-sub/claude-opus-5-5", "done", ""
                else:
                    ans = f"Independent analysis from {sel.get('family')}"
                    lane, state, err = f"{sel.get('family')}/seat", "done", ""
                raw = json.dumps({
                    "id": f"c_{idx}", "state": state, "error": err, "lane_key": lane, "answer": ans,
                    "input_tokens": 100, "output_tokens": 50, "cache_read_tokens": 0, "tool_calls": 1,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), BrokerHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            report = run_deliberative_council(
                base_url=url, token="tok", topic="Architecture Review",
                prompt="Evaluate SOV App design", workspace_repos=["sov-expert"],
                families=("openai", "anthropic", "xai"), chair_alias="blueprint_architect",
                max_concurrency=2, seed="fixedseed",
            )
            self.assertTrue(report["ok"])
            self.assertTrue(report["chairman_ok"])
            self.assertEqual(len(calls), 7)
            self.assertEqual(calls[-1]["select"], {"alias": "blueprint_architect"})
            md = format_deliberation_markdown(report, workspace_repos=["sov-expert"], title="Arch Council")
            self.assertIn("Explicit Minority Report", md)

            # Chairman failure is explicitly surfaced in Markdown + chairman_ok=False
            fail_chair["flag"] = True
            rep_fail = run_deliberative_council(
                base_url=url, token="tok", topic="Fail Chair", prompt="Eval",
                workspace_repos=[], families=("openai", "anthropic"), seed="s2",
            )
            self.assertFalse(rep_fail["chairman_ok"])
            md_fail = format_deliberation_markdown(rep_fail, workspace_repos=[], title="Arch Council")
            self.assertIn("Chairman Synthesis FAILED", md_fail)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
