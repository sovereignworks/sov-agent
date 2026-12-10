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
    compute_borda_leaderboard,
    parse_peer_ranking,
)


class TestCouncilDeliberation(unittest.TestCase):
    def test_anonymize_excludes_self_and_shuffles_deterministically(self) -> None:
        seats = [
            {"family": "openai", "ok": True, "answer": "OpenAI analysis"},
            {"family": "anthropic", "ok": True, "answer": "Anthropic analysis"},
            {"family": "xai", "ok": True, "answer": "xAI analysis"},
            {"family": "meta", "ok": False, "answer": ""},
        ]
        labeled1, map1 = anonymize_and_shuffle_seats(seats, reviewer_family="anthropic", seed="seed42")
        labeled2, map2 = anonymize_and_shuffle_seats(seats, reviewer_family="anthropic", seed="seed42")
        self.assertEqual(labeled1, labeled2)
        self.assertEqual(map1, map2)
        self.assertEqual(set(map1.values()), {"openai", "xai"})
        self.assertNotIn("anthropic", map1.values())
        self.assertNotIn("meta", map1.values())
        self.assertEqual([lbl for lbl, _ in labeled1], ["Response A", "Response B"])

    def test_parse_peer_ranking_and_borda_leaderboard(self) -> None:
        valid = {"Response A", "Response B"}
        raw = '```json\n{"rankings": ["Response B", "Response A", "Fake"], "scores": {"Response B": 9, "Response A": 7}, "unique_catches": ["Race condition in lock"], "disagreements": ["SQLite vs PG"]}\n```'
        parsed = parse_peer_ranking(raw, valid)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["rankings"], ["Response B", "Response A"])
        self.assertEqual(parsed["scores"], {"Response B": 9.0, "Response A": 7.0})
        self.assertEqual(parsed["unique_catches"], ["Race condition in lock"])

        bad = parse_peer_ranking("not json at all", valid)
        self.assertFalse(bad["ok"])

        board = compute_borda_leaderboard([
            {"ok": True, "label_to_family": {"Response A": "openai", "Response B": "anthropic"}, "rankings": ["Response B", "Response A"], "scores": {"Response B": 9, "Response A": 7}},
            {"ok": True, "label_to_family": {"Response A": "anthropic", "Response B": "xai"}, "rankings": ["Response A", "Response B"], "scores": {"Response A": 8, "Response B": 6}},
        ])
        self.assertEqual(board[0]["family"], "anthropic")
        self.assertEqual(board[0]["borda_points"], 4)
        self.assertEqual(board[0]["avg_score"], 8.5)

    def test_end_to_end_deliberative_council_three_stages_and_minority_report(self) -> None:
        calls: list[dict] = []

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
                elif "You are the Chairman" in prompt:
                    ans = "## 1. Consensus Verdict\nKeep it simple.\n\n## 2. Resolved Contradictions\nShort TTL.\n\n## 3. Explicit Minority Report\n- Single seat warned about O_NOFOLLOW."
                    lane = "claude/anthropic-sub/claude-opus-5-5"
                else:
                    ans = f"Independent analysis from {sel.get('family')}"
                    lane = f"{sel.get('family')}/seat"
                raw = json.dumps({
                    "id": f"c_{idx}", "state": "done", "lane_key": lane, "answer": ans,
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
            self.assertEqual(len(report["seats"]), 3)
            self.assertEqual(len(report["peer_reviews"]), 3)
            self.assertTrue(report["chairman"]["ok"])
            # Stage 1 (3) + Stage 2 (3) + Stage 3 (1) = 7 calls; Chairman used alias blueprint_architect
            self.assertEqual(len(calls), 7)
            self.assertEqual(calls[-1]["select"], {"alias": "blueprint_architect"})
            md = format_deliberation_markdown(report, workspace_repos=["sov-expert"], title="Arch Council")
            self.assertIn("Explicit Minority Report", md)
            self.assertIn("Blind Cross-Family Peer Leaderboard", md)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
