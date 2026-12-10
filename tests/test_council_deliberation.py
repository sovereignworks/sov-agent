"""Real-boundary tests for sov-agent council telemetry, select_override, concurrency, and error isolation."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sov_agent_lite.council import run_code_council, run_council_seat


class TestCouncilTelemetryAndIsolation(unittest.TestCase):
    def test_select_override_telemetry_and_deduped_bounded_council(self) -> None:
        calls: list[dict] = []

        class BrokerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                calls.append(body)
                sel = body.get("select") or {}
                raw = json.dumps({
                    "id": f"c_{len(calls)}",
                    "state": "done",
                    "lane_key": f"lane/{sel.get('alias') or sel.get('family')}",
                    "answer": "Verified output",
                    "input_tokens": 120,
                    "output_tokens": 45,
                    "cache_read_tokens": 10,
                    "tool_calls": 2,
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
            chair = run_council_seat(
                base_url=url, token="tok", family="chairman", prompt="Synthesize",
                workspace_repos=[], select_override={"alias": "blueprint_architect"},
            )
            self.assertTrue(chair["ok"])
            self.assertEqual(calls[0]["select"], {"alias": "blueprint_architect"})
            self.assertEqual(chair["input_tokens"], 120)
            self.assertEqual(chair["output_tokens"], 45)
            self.assertEqual(chair["tool_calls"], 2)

            seats = run_code_council(
                base_url=url, token="tok", prompt="Evaluate", workspace_repos=[],
                families=("OpenAI", "openai", "Anthropic"), max_concurrency=1,
            )
            self.assertEqual([s["family"] for s in seats], ["openai", "anthropic"])
            self.assertTrue(all(s["ok"] and s["output_tokens"] == 45 for s in seats))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

        # Network failure is isolated per seat instead of crashing the council
        failed = run_code_council(
            base_url="http://127.0.0.1:9", token="tok", prompt="Evaluate", workspace_repos=[],
            families=("openai",), max_concurrency=1,
        )
        self.assertEqual(len(failed), 1)
        self.assertFalse(failed[0]["ok"])
        self.assertEqual(failed[0]["state"], "client_error")


if __name__ == "__main__":
    unittest.main()
