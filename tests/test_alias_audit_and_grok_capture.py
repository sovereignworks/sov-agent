"""Tests for resolved_alias audit/trace recording and grok-4.7 tool-call answer extraction."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import build_vendor_argv, extract_session_and_answer


class TestAliasAuditAndGrokCapture(unittest.TestCase):
    def test_grok_workspace_none_locks_local_tools_and_extracts_post_tool_answer(self) -> None:
        argv = build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=False)
        self.assertIn("--permission-mode", argv)
        self.assertIn("dontAsk", argv)
        self.assertIn("--disallowed-tools", argv)
        self.assertIn("Read,Glob,Grep,Edit,Write,NotebookEdit,Bash", argv)
        self.assertIn("--no-memory", argv)
        self.assertIn("--no-subagents", argv)

        # Multiple tool calls: only text AFTER the LAST tool call is kept
        stream_post = "\n".join(
            [
                json.dumps({"type": "text", "data": "Let me inspect the tree first..."}),
                json.dumps({"type": "tool_call", "name": "Read", "input": {"path": "x"}}),
                json.dumps({"type": "text", "data": "Now checking another file..."}),
                json.dumps({"type": "tool_call", "name": "Grep", "input": {"q": "y"}}),
                json.dumps({"type": "tool_result", "output": "ok"}),
                json.dumps({"type": "text", "data": "Final real critique."}),
                json.dumps({"type": "end", "sessionId": "grk_abcdef12"}),
            ]
        )
        sid, ans = extract_session_and_answer("grok", stream_post)
        self.assertEqual(sid, "grk_abcdef12")
        self.assertEqual(ans, "Final real critique.")

        # Tool-free stream with end.result must NOT overwrite streamed text deltas
        stream_clean = "\n".join(
            [
                json.dumps({"type": "text", "data": "Full streamed answer."}),
                json.dumps({"type": "end", "sessionId": "grk_11223344", "result": "ok"}),
            ]
        )
        sid_c, ans_c = extract_session_and_answer("grok", stream_clean)
        self.assertEqual((sid_c, ans_c), ("grk_11223344", "Full streamed answer."))

        # End/result fallback if post-tool text arrived in end.result instead of text deltas
        stream_end = "\n".join(
            [
                json.dumps({"type": "text", "data": "Checking tree..."}),
                json.dumps({"type": "tool_use", "name": "Glob"}),
                json.dumps(
                    {
                        "type": "end",
                        "sessionId": "grk_99887766",
                        "result": "Synthesized terminal answer",
                    }
                ),
            ]
        )
        sid2, ans2 = extract_session_and_answer("grok", stream_end)
        self.assertEqual(sid2, "grk_99887766")
        self.assertEqual(ans2, "Synthesized terminal answer")

    def test_resolved_alias_recorded_in_run_attestation_and_trace_meta(self) -> None:
        captured_meta: list[dict] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            captured_meta.append(dict(kw.get("trace_meta") or {}))
            return {"ok": True, "state": "done", "answer": "ok", "session_id": None}

        with tempfile.TemporaryDirectory() as td:
            lanes = [
                LaneSpec(
                    client="claude",
                    service="anthropic-sub",
                    model="claude-opus-5-5",
                    family="anthropic",
                    review_tier="top",
                    allowed_roles=("review",),
                )
            ]
            store = RouterStore(
                Path(td) / "broker.db",
                lanes,
                executor=fake_exec,
                aliases={"review_standard": [{"family": "anthropic", "model": "claude-opus-5-5"}]},
            )
            try:
                code, run = store.submit_call(
                    "neon",
                    "review diff",
                    select={"alias": "review_standard"},
                    wait_s=5.0,
                )
                self.assertEqual(code, 200)
                self.assertEqual(run["resolved_alias"], "review_standard")
                att = store.get_run_attestation(run["id"])
                assert att is not None
                self.assertEqual(att["resolved_alias"], "review_standard")
                self.assertEqual(captured_meta[0]["resolved_alias"], "review_standard")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
