"""Unit tests for codex --disable apps and agy_empty_output diagnostics."""
from __future__ import annotations

import json
import sys
import unittest
from unittest.mock import patch

from sov_agent_lite.router import LaneSpec
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane


class CodexDisableAppsAndAgyEmptyTests(unittest.TestCase):
    def test_codex_argv_disables_apps_new_and_resume(self) -> None:
        for resume in (None, "sess-12345678"):
            for mode in ("none", "read_only", "writable"):
                argv = build_vendor_argv("codex", "gpt-6.3-astra", workspace="/w", workspace_mode=mode, resume_session_id=resume)
                idx = argv.index("--disable")
                self.assertEqual(argv[idx + 1], "apps")

    def test_agy_empty_output_includes_tool_error_and_partial_text(self) -> None:
        def run_events(events: list[dict]) -> dict:
            def fake_agy(_argv, _stdin, **kw):
                raw = "\n".join(json.dumps(e) for e in events)
                for line in raw.splitlines():
                    kw["on_stdout_line"](line)
                return {"ok": True, "state": "done", "answer": raw, "error": "", "returncode": 0}
            with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_agy):
                return execute_vendor_lane(LaneSpec(client="agy", service="s", model="gemini-4-neon-high"), "try web")

        res = run_events([
            {"event": "step_update", "step_update": {"text_delta": "Checking web"}},
            {"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "search_web", "tool_info": {"error": "timeout"}}},
            {"event": "result", "result": {"status": "SUCCESS", "response": ""}},
        ])
        self.assertFalse(res["ok"])
        self.assertIn("agy_empty_output:", res["error"])
        self.assertIn("last_tool=search_web", res["error"])
        self.assertIn("last_error=timeout", res["error"])
        self.assertIn("partial_text=Checking web", res["error"])

        res_long = run_events([
            {"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "T" * 3000, "tool_info": {"error": "boom"}}},
            {"event": "result", "result": {"status": "SUCCESS", "response": ""}},
        ])
        self.assertFalse(res_long["ok"])
        self.assertLess(len(res_long["error"]), 260)

        res_top = run_events([
            {"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "search_web", "tool_info": {"error": "timeout"}}},
            {"event": "result", "result": {"status": "SUCCESS"}, "response": "Completed"},
        ])
        self.assertTrue(res_top["ok"])
        self.assertEqual(res_top["answer"], "Completed")
