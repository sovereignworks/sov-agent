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
        from sov_agent_lite.trace import TraceRecorder

        def fake_agy(_argv, _stdin, **kw):
            events = [
                {"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "read_url_content", "tool_info": {"error": "tool_not_available"}}},
                {"event": "result", "result": {"status": "SUCCESS", "response": ""}},
            ]
            raw = "\n".join(json.dumps(e) for e in events)
            for line in raw.splitlines():
                kw["on_stdout_line"](line)
            return {"ok": True, "state": "done", "answer": raw, "error": "", "returncode": 0}

        with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_agy):
            res = execute_vendor_lane(LaneSpec(client="agy", service="s", model="gemini-4-neon-high"), "try web")
        self.assertFalse(res["ok"])
        self.assertIn("agy_empty_output:", res["error"])
        self.assertIn("last_tool=read_url_content", res["error"])
        self.assertIn("last_error=tool_not_available", res["error"])

        rec = TraceRecorder(None, call_id="c1", client="agy", meta={})
        rec.record_line(json.dumps({"event": "step_update", "step_update": {"text_delta": "Checking web"}}))
        rec.record_line(json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "search_web", "tool_info": {"error": "timeout"}}}))
        detail = rec.agy_empty_detail()
        self.assertIn("last_tool=search_web", detail)
        self.assertIn("last_error=timeout", detail)
        self.assertIn("partial_text=Checking web", detail)
