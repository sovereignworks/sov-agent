"""Tests for real-time JSONL trajectory flight recorder, timeout capture, and redaction."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_agent_lite.adapters import limit_hit_counts, resolve_byte_limit, run_subprocess_adapter
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.trace import MAX_TRACE_EVENTS, TraceRecorder
from sov_agent_lite.vendor_adapters import (
    build_vendor_argv,
    execute_vendor_lane,
    extract_session_and_answer,
)


class TestTraceFlightRecorder(unittest.TestCase):
    def test_claude_stream_json_argv_and_trace_extraction(self) -> None:
        argv = build_vendor_argv("claude", "claude-fable-5-2", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--output-format", argv)
        self.assertIn("stream-json", argv)
        self.assertIn("--verbose", argv)

        lines = [
            json.dumps({"type": "system", "subtype": "init", "session_id": "sess_claude_12345"}),
            json.dumps({
                "type": "assistant",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "tu_1", "name": "Bash", "input": {"command": "pytest -q"}}],
                },
            }),
            json.dumps({
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "3 passed", "is_error": False}],
                },
            }),
            json.dumps({
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "result": "All checks passed.",
                "session_id": "sess_claude_12345",
                "usage": {"input_tokens": 2, "cache_creation_input_tokens": 7086, "cache_read_input_tokens": 11836, "output_tokens": 4, "output_tokens_details": {"thinking_tokens": 0}},
            }),
        ]
        sid, ans = extract_session_and_answer("claude", "\n".join(lines))
        self.assertEqual(sid, "sess_claude_12345")
        self.assertEqual(ans, "All checks passed.")

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "traces" / "c1.jsonl"
            rec = TraceRecorder(tp, call_id="c1", client="claude", meta={"caller": "sovworks-author", "story_id": "S-1", "prompt": "hi"})
            for ln in lines:
                rec.record_line(ln)
            summary = rec.finish(state="done", ok=True)
            self.assertEqual((summary["tool_calls"], summary["tool_errors"], summary["input_tokens"], summary["output_tokens"], summary["cache_read_tokens"], summary["cache_creation_tokens"]), (1, 0, 18924, 4, 11836, 7086))
            events = [json.loads(x) for x in tp.read_text(encoding="utf-8").splitlines()]
            self.assertEqual([e["event"] for e in events], ["call.start", "tool.call", "tool.result", "usage", "call.end"])
            self.assertEqual(events[1]["name"], "Bash")

    def test_codex_stream_timeout_preserves_partial_trace_and_redacts_secrets(self) -> None:
        secret = "SUPER_SECRET_TOKEN_99999"
        script = (
            "import json, sys, time\n"
            "print(json.dumps({'type':'item.started','item':{'id':'i1','type':'command_execution','command':'curl -H Bearer "
            + secret
            + " http://x'}}), flush=True)\n"
            "print(json.dumps({'type':'item.completed','item':{'id':'i1','type':'command_execution','exit_code':1,'aggregated_output':'fail ghp_abcdefghij1234567890abcdefghij123456'}}), flush=True)\n"
            "print(json.dumps({'type':'turn.completed','usage':{'input_tokens':500,'output_tokens':90,'cached_input_tokens':200}}), flush=True)\n"
            "time.sleep(5)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "timeout.jsonl"
            rec = TraceRecorder(tp, call_id="c_to", client="codex", meta={"caller": "author", "prompt": "run"}, extra_secrets=(secret,))
            res = run_subprocess_adapter([sys.executable, "-c", script], "", timeout_s=0.5, on_stdout_line=rec.record_line)
            summary = rec.finish(state=res["state"], ok=res["ok"], error=res["error"])
            self.assertEqual(res["state"], "in_doubt")
            self.assertEqual(summary["tool_calls"], 1)
            self.assertEqual(summary["tool_errors"], 1)
            self.assertEqual(summary["input_tokens"], 500)
            raw = tp.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            self.assertNotIn("ghp_abcdefghij1234567890abcdefghij123456", raw)
            self.assertIn("[REDACTED]", raw)
            events = [json.loads(x) for x in raw.splitlines()]
            self.assertEqual(events[-1]["event"], "call.end")
            self.assertEqual(events[-1]["state"], "in_doubt")

    def test_trace_enforces_event_cap_and_router_persists_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "cap.jsonl"
            rec = TraceRecorder(tp, call_id="c_cap", client="codex", meta={"prompt": "spam"})
            for i in range(MAX_TRACE_EVENTS + 50):
                rec.record_line(json.dumps({"type": "item.started", "item": {"id": f"i{i}", "type": "command_execution", "command": f"echo {i}"}}))
            rec.finish(state="done", ok=True)
            self.assertTrue(rec.truncated)
            events = [json.loads(x) for x in tp.read_text(encoding="utf-8").splitlines()]
            self.assertLessEqual(len(events), MAX_TRACE_EVENTS + 1)
            self.assertEqual(events[-1]["event"], "call.end")

            db_path = Path(td) / "ledger.sqlite"
            def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
                _ = (lane, prompt, timeout_s, on_spawn)
                p = Path(kw["trace_path"])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('{"event":"call.start"}\n{"event":"call.end"}\n', encoding="utf-8")
                return {
                    "ok": True,
                    "state": "done",
                    "answer": "ok",
                    "error": "",
                    "session_id": "sess_12345678",
                    "input_tokens": 420,
                    "output_tokens": 88,
                    "cache_read_tokens": 100, "cache_creation_tokens": 250,
                    "tool_calls": 3,
                    "tool_errors": 1,
                    "trace_path": str(p),
                }

            store = RouterStore(db_path, [LaneSpec(client="claude", service="sub", model="claude-fable-5-2")], executor=fake_exec)
            try:
                status, row = store.submit_call("sovworks-review", "check", story_id="ST-99", wait_s=5.0)
                self.assertEqual(status, 200)
                self.assertEqual((row["input_tokens"], row["output_tokens"], row["cache_read_tokens"], row["cache_creation_tokens"], row["tool_calls"], row["tool_errors"]), (420, 88, 100, 250, 3, 1))
                self.assertTrue(Path(row["trace_path"]).is_file())
            finally:
                store.close()

    def test_lone_surrogate_boundary_secret_and_truncated_stream_terminal_result(self) -> None:
        boundary_secret = "SECRET_BOUNDARY_XYZ_987654321"
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "hardening.jsonl"
            rec = TraceRecorder(tp, call_id="c_hard", client="claude", meta={"prompt": "test"}, extra_secrets=(boundary_secret,))
            # 1) Secret straddling char 600 must be redacted BEFORE truncation
            pad = "A" * 590 + boundary_secret + " tail"
            rec.record_line(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"cmd": pad}}]}}))
            # 2) Lone surrogate line in real subprocess must not kill stdout draining
            surrogate_script = (
                "import json, sys\n"
                r'sys.stdout.write("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"s1\",\"name\":\"Read\",\"input\":{\"x\":\"\\ud83d\"}}]}}\n")'
                "\n"
                "sys.stdout.write(json.dumps({'type':'result','is_error':False,'session_id':'sess_after_surrogate','result':'SURVIVED'}) + '\\n')\n"
            )
            res = run_subprocess_adapter([sys.executable, "-c", surrogate_script], "", timeout_s=5.0, max_stdout_bytes=64, on_stdout_line=rec.record_line)
            rec.finish(state="done", ok=True)
            # Even with max_stdout_bytes=64 (truncated head), recorder captured terminal result from stream!
            self.assertEqual((res["error"], res["stdout_truncated"]), ("output_truncated", True))
            self.assertIsNotNone(rec.terminal_result)
            assert rec.terminal_result is not None
            self.assertEqual(rec.terminal_result["result"], "SURVIVED")
            self.assertEqual(rec.terminal_result["session_id"], "sess_after_surrogate")
            raw = tp.read_text(encoding="utf-8")
            self.assertNotIn("SECRET_BOUNDARY", raw)
            # Every emitted JSONL line must parse cleanly as valid JSON after redaction
            for line in raw.splitlines():
                self.assertIsInstance(json.loads(line), dict)

    def test_execute_vendor_lane_claude_terminal_result_subtypes_and_mcp_redaction(self) -> None:
        lane = LaneSpec(client="claude", service="sub", model="claude-fable-5-2")
        mcp_tok = "MCP_SECRET_TOKEN_777888999"

        def run_case(lines: list[str], *, sub_res: dict) -> tuple[dict, str]:
            with tempfile.TemporaryDirectory() as td:
                tp = Path(td) / "case.jsonl"
                def fake_sub(argv, stdin_prompt, **kw):
                    _ = (argv, stdin_prompt)
                    cb = kw.get("on_stdout_line")
                    if cb:
                        for ln in lines:
                            cb(ln)
                    return dict(sub_res)

                mcp_stub = {"mcp_url": None, "mcp_config_path": None, "mcp_enabled": False, "extra_env": {"SOV_AGILE_MCP_TOKEN": mcp_tok}, "extra_ro_binds": (), "home_ro_binds": ()}
                with mock.patch("sov_agent_lite.vendor_adapters.prepare_cli_mcp", return_value=mcp_stub), \
                     mock.patch("sov_agent_lite.vendor_adapters._sandbox_argv", side_effect=lambda argv, *a, **k: (argv, {})), \
                     mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_sub):
                    out = execute_vendor_lane(lane, "hi", trace_path=str(tp), trace_meta={"call_id": "c_evl"})
                return out, tp.read_text(encoding="utf-8")

        # Case 1: truncated stdout + valid success terminal result -> ok=True, flags & marks answer, MCP secret scrubbed
        out1, raw1 = run_case([
            json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"cmd": f"echo {mcp_tok}"}}]}}),
            json.dumps({"type": "result", "subtype": "success", "is_error": False, "session_id": "sess_trunc_ok_1", "result": "FINAL_OK"}),
        ], sub_res={"ok": False, "state": "failed", "answer": "", "error": "output_truncated", "returncode": 0, "stdout_truncated": True, "max_stdout_bytes": 2048})
        self.assertTrue(out1["ok"] and out1["stdout_truncated"] and out1["max_stdout_bytes"] == 2048)
        self.assertTrue(out1["answer"].startswith("FINAL_OK") and "[stdout_truncated: captured stdout hit max_stdout_bytes=2048]" in out1["answer"] and mcp_tok not in raw1)

        # Case 2: truncated stdout + NO terminal result -> fails closed as stdout_truncated_no_result
        out2, _ = run_case(
            [json.dumps({"type": "system", "subtype": "init"})],
            sub_res={"ok": False, "state": "failed", "answer": "", "error": "output_truncated", "returncode": 0, "stdout_truncated": True},
        )
        self.assertEqual((out2["ok"], out2["error"], out2["stdout_truncated"]), (False, "stdout_truncated_no_result", True))

        # Case 3: subtype=error_max_turns with is_error=False & rc=0 -> fails closed!
        out3, _ = run_case(
            [json.dumps({"type": "result", "subtype": "error_max_turns", "is_error": False, "session_id": "sess_max_turns"})],
            sub_res={"ok": True, "state": "done", "answer": "", "error": "", "returncode": 0},
        )
        self.assertEqual((out3["ok"], out3["stdout_truncated"], out3["stderr_truncated"]), (False, False, False))
        self.assertIn("error_max_turns", out3["error"])
        # Env limit override + bounds validation + hit counter & stderr log line
        import io, os
        from contextlib import redirect_stderr
        with mock.patch.dict(os.environ, {"SOV_AGENT_MAX_STDOUT_BYTES": "4096"}):
            self.assertEqual(resolve_byte_limit("max_stdout_bytes", "SOV_AGENT_MAX_STDOUT_BYTES"), 4096)
        for bad in ("2MB", "10", str(128 * 1024 * 1024)):
            with mock.patch.dict(os.environ, {"SOV_AGENT_MAX_STDOUT_BYTES": bad}), self.assertRaisesRegex(ValueError, "invalid_limit:max_stdout_bytes"):
                resolve_byte_limit("max_stdout_bytes", "SOV_AGENT_MAX_STDOUT_BYTES")
        before, err_buf = limit_hit_counts()["max_stdout_bytes"], io.StringIO()
        with redirect_stderr(err_buf):
            run_subprocess_adapter([sys.executable, "-c", "print('x'*200)"], "", max_stdout_bytes=64, timeout_s=5.0)
        self.assertEqual((limit_hit_counts()["max_stdout_bytes"], "[sov-agent] limit_hit name=max_stdout_bytes" in err_buf.getvalue()), (before + 1, True))


if __name__ == "__main__":
    unittest.main()
