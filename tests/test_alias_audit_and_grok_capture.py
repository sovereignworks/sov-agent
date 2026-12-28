"""Tests for alias audit, Grok tool/usage fixes, and Cursor client."""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from sov_agent_lite import vendor_adapters as va
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.trace import TraceRecorder
from sov_agent_lite.vendor_sandbox import _sandbox_argv


class TestAliasAuditAndGrokCapture(unittest.TestCase):
    def test_grok_workspace_none_locks_local_tools_and_extracts_post_tool_answer(self) -> None:
        argv = va.build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=False)
        for flag in ("--permission-mode", "dontAsk", "--tools", "web_search,web_fetch", "--allow", "WebFetch(*)", "--disallowed-tools", "--no-memory", "--no-subagents"):
            self.assertIn(flag, argv)
        dis = argv[argv.index("--disallowed-tools") + 1]
        for tool in ("read_file", "list_dir", "grep", "write", "search_replace", "run_terminal_cmd", "run_terminal_command", "StrReplace", "EditNotebook", "Delete", "GenerateImage"):
            self.assertIn(tool, dis)
        img_argv = va.build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=False, image_files=[("/tmp/a.png", "image/png")], att_dir="/tmp/att")
        self.assertEqual(img_argv[img_argv.index("--tools") + 1], "read_file,web_search,web_fetch")
        self.assertEqual(img_argv[img_argv.index("--cwd") + 1], "/tmp/att")
        mcp_img = va.build_vendor_argv("grok", "grok-4.7", workspace_mode="none", mcp_enabled=True, image_files=[("/tmp/att/a.png", "image/png")], att_dir="/tmp/att")
        mcp_dis = mcp_img[mcp_img.index("--disallowed-tools") + 1].split(",")
        self.assertTrue("read_file" not in mcp_dis and "Read" not in mcp_dis and "Bash" in mcp_dis)
        seen: set[str] = set()
        va._note_tool_read("grok", json.dumps({"type": "tool_call_update", "status": "completed", "locations": [{"path": "a.png"}]}), ["/tmp/att/a.png"], "/tmp/att", seen)
        self.assertEqual(seen, {"/tmp/att/a.png"})
        self.assertIn("read_url_content", str(va.CLIENT_CAPABILITIES["agy"]["web_note"]))
        self.assertTrue(va.CLIENT_CAPABILITIES["grok"]["web"] and va.CLIENT_CAPABILITIES["grok"]["vision"])
        ro_dis = (ro := va.build_vendor_argv("grok", "grok-4.7", workspace_mode="read_only", mcp_enabled=False))[ro.index("--disallowed-tools") + 1]
        self.assertTrue("write_file" in ro_dis and "search_replace" in ro_dis and "run_terminal_command" not in ro_dis)
        dump = lambda *xs: "\n".join(json.dumps(x) for x in xs)
        self.assertEqual(va.extract_session_and_answer("grok", dump({"type": "text", "data": "Let me inspect the tree first..."}, {"type": "tool_call", "name": "Read", "input": {"path": "x"}}, {"type": "text", "data": "Now checking another file..."}, {"type": "tool_call", "name": "Grep", "input": {"q": "y"}}, {"type": "tool_result", "output": "ok"}, {"type": "text", "data": "Final real critique."}, {"type": "end", "sessionId": "grk_abcdef12"})), ("grk_abcdef12", "Final real critique."))
        self.assertEqual(va.extract_session_and_answer("grok", dump({"type": "text", "data": "Full streamed answer."}, {"type": "end", "sessionId": "grk_11223344", "result": "ok"})), ("grk_11223344", "Full streamed answer."))
        self.assertEqual(va.extract_session_and_answer("grok", dump({"type": "text", "data": "Checking tree..."}, {"type": "tool_use", "name": "Glob"}, {"type": "end", "sessionId": "grk_99887766", "result": "Synthesized terminal answer"})), ("grk_99887766", "Synthesized terminal answer"))

    def test_resolved_alias_recorded_in_run_attestation_and_trace_meta(self) -> None:
        captured_meta: list[dict] = []
        fake_exec = lambda lane, prompt, timeout_s, on_spawn, **kw: (captured_meta.append(dict(kw.get("trace_meta") or {})), {"ok": True, "state": "done", "answer": "ok", "session_id": None})[1]
        with tempfile.TemporaryDirectory() as td:
            lanes = [LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic", review_tier="top", allowed_roles=("review",))]
            store = RouterStore(Path(td) / "broker.db", lanes, executor=fake_exec, aliases={"review_standard": [{"family": "anthropic", "model": "claude-opus-5-5"}]})
            try:
                code, run = store.submit_call("neon", "review diff", select={"alias": "review_standard"}, wait_s=5.0)
                att = store.get_run_attestation(run["id"])
                assert att is not None
                self.assertEqual((code, run["resolved_alias"], att["resolved_alias"], captured_meta[0]["resolved_alias"]), (200, "review_standard", "review_standard", "review_standard"))
            finally:
                store.close()

    def test_grok_usage_no_double_count_and_refused_tool_fails(self) -> None:
        lines = [json.dumps(x) for x in (
            {"type": "assistant", "usage": {"input_tokens": 4611, "output_tokens": 10000, "cache_read_input_tokens": 10000}},
            {"type": "tool_call", "toolCallId": "tc1", "toolName": "run_terminal_command"},
            {"type": "tool_call_update", "toolCallId": "tc1", "status": "failed", "content": [{"text": "User cancelled the execution for tool `run_terminal_command`"}]},
            {"type": "assistant", "usage": {"input_tokens": 11132, "output_tokens": 13378, "cache_read_input_tokens": 13296}},
            {"type": "end", "sessionId": "grk_refused1", "usage": {"input_tokens": 15743, "output_tokens": 23378, "cache_read_input_tokens": 23296}},
        )]
        with tempfile.TemporaryDirectory() as td:
            rec = TraceRecorder(Path(td) / "grok.jsonl", call_id="c1", client="grok", meta={})
            for ln in lines:
                rec.record_line(ln)
            fin = rec.finish(state="done", ok=True)
            self.assertEqual((fin["input_tokens"], fin["output_tokens"], fin["cache_read_tokens"], fin["tool_calls"], fin["tool_errors"], rec.grok_refused_tools), (15743, 23378, 23296, 1, 1, ["run_terminal_command"]))
            lane = LaneSpec(client="grok", service="xai", model="grok-4.7-low", family="xai")
            fake_run = lambda argv, stdin_prompt, **kw: ([kw["on_stdout_line"](ln) for ln in lines], {"ok": True, "state": "done", "answer": "\n".join(lines), "returncode": 0, "error": ""})[1]
            with mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_run), mock.patch("sov_agent_lite.vendor_adapters._sandbox_argv", side_effect=lambda argv, *a, **kw: (argv, {})):
                res = va.execute_vendor_lane(lane, "hi", cwd=td, trace_path=str(Path(td) / "t2.jsonl"))
            self.assertEqual((res["ok"], res["error"]), (False, "grok_tool_refused:run_terminal_command"))
            shell_lines = [json.dumps(x) for x in ({"type": "tool_call", "toolCallId": "tc2", "toolName": "run_terminal_command"}, {"type": "tool_call_update", "toolCallId": "tc2", "status": "failed", "content": [{"text": "cat: x: Permission denied; operation not allowed"}]}, {"type": "text", "data": "Recovered answer."}, {"type": "end", "sessionId": "grk_okperm1"})]
            fake_ok = lambda argv, stdin_prompt, **kw: ([kw["on_stdout_line"](ln) for ln in shell_lines], {"ok": True, "state": "done", "answer": "\n".join(shell_lines), "returncode": 0, "error": ""})[1]
            with mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_ok), mock.patch("sov_agent_lite.vendor_adapters._sandbox_argv", side_effect=lambda argv, *a, **kw: (argv, {})):
                ok_res = va.execute_vendor_lane(lane, "hi", cwd=td, trace_path=str(Path(td) / "t3.jsonl"))
            self.assertEqual((ok_res["ok"], ok_res["answer"]), (True, "Recovered answer."))

    def test_cursor_family_argv_usage_limit_and_sandbox(self) -> None:
        self.assertEqual((va.canonical_family("cursor", "grok-4.7-low"), va.canonical_family("cursor", "composer-2.5")), ("xai", "cursor"))
        with self.assertRaisesRegex(ValueError, "lane_family_mismatch"):
            LaneSpec(client="cursor", service="cursor-ultra", model="grok-4.7-low", family="cursor")
        ask, plan, wr = va.build_vendor_argv("cursor", "composer-2.5", workspace_mode="none"), va.build_vendor_argv("cursor", "grok-4.7-low", workspace="/w", workspace_mode="read_only"), va.build_vendor_argv("cursor", "composer-2.5", workspace="/w", workspace_mode="writable")
        self.assertEqual((ask[0], ask[1:7], ask[-2:], plan[-2:], wr[-1]), (va.PINNED_CURSOR_BINARY, ["-p", "--output-format", "json", "--trust", "--sandbox", "enabled"], ["--mode", "ask"], ["--mode", "plan"], "--force"))
        with tempfile.TemporaryDirectory() as td:
            home, ws = Path(td) / "h", Path(td) / "w"
            for d in (home / "cursor-lane-home/.config/cursor", home / "cursor-lane-home/.cursor", home / ".grok", ws):
                d.mkdir(parents=True)
            for p in (home / "cursor-lane-home/.config/cursor/auth.json", home / "cursor-lane-home/.cursor/cli-config.json", home / "cursor-lane-home/.cursor/grok-switch-background.json", home / ".grok/secret.json"):
                p.write_text("{}")
            with mock.patch("os.path.expanduser", return_value=str(home)), ExitStack() as st:
                wargv, env = _sandbox_argv(wr, "cursor", st, str(ws), None, writable_cwd=True, lane_env={"CURSOR_API_KEY": "nope", "GROK_BUILD_API_KEY": "nope"})
                joined = " ".join(wargv)
                self.assertTrue(env["CURSOR_CLI_DISABLE_AUTO_UPDATE"] == "1" and "CURSOR_API_KEY" not in env and "GROK_BUILD_API_KEY" not in env and f"--bind {home / 'cursor-lane-home/.config/cursor'}" in joined and "grok-switch-background.json" not in joined and "secret.json" not in joined and f"--ro-bind {home / 'cursor-lane-home/.cursor/cli-config.json'}" not in joined and (Path(env["HOME"]) / ".cursor/cli-config.json").is_file())
            lane = LaneSpec(client="cursor", service="cursor-ultra", model="composer-2.5", family="cursor")
            ok_line = json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "OK", "session_id": "51d3ff40-e9cf-4461-8ba6-ea0aa1696cb7", "usage": {"inputTokens": 7479, "outputTokens": 35, "cacheReadTokens": 4608}})
            err_line = json.dumps({"type": "result", "subtype": "error", "is_error": True, "result": "Included limit reached; enable on-demand usage"})
            auth_line = json.dumps({"type": "result", "subtype": "error", "is_error": True, "result": "Token expired, please log in again"})
            for raw, want_ok, pfx in ((ok_line, True, ""), (err_line, False, "cursor_limit_exhausted:"), (auth_line, False, "cursor_login_expired:")):
                fake_run = lambda argv, stdin_prompt, *, _raw=raw, **kw: (kw["on_stdout_line"](_raw), {"ok": True, "state": "done", "answer": _raw, "returncode": 0, "error": ""})[1]
                with mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_run), mock.patch("sov_agent_lite.vendor_adapters._sandbox_argv", side_effect=lambda argv, *a, **kw: (argv, {})):
                    res = va.execute_vendor_lane(lane, "hi", cwd=str(ws), trace_path=str(Path(td) / "c.jsonl"))
                self.assertEqual(res["ok"], want_ok)
                self.assertEqual((res["answer"], res["input_tokens"], res["output_tokens"], res["cache_read_tokens"]), ("OK", 7479, 35, 4608)) if want_ok else self.assertTrue(res["error"].startswith(pfx))


if __name__ == "__main__":
    unittest.main()
