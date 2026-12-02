import concurrent.futures
import http.client
import json
import math
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from sov_agent_lite.autopsy import classify_failure
from sov_agent_lite.privacy import scrubbed_env
from sov_agent_lite.quota import QuotaTracker, QuotaWindow
from sov_agent_lite.router import LaneSpec, RouterStore, _default_executor
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import VENDOR_SPECS, build_vendor_argv, execute_vendor_lane, extract_session_and_answer


def _ok_executor(session_id):
    def fake(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
        return {"ok": True, "state": "done", "answer": "ok", "error": "", "session_id": session_id, "failure": None}
    return fake


class VendorQuotaAutopsyTests(unittest.TestCase):
    def test_classify_failure_all_classes(self):
        auth = classify_failure(1, "auth expired not logged in")
        self.assertEqual(auth["kind"], "auth_expired")
        self.assertEqual(auth["action"], "hold_auth")
        rate = classify_failure(1, "rate limit too many requests 429")
        self.assertEqual(rate["kind"], "rate_limited")
        self.assertEqual(rate["action"], "hold_pace")
        quota = classify_failure(1, "quota exceeded usage limit")
        self.assertEqual(quota["kind"], "quota_exhausted")
        self.assertEqual(quota["action"], "hold_quota")
        bad = classify_failure(1, "context length prompt too long maximum context")
        self.assertEqual(bad["kind"], "bad_prompt")
        self.assertEqual(bad["action"], "no_hold_caller_error")
        self.assertEqual(bad["hold_ttl_s"], 0)
        timeout = classify_failure(None, "", "", timed_out=True)
        self.assertEqual(timeout["kind"], "timeout")
        self.assertEqual(timeout["action"], "mark_in_doubt")
        crash = classify_failure(2, "boom unrecognized failure")
        self.assertEqual(crash["kind"], "cli_error")
        self.assertEqual(classify_failure(0, "", "")["kind"], "none")

    def test_quota_tracker_windows_and_backoff(self):
        now = time.time()
        tracker = QuotaTracker()
        tracker.record(QuotaWindow("codex", "5h", 10.0, 100.0, observed_at=now))
        fresh = tracker.score_lane("codex", now=now)
        self.assertEqual(fresh["status"], "ok")
        self.assertTrue(fresh["allow_dispatch"])
        self.assertAlmostEqual(fresh["min_headroom"], 0.9)
        stale_tracker = QuotaTracker()
        stale_tracker.record(QuotaWindow("codex", "5h", 10.0, 100.0, observed_at=now - 10000.0))
        stale = stale_tracker.score_lane("codex", now=now)
        self.assertEqual(stale["status"], "unknown")
        self.assertIsNone(stale["min_headroom"])
        self.assertTrue(stale["allow_dispatch"])
        exhausted_tracker = QuotaTracker()
        exhausted_tracker.record(QuotaWindow("codex", "5h", 99.0, 100.0, observed_at=now))
        exhausted = exhausted_tracker.score_lane("codex", now=now)
        self.assertEqual(exhausted["status"], "exhausted")
        self.assertFalse(exhausted["allow_dispatch"])
        backed = QuotaTracker()
        backed.record_rate_limit("codex", 300.0)
        score = backed.score_lane("codex")
        self.assertFalse(score["allow_dispatch"])
        self.assertEqual(score["reason"], "rate_limit_backoff")

    def test_quota_resets_at_boundary(self):
        now = time.time()
        tracker = QuotaTracker()
        tracker.record(QuotaWindow("codex", "5h", 99.0, 100.0, observed_at=now, resets_at=now + 3600.0))
        self.assertFalse(tracker.score_lane("codex", now=now + 60.0)["allow_dispatch"])
        self.assertTrue(tracker.score_lane("codex", now=now + 3601.0)["allow_dispatch"])
        weekly = QuotaTracker()
        weekly.record(QuotaWindow("codex", "7d", 99.0, 100.0, observed_at=now, resets_at=now + 7 * 86400.0))
        later = weekly.score_lane("codex", now=now + 31 * 60.0)
        self.assertFalse(later["allow_dispatch"])
        self.assertTrue(weekly.score_lane("codex", now=now + 7 * 86400.0 + 1.0)["allow_dispatch"])
        backed = QuotaTracker()
        backed.record_rate_limit("codex", 300.0)
        backed.record_rate_limit("codex", 1.0)
        self.assertFalse(backed.score_lane("codex")["allow_dispatch"])

    def test_vendor_argv_and_extraction(self):
        sid = "sess_abc12345"
        muse_flags = ["--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context", "--disable-write", "--disable-shell"]
        agy_settings = ['--settings', '{"permissions":{"allow":[],"deny":["write_file(*)","command(*)"]}}']
        agy_base = ["agy", "--add-dir", ".", "--mode", "plan", "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json", "--model", "m1"]
        cases = [
            ("codex", ["codex", "exec", "--json", "--color", "never", "--skip-git-repo-check", "--sandbox", "read-only", "--model", "m1", "-"], ["codex", "exec", "resume", "--json", "--skip-git-repo-check", "--sandbox", "read-only", "--model", "m1", sid, "-"]),
            ("agy", agy_base + agy_settings, agy_base + ["--conversation", sid] + agy_settings),
            ("muse", ["muse", "exec", "--json", "--model", "m1"] + muse_flags, ["muse", "exec", "--json", "--model", "m1"] + muse_flags + ["--session-id", sid]),
            ("grok", ["grok", "--output-format", "streaming-json", "--model", "m1"], ["grok", "--output-format", "streaming-json", "--model", "m1", "--resume", sid]),
            ("opencode", ["opencode", "run", "--format", "json", "--model", "m1"], ["opencode", "run", "--format", "json", "--model", "m1", "--session", sid]),
            ("claude", ["claude", "-p", "--output-format", "json", "--permission-mode", "plan", "--model", "m1"], ["claude", "-p", "--output-format", "json", "--permission-mode", "plan", "--model", "m1", "--resume", sid]),
            ("grok-build", ["grok-build", "--output-format", "streaming-json", "--model", "m1"], ["grok-build", "--output-format", "streaming-json", "--model", "m1", "--resume", sid]),
        ]
        self.assertEqual(set(VENDOR_SPECS), {"codex", "agy", "muse", "grok", "grok-build", "opencode", "claude", "local", "cursor-agent", "claude-code"})
        for client, plain, resumed in cases:
            with self.subTest(client=client):
                self.assertEqual(build_vendor_argv(client, "m1"), plain)
                self.assertEqual(build_vendor_argv(client, "m1", resume_session_id=sid), resumed)
                for expected, resume in ((plain, None), (resumed, sid)):
                    no_model = expected.copy()
                    index = no_model.index("--model")
                    del no_model[index:index + 2]
                    self.assertEqual(build_vendor_argv(client, "", resume_session_id=resume), no_model)
                    self.assertEqual(build_vendor_argv(client, "m1", binary="/opt/provider", resume_session_id=resume), ["/opt/provider"] + expected[1:])
                    for prompt in ("", "private prompt sentinel"):
                        self.assertEqual(build_vendor_argv(client, "m1", prompt=prompt, resume_session_id=resume), expected)
                    self.assertNotIn("--continue", expected)
                    self.assertNotIn("--last", expected)
                    self.assertNotIn("--no-session-log", expected)
                for bad in ("../bad", "--continue", "--last", "sess.bad123", "sess:bad123"):
                    with self.assertRaises(ValueError):
                        build_vendor_argv(client, "m1", resume_session_id=bad)
                for flag in ("--continue", "--last"):
                    with self.assertRaises(ValueError):
                        build_vendor_argv(client, flag)
                    with self.assertRaises(ValueError):
                        build_vendor_argv(client, "m1", binary=client + " " + flag)
        self.assertEqual(build_vendor_argv("local", ""), [])
        for timeout, expected_timeout in ((60, "55s"), (10, "15s"), (60.9, "55s")):
            for prompt in (None, "", "hello"):
                with self.subTest(timeout=timeout, prompt=prompt):
                    expected = agy_base + ["--print-timeout", expected_timeout, "--conversation", sid] + agy_settings
                    self.assertEqual(build_vendor_argv("agy", "m1", prompt=prompt, timeout_s=timeout, resume_session_id=sid), expected)
        self.assertEqual(build_vendor_argv("agy", "m1", prompt=""), agy_base + agy_settings)
        self.assertEqual(build_vendor_argv("agy", "", prompt="hello", timeout_s=0), agy_base[:-2] + agy_settings)
        workspace_argv = agy_base.copy()
        workspace_argv[workspace_argv.index('--add-dir') + 1] = '/tmp/work'
        self.assertEqual(build_vendor_argv('agy', 'm1', workspace='/tmp/work'), workspace_argv + agy_settings)
        self.assertEqual(build_vendor_argv("muse", "m1", prompt_file="/tmp/prompt.txt", workspace="/tmp/work", resume_session_id=sid), ["muse", "exec", "--json", "--model", "m1", "--prompt-file", "/tmp/prompt.txt", "--workspace", "/tmp/work"] + muse_flags + ["--session-id", sid])
        for client in ("grok", "grok-build"):
            self.assertEqual(build_vendor_argv(client, "m1", prompt_file="/tmp/prompt.txt", resume_session_id=sid), [client, "--output-format", "streaming-json", "--model", "m1", "--prompt-file", "/tmp/prompt.txt", "--resume", sid])
        self.assertEqual(build_vendor_argv("opencode", "m1", prompt="hello", resume_session_id=sid), cases[4][2])
        self.assertEqual(build_vendor_argv("opencode", "", prompt=""), ["opencode", "run", "--format", "json"])
        for valid in ("12345678-1234-1234-1234-123456789abc", "ses_abc123456789"):
            self.assertIn(valid, build_vendor_argv("codex", "", resume_session_id=valid))
        session_id, answer = extract_session_and_answer("codex", '{"session_id": "sess_12345678", "result": "hello"}')
        self.assertEqual(session_id, "sess_12345678")
        self.assertEqual(answer, "hello")
        jsonl = '{"session_id": "sess_87654321"}\n{"result": "world"}'
        session_id, answer = extract_session_and_answer("claude", jsonl)
        self.assertEqual(session_id, "sess_87654321")
        self.assertEqual(answer, "world")
        events = [
            {"type": "thread.started", "thread_id": sid},
            {"type": "item.completed", "item": {"type": "reasoning", "text": "ignore"}},
            {"type": "item.completed", "item": {"type": "agent_message", "text": "final answer"}},
            {"type": "item.completed", "item": {"type": "command_execution", "text": "tool noise"}},
        ]
        self.assertEqual(extract_session_and_answer("codex", "\n".join(map(json.dumps, events))), (sid, "final answer"))
        events = [
            {"type": "text", "sessionID": "ses_abc123456789", "part": {"type": "text", "text": "Hello "}},
            {"type": "text", "sessionID": "ses_abc123456789", "part": {"type": "text", "text": "world"}},
            {"type": "reasoning", "part": {"text": "ignore"}},
        ]
        self.assertEqual(extract_session_and_answer("opencode", "\n".join(map(json.dumps, events))), ("ses_abc123456789", "Hello world"))
        for client in ("grok", "grok-build", "muse", "agy"):
            events = [
                {"conversation_id": sid, "role": "user", "content": "ignore user"},
                {"role": "assistant", "content": [{"type": "thinking", "text": "ignore"}, {"type": "text", "text": "final "}, {"type": "text", "text": "answer"}]},
                {"role": "tool", "content": {"response": "ignore tool"}},
                {"type": "reasoning", "result": "ignore reasoning"},
            ]
            self.assertEqual(extract_session_and_answer(client, "\n".join(map(json.dumps, events))), (sid, "final answer"))
            for payload in ({"conversation_id": sid, "response": "final"}, {"conversation_id": sid, "result": {"response": "final"}}):
                self.assertEqual(extract_session_and_answer(client, json.dumps(payload)), (sid, "final"))

    def test_grok_live_jsonl_extraction(self):
        sid = "12345678-1234-1234-1234-123456789abc"
        raw = (
            '{"type":"text","data":"OK"}\n'
            '{"type":"end","sessionId":"12345678-1234-1234-1234-123456789abc"}\n'
        )
        chunks = (
            '{"type":"text","data":"Hello "}\n'
            '{"type":"text","data":null}\n'
            '{"type":"text","data":42}\n'
            '{"type":"text","data":{}}\n'
            '{"type":"text"}\n'
            '{"type":"reasoning","data":"ignore"}\n'
            '{"type":"text","data":"world"}\n'
            '{"type":"text","data":"!"}\n'
            '{"type":"end","sessionId":"12345678-1234-1234-1234-123456789abc"}\n'
            '{"result":"trailing metadata"}\n'
        )
        for client in ("grok", "grok-build"):
            with self.subTest(client=client):
                self.assertEqual(extract_session_and_answer(client, raw), (sid, "OK"))
                self.assertEqual(extract_session_and_answer(client, chunks), (sid, "Hello world!"))
                self.assertEqual(extract_session_and_answer(client, '{"type":"end","sessionId":"../bad"}'), (None, ""))
                self.assertEqual(extract_session_and_answer(client, '{"result":"fallback"}\n{"type":"text","data":null}'), (None, "fallback"))

    def test_muse_live_jsonl_extraction(self):
        sid = "12345678-1234-1234-1234-123456789abc"
        raw = (
            '{"stream":{"kind":"session","id":"12345678-1234-1234-1234-123456789abc"}}\n'
            '{"payload_type":"run.terminal.completed","payload":{"text":"OK"}}\n'
        )
        self.assertEqual(extract_session_and_answer("muse", raw), (sid, "OK"))
        with_noise = (
            '{"role":"assistant","content":"intermediate answer"}\n'
            + raw
            + '{"stream":{"kind":"run","id":"87654321-4321-4321-cba987654321"}}\n'
            + '{"result":"trailing metadata"}\n'
        )
        self.assertEqual(extract_session_and_answer("muse", with_noise), (sid, "OK"))
        for stream in (None, "session", [], {"kind": "run", "id": sid}, {"kind": "session", "id": "../bad"}, {"kind": "session", "id": 42}):
            with self.subTest(stream=stream):
                event = {"stream": stream, "payload_type": "run.terminal.completed", "payload": {"text": "OK"}}
                self.assertEqual(extract_session_and_answer("muse", json.dumps(event)), (None, "OK"))
        for payload in (None, [], "unexpected", {}, {"text": None}, {"text": 42}):
            with self.subTest(payload=payload):
                events = [
                    {"session_id": sid, "result": "fallback"},
                    {"payload_type": "run.terminal.completed", "payload": payload},
                ]
                self.assertEqual(extract_session_and_answer("muse", "\n".join(map(json.dumps, events))), (sid, "fallback"))
        self.assertEqual(extract_session_and_answer("muse", '{"result":"intermediate"}\n{"payload_type":"run.terminal.completed","payload":{"text":""}}'), (None, ""))

    @patch("shutil.which", return_value=sys.executable)
    def test_vendor_prompt_transport_and_cleanup(self, _mock_which):
        prompt = "Remember this exact test prompt."
        for client in ("codex", "claude", "agy", "muse", "grok", "grok-build", "opencode"):
            paths = []
            workspaces = []

            def fake(argv, stdin_prompt, *, timeout_s, on_spawn, cwd, **kwargs):
                self.assertEqual(argv[0], sys.executable)
                self.assertIn("--unshare-pid", argv)
                self.assertIn("--die-with-parent", argv)
                self.assertIn("--", argv)
                inner_argv = argv[argv.index("--") + 1:]
                self.assertTrue(inner_argv)
                self.assertNotIn(prompt, ' '.join(inner_argv))
                for arg in inner_argv:
                    self.assertNotIn(prompt, arg)
                self.assertEqual(timeout_s, 60.0)
                if client in ("codex", "claude", "opencode"):
                    self.assertEqual(stdin_prompt, prompt)
                elif client == "agy":
                    messages = [json.loads(line) for line in stdin_prompt.splitlines() if line.strip()]
                    self.assertEqual(len(messages), 1)
                    message = messages[0]
                    self.assertEqual(message['event'], 'user')
                    self.assertEqual(message['message']['role'], 'user')
                    content = message['message']['content']
                    if isinstance(content, list):
                        self.assertEqual(content, [{'type': 'text', 'text': prompt}])
                    else:
                        self.assertEqual(content, prompt)
                    self.assertEqual(inner_argv[inner_argv.index('--input-format') + 1], 'stream-json')
                    self.assertEqual(inner_argv[inner_argv.index('--output-format') + 1], 'stream-json')
                    self.assertEqual(inner_argv[inner_argv.index('--add-dir') + 1], cwd)
                    settings = json.loads(inner_argv[inner_argv.index('--settings') + 1])
                    self.assertEqual(settings, {'permissions': {'allow': [], 'deny': ['write_file(*)', 'command(*)']}})
                else:
                    self.assertEqual(stdin_prompt, '')
                if client in ("muse", "grok", "grok-build"):
                    path = inner_argv[inner_argv.index("--prompt-file") + 1]
                    paths.append(path)
                    self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                    with open(path, encoding="utf-8") as stream:
                        self.assertEqual(stream.read(), prompt)
                if client in ("muse", "opencode", "agy"):
                    self.assertTrue(os.path.isdir(cwd))
                    workspaces.append(cwd)
                if client == "muse":
                    self.assertEqual(inner_argv[inner_argv.index("--workspace") + 1], cwd)
                    self.assertNotIn("--no-session-log", inner_argv)
                if client == 'codex':
                    self.assertEqual(inner_argv[inner_argv.index('--sandbox') + 1], 'read-only')
                if client == 'claude':
                    self.assertEqual(inner_argv[inner_argv.index('--permission-mode') + 1], 'plan')
                return {"ok": True, "state": "done", "answer": '{"result":"ok"}', "error": ""}

            with self.subTest(client=client), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake) as runner:
                self.assertTrue(execute_vendor_lane({"client": client}, prompt)["ok"])
                runner.assert_called_once()
            for path in paths + workspaces:
                self.assertFalse(os.path.exists(path))
        for client in ("muse", "grok", "grok-build"):
            paths = []

            def broken(argv, stdin_prompt, **kwargs):
                self.assertEqual(argv[0], sys.executable)
                self.assertIn("--", argv)
                inner_argv = argv[argv.index("--") + 1:]
                self.assertNotIn(prompt, ' '.join(inner_argv))
                paths.append(inner_argv[inner_argv.index("--prompt-file") + 1])
                raise RuntimeError("test launch failure")

            with patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=broken):
                result = execute_vendor_lane({"client": client}, prompt)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"], "test launch failure")
            self.assertEqual(len(paths), 1)
            self.assertFalse(os.path.exists(paths[0]))
        with tempfile.TemporaryDirectory() as folder:
            with patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", return_value={"ok": True, "answer": "ok"}) as runner:
                execute_vendor_lane({"client": "opencode"}, prompt, cwd=folder)
                self.assertEqual(runner.call_args.kwargs["cwd"], folder)
                self.assertNotIn(prompt, ' '.join(runner.call_args.args[0]))
                self.assertEqual(runner.call_args.args[1], prompt)
            self.assertTrue(os.path.isdir(folder))

    def test_vendor_xdg_env_without_credentials(self):
        allowed = {key: "/tmp/provider-test" for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME")}
        allowed["LOGNAME"] = "provider-test"
        denied = {key: "dummy" for key in ("VENDOR_API_KEY", "VENDOR_TOKEN", "VENDOR_SECRET", "OTHER_ENV")}
        with patch.dict(os.environ, {**allowed, **denied}, clear=True):
            env = scrubbed_env({"EXTRA_API_KEY": "dummy"})
        for key, value in allowed.items():
            self.assertEqual(env[key], value)
        for key in (*denied, "EXTRA_API_KEY"):
            self.assertNotIn(key, env)

    def test_router_integration_session_and_holds(self):
        def fake_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None):
            if "rate" in prompt:
                failure = {"kind": "rate_limited", "action": "hold_pace", "hold_ttl_s": 300, "retryable": True, "summary": "rate"}
                return {"ok": False, "state": "failed", "answer": "", "error": "rate", "session_id": "sess_rate12345", "failure": failure}
            if "bad" in prompt:
                failure = {"kind": "bad_prompt", "action": "no_hold_caller_error", "hold_ttl_s": 0, "retryable": False, "summary": "bad"}
                return {"ok": False, "state": "failed", "answer": "", "error": "bad", "session_id": "sess_bad123456", "failure": failure}
            return {"ok": True, "state": "done", "answer": "ok", "error": "", "session_id": "sess_returned1", "failure": None}
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=4)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=fake_executor, budget_cap_micros=1000000)
            try:
                status, row = store.submit_call("caller1", "hello prompt", wait_s=5.0)
                self.assertEqual(row["session_id"], "sess_returned1")
                status, row = store.submit_call("caller1", "hello again", wait_s=5.0, resume_session_id=row["session_id"])
                self.assertEqual(row["session_id"], "sess_returned1")
                status, row = store.submit_call("caller1", "bad prompt", wait_s=5.0)
                self.assertEqual(row["failure_kind"], "bad_prompt")
                self.assertFalse(store.capacity_snapshot()["lanes"][lane.key]["held"])
                status, row = store.submit_call("caller1", "rate prompt", wait_s=5.0)
                self.assertEqual(row["failure_kind"], "rate_limited")
                self.assertTrue(store.capacity_snapshot()["lanes"][lane.key]["held"])
            finally:
                store.close()

    def test_cross_caller_resume_idor_blocked(self):
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=4)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=_ok_executor("sess_owned1234"), budget_cap_micros=1000000)
            try:
                _, row = store.submit_call("caller-a", "hello", wait_s=5.0)
                sid = row["session_id"]
                self.assertEqual(sid, "sess_owned1234")
                _, resumed = store.submit_call("caller-a", "again", wait_s=5.0, resume_session_id=sid)
                self.assertEqual(resumed["session_id"], sid)
                with self.assertRaises(PermissionError):
                    store.submit_call("caller-b", "hijack", wait_s=5.0, resume_session_id=sid)
                with self.assertRaises(PermissionError):
                    store.submit_call("caller-b", "forged", wait_s=5.0, resume_session_id="sess_forged123")
            finally:
                store.close()

    def test_cross_caller_resume_http_403_and_select_validation(self):
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=4)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=_ok_executor("sess_http12345"), budget_cap_micros=1000000)
            server = create_server(store, {"tok-a": "caller-a", "tok-b": "caller-b"})
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def post(token, payload):
                    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
                    conn.request("POST", "/v1/calls", body=json.dumps(payload), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode())
                    conn.close()
                    return resp.status, data
                status, data = post("tok-a", {"prompt": "hello", "wait_s": 5.0})
                self.assertEqual(status, 200)
                sid = data["session_id"]
                status, data = post("tok-b", {"prompt": "hijack", "wait_s": 5.0, "resume_session_id": sid})
                self.assertEqual(status, 403)
                self.assertEqual(data["error"], "forbidden")
                status, data = post("tok-a", {"prompt": "x", "select": {"alias": []}})
                self.assertEqual(status, 400)
                status, data = post("tok-a", {"prompt": "x", "wait_s": 61.0})
                self.assertEqual(status, 400)
                status, data = post("tok-a", {"prompt": "x", "timeout_s": 0.5})
                self.assertEqual(status, 400)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(2)
                store.close()

    def test_option_shaped_resume_rejected(self):
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=2)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=_ok_executor("sess_owned1234"), budget_cap_micros=1000000)
            try:
                for bad in ("--continue", "--version"):
                    with self.assertRaises(ValueError):
                        store.submit_call("caller-a", "hi", resume_session_id=bad)
            finally:
                store.close()
        bad_lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", binary="codex --continue")
        with self.assertRaises(ValueError) as ctx:
            _default_executor(bad_lane, "hi", 5.0, None, resume_session_id="sess_owned1234")
        self.assertEqual(str(ctx.exception), "blind_continue_forbidden")

    def test_non_shortening_holds_and_bounded_timeouts(self):
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=2)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=_ok_executor("sess_owned1234"), budget_cap_micros=1000000)
            try:
                status, row = store.submit_call('caller-a', 'hi', timeout_s=14400.0, wait_s=5.0)
                self.assertEqual((status, row['state']), (200, 'done'))
                with self.assertRaises(ValueError):
                    store.submit_call('caller-a', 'hi', timeout_s=14401.0)
                store.set_hold(lane.key, "rate_limited", 300.0)
                first = store.db.execute("SELECT held_until FROM lane_holds WHERE lane_key=?", (lane.key,)).fetchone()[0]
                store.set_hold(lane.key, "rate_limited", 1.0)
                second = store.db.execute("SELECT held_until FROM lane_holds WHERE lane_key=?", (lane.key,)).fetchone()[0]
                self.assertGreaterEqual(second, first)
                self.assertTrue(store.capacity_snapshot()["lanes"][lane.key]["held"])
                for kwargs in ({"wait_s": -1.0}, {"wait_s": 60.1}, {"wait_s": math.inf}, {"wait_s": math.nan}, {"timeout_s": 0.5}, {"timeout_s": math.inf}, {"timeout_s": math.nan}, {"deadline_s": 0.5}, {"deadline_s": math.inf}, {"deadline_s": math.nan}):
                    with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                        store.submit_call("caller-a", "hi", **kwargs)
            finally:
                store.close()

    def test_caller_lane_allowlist_and_queue_wait(self):
        started = threading.Event()
        release = threading.Event()
        queue_entered = threading.Event()
        queue_done = threading.Event()
        seen = []

        def executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            seen.append((lane.client, prompt))
            if prompt == 'occupied':
                started.set()
                if not release.wait(10):
                    return {'ok': False, 'state': 'failed', 'answer': '', 'error': 'test_release_timeout'}
            return {'ok': True, 'state': 'done', 'answer': 'ok', 'error': ''}

        lanes = [
            LaneSpec(client=client, service=client, model='m1', family='f1', is_local=True, endpoint_url="http://127.0.0.1:11434", workers=1)
            for client in ('muse', 'codex')
        ]
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + '/db.sqlite', lanes, executor=executor,
                                caller_policies={'reader': {'allowed_clients': ['muse']}})
            try:
                with self.assertRaises(PermissionError):
                    store.submit_call('reader', 'forbidden', select={'client': 'codex'}, wait_s=1.0)
                self.assertEqual(seen, [])
                status, occupied = store.submit_call('reader', 'occupied', select={'client': 'muse'}, wait_s=0)
                self.assertEqual((status, occupied['state']), (202, 'running'))
                self.assertTrue(started.wait(2))

                def submit_waiting():
                    queue_entered.set()
                    try:
                        return store.submit_call('reader', 'queued', select={'client': 'muse'}, wait_s=5.0)
                    finally:
                        queue_done.set()

                thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                try:
                    future = thread_pool.submit(submit_waiting)
                    self.assertTrue(queue_entered.wait(2))
                    self.assertFalse(queue_done.wait(0.2), 'An occupied worker must queue a waiting call')
                    self.assertEqual(seen, [('muse', 'occupied')])
                    release.set()
                    self.assertTrue(queue_done.wait(6))
                    status, queued = future.result(timeout=6)
                    self.assertEqual((status, queued['state']), (200, 'done'))
                    self.assertNotEqual(queued['id'], occupied['id'])
                    self.assertEqual(store.get_run(occupied['id'], caller='reader')['state'], 'done')
                    self.assertEqual(seen, [('muse', 'occupied'), ('muse', 'queued')])
                finally:
                    release.set()
                    thread_pool.shutdown(wait=False, cancel_futures=True)
            finally:
                release.set()
                store.close()

    def test_settle_in_doubt_exact(self):
        def doubt(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None):
            return {"ok": False, "state": "in_doubt", "answer": "", "error": "unknown", "session_id": None, "failure": None}
        lane = LaneSpec(client="codex", service="codex", model="m1", family="f1", is_local=True, endpoint_url="http://127.0.0.1:11434", workers=2, cost_mode="metered", cost_per_call_micros=100)
        with tempfile.TemporaryDirectory() as folder:
            store = RouterStore(folder + "/db.sqlite", [lane], executor=doubt, budget_cap_micros=1000000)
            try:
                _, row = store.submit_call("caller-a", "hi", wait_s=5.0)
                settled = store.settle_in_doubt(row["id"], billed_micros=250)
                self.assertEqual(settled["cost_actual_micros"], 250)
                budget = store.capacity_snapshot()["budget"]
                self.assertEqual(budget["spent_micros"], 250)
                self.assertEqual(budget["reserved_micros"], 0)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
