"""Tests for pre-call auth freshness gate, auth-failure streak holds, and read-only expiry alarm."""

from __future__ import annotations

import base64
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite import auth_gate, resilience
from sov_agent_lite.router import LaneSpec, RouterStore


def _make_jwt(exp: float) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"exp": int(exp)}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def _load_script(path: Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write(path: Path, content: str | dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(content) if isinstance(content, dict) else content
    path.write_text(text, encoding="utf-8")
    return path


class AuthGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_codex_blocks_before_8d_auto_refresh_and_on_expired_access_jwt(self) -> None:
        # Tokens with JWT exp stay open even past 8d until exp - (max_call + 10m) = exp - 70m.
        _write(
            self.home / ".codex" / "auth.json",
            {
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": None,
                "last_refresh": _iso(self.now - 8.05 * 86400),
                "tokens": {"access_token": _make_jwt(self.now + 2 * 86400)},
            },
        )
        self.assertEqual(auth_gate.check_lane_auth_ready("codex", host_home=self.home, now=self.now), (True, "ok"))

        # Inside exp - 70m -> blocked with back_at = exp - 4m.
        _write(
            self.home / ".codex" / "auth.json",
            {
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": None,
                "last_refresh": _iso(self.now - 3600),
                "tokens": {"access_token": _make_jwt(self.now + 65 * 60)},
            },
        )
        ready, reason = auth_gate.check_lane_auth_ready("codex", host_home=self.home, now=self.now)
        self.assertFalse(ready)
        self.assertTrue(reason.startswith("codex_refresh_due:back_at="), reason)

        # No-exp fallback keeps the 7.95d stop.
        _write(
            self.home / ".codex" / "auth.json",
            {
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": None,
                "last_refresh": _iso(self.now - 7.96 * 86400),
                "tokens": {"access_token": "opaque-no-exp"},
            },
        )
        ready_fb, reason_fb = auth_gate.check_lane_auth_ready("codex", host_home=self.home, now=self.now)
        self.assertFalse(ready_fb)
        self.assertTrue(reason_fb.startswith("codex_refresh_due:back_at="), reason_fb)

        # Fresh last_refresh but expired access_token -> blocked
        _write(
            self.home / ".codex" / "auth.json",
            {
                "auth_mode": "chatgpt",
                "last_refresh": _iso(self.now - 3600),
                "tokens": {"access_token": _make_jwt(self.now - 10)},
            },
        )
        self.assertEqual(
            auth_gate.check_lane_auth_ready("codex", host_home=self.home, now=self.now),
            (False, "codex_access_expired"),
        )

    def test_grok_claude_cursor_muse_agy(self) -> None:
        _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(self.now - 60)}})
        self.assertEqual(auth_gate.check_lane_auth_ready("grok", host_home=self.home, now=self.now), (False, "grok_expired"))
        _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(self.now + 3600)}})
        self.assertEqual(auth_gate.check_lane_auth_ready("grok", host_home=self.home, now=self.now), (True, "ok"))

        _write(
            self.home / ".claude" / ".credentials.json",
            {"claudeAiOauth": {"expiresAt": int((self.now + 3600) * 1000), "refreshTokenExpiresAt": int((self.now + 86400) * 1000)}},
        )
        self.assertEqual(auth_gate.check_lane_auth_ready("claude", host_home=self.home, now=self.now), (True, "ok"))
        _write(
            self.home / ".claude" / ".credentials.json",
            {"claudeAiOauth": {"expiresAt": int((self.now - 1) * 1000)}},
        )
        self.assertEqual(auth_gate.check_lane_auth_ready("claude", host_home=self.home, now=self.now), (False, "claude_access_expired"))

        _write(
            self.home / "cursor-lane-home" / ".config" / "cursor" / "auth.json",
            {"accessToken": _make_jwt(self.now + 86400), "refreshToken": _make_jwt(self.now + 86400)},
        )
        self.assertEqual(auth_gate.check_lane_auth_ready("cursor", host_home=self.home, now=self.now), (True, "ok"))
        _write(
            self.home / "cursor-lane-home" / ".config" / "cursor" / "auth.json",
            {"accessToken": _make_jwt(self.now - 1), "refreshToken": _make_jwt(self.now + 86400)},
        )
        self.assertEqual(auth_gate.check_lane_auth_ready("cursor", host_home=self.home, now=self.now), (False, "cursor_access_expired"))

        _write(self.home / ".config" / "muse" / "auth.json", {"providers": {"meta": {}}})
        self.assertEqual(auth_gate.check_lane_auth_ready("muse", host_home=self.home, now=self.now), (True, "static_no_expiry"))

        self.assertEqual(auth_gate.check_lane_auth_ready("agy", host_home=self.home, now=self.now), (False, "auth_missing"))
        _write(self.home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token", "opaque-bytes")
        self.assertEqual(auth_gate.check_lane_auth_ready("agy", host_home=self.home, now=self.now), (True, "opaque_no_expiry"))

    def test_router_skips_expired_and_holds_after_consecutive_auth_failures(self) -> None:
        future_grok = _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(time.time() + 86400)}})
        _write(
            self.home / ".claude" / ".credentials.json",
            {"claudeAiOauth": {"expiresAt": int((time.time() + 86400) * 1000)}},
        )
        lanes = [
            LaneSpec(client="grok", service="xai-sub", model="grok-4.7"),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-sonnet-4-5"),
        ]
        attempts: list[str] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            attempts.append(lane.client)
            return {"ok": False, "state": "failed", "answer": "", "error": "Not signed in"}

        store = RouterStore(":memory:", lanes, executor=fake_exec, auth_check_home=self.home)
        try:
            # Three consecutive "Not signed in" responses hold the Grok lane even though expires_at is future.
            for _ in range(resilience.AUTH_FAILURE_STREAK_LIMIT):
                code, row = store.submit_call("caller", "hi", select={"client": "grok"}, wait_s=5.0)
                self.assertEqual(code, 200)
                self.assertEqual(row["state"], "failed")
            self.assertEqual(len(attempts), 3)

            with self.assertRaises(LookupError):
                store.submit_call("caller", "hi", select={"client": "grok"}, wait_s=5.0)
            self.assertEqual(len(attempts), 3)

            # Advancing auth file mtime (real renewal / fresh login) clears the hold automatically.
            bumped = future_grok.stat().st_mtime + 10.0
            os.utime(future_grok, (bumped, bumped))
            store.executor = lambda lane, prompt, timeout_s, on_spawn, **kw: {"ok": True, "state": "done", "answer": "ok"}
            code, row = store.submit_call("caller", "hi", select={"client": "grok"}, wait_s=5.0)
            self.assertEqual((code, row["state"]), (200, "done"))

            # Expired Grok is rejected cleanly without invoking executor.
            _write(future_grok, {"xai::acct": {"expires_at": _iso(time.time() - 60)}})
            with self.assertRaises(LookupError) as ctx:
                store.submit_call("caller", "hi", select={"client": "grok"}, wait_s=5.0)
            self.assertIn("grok_expired", str(ctx.exception))
        finally:
            store.close()

    def test_login_wide_hold_ban_lock_and_plain_text_failure(self) -> None:
        import fcntl

        from sov_agent_lite import vendor_adapters

        # Plain text must NOT be returned as a finished answer for JSON-output CLIs.
        for client in ("codex", "claude", "cursor", "grok", "agy", "muse"):
            self.assertEqual(vendor_adapters.extract_session_and_answer(client, "You are not authenticated"), (None, ""))

        # Login-wide hold: 3 auth failures on codex model A must hold codex model B on the same login.
        _write(
            self.home / ".codex" / "auth.json",
            {"last_refresh": _iso(time.time() - 3600), "tokens": {"access_token": _make_jwt(time.time() + 86400)}},
        )
        lock_dir = self.home / "locks"
        lock_dir.mkdir()
        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-model-a"),
            LaneSpec(client="codex", service="openai-sub", model="gpt-model-b"),
        ]
        store = RouterStore(
            ":memory:",
            lanes,
            executor=lambda lane, prompt, timeout_s, on_spawn, **kw: {"ok": False, "state": "failed", "answer": "", "error": "Not signed in"},
            auth_check_home=self.home,
            renew_lock_dir=lock_dir,
        )
        try:
            for _ in range(resilience.AUTH_FAILURE_STREAK_LIMIT):
                code, _ = store.submit_call("caller", "hi", select={"model": "gpt-model-a"}, wait_s=5.0)
                self.assertEqual(code, 200)
            # Second Codex model on the same login is held immediately.
            with self.assertRaises(LookupError):
                store.submit_call("caller", "hi", select={"model": "gpt-model-b"}, wait_s=5.0)
            # Shared renewal lock holds off ALL models on that login.
            codex_auth = self.home / ".codex" / "auth.json"
            bumped = codex_auth.stat().st_mtime + 10.0
            os.utime(codex_auth, (bumped, bumped))
            lock_file = lock_dir / "codex_oauth_renew.lock"
            with lock_file.open("a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(LookupError) as ctx:
                    store.submit_call("caller", "hi", select={"model": "gpt-model-b"}, wait_s=5.0)
                self.assertIn("login_renewal_in_progress", str(ctx.exception))
        finally:
            store.close()

    def test_codex_per_login_concurrency_cap_from_config(self) -> None:
        import threading

        _write(
            self.home / ".codex" / "auth.json",
            {"last_refresh": _iso(time.time() - 3600), "tokens": {"access_token": _make_jwt(time.time() + 86400)}},
        )
        entered = threading.Event()
        release = threading.Event()

        def slow_exec(lane, prompt, timeout_s, on_spawn, **kw):
            entered.set()
            release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": "ok"}

        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-model-a", workers=2),
            LaneSpec(client="codex", service="openai-sub", model="gpt-model-b", workers=2),
        ]
        store = RouterStore(":memory:", lanes, executor=slow_exec, auth_check_home=self.home, login_workers={"codex": 1})
        try:
            code, row = store.submit_call("caller", "first", select={"model": "gpt-model-a"}, wait_s=0.0)
            self.assertEqual(code, 202)
            self.assertTrue(entered.wait(timeout=2.0))
            # Even though model B has workers=2 free, configured login:codex cap=1 blocks a 2nd concurrent call.
            with self.assertRaises(auth_gate.LoginBusyError):
                store.submit_call("caller", "second", select={"model": "gpt-model-b"}, wait_s=0.0)
            release.set()
            deadline = time.time() + 3.0
            while time.time() < deadline:
                cur = store.get_run(row["id"])
                if cur and cur["state"] == "done":
                    break
                time.sleep(0.02)
            self.assertEqual(store.get_run(row["id"])["state"], "done")
        finally:
            release.set()
            store.close()

    def test_review_p1_p2_fixes_barriers_missing_ledger_ban_and_errors(self) -> None:
        import fcntl
        import sqlite3
        from unittest.mock import patch

        from sov_agent_lite import vendor_adapters

        # P1: Codex API key mode forbidden on zero-metered subscription lane.
        _write(
            self.home / ".codex" / "auth.json",
            {"OPENAI_API_KEY": "not-allowed", "last_refresh": _iso(self.now - 10), "tokens": {"access_token": _make_jwt(self.now + 86400)}},
        )
        self.assertEqual(
            auth_gate.check_lane_auth_ready("codex", host_home=self.home, now=self.now),
            (False, "codex_api_key_forbidden_on_subscription_lane"),
        )

        # P1: Missing ledger fails closed (-1).
        renew = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew", "sov_renew_p1")
        self.assertEqual(renew._active_calls_for_login("codex", self.home / "no-ledger.sqlite"), -1)

        # P1: Both interleaving orders of LOCK_SH (admission) vs LOCK_EX (renewal).
        lock_dir = self.home / "barrier"
        lock_dir.mkdir()
        lock_path = lock_dir / "codex_oauth_renew.lock"
        # Order A: renewer holds LOCK_EX -> admission fails closed without entering.
        with lock_path.open("a+", encoding="utf-8") as ex_fh:
            fcntl.flock(ex_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with auth_gate.hold_login_admission_shared("codex", lock_dir) as ok:
                self.assertFalse(ok)
        # Order B: admission holds LOCK_SH -> renewer cannot acquire LOCK_EX until released.
        with auth_gate.hold_login_admission_shared("codex", lock_dir) as ok:
            self.assertTrue(ok)
            with lock_path.open("a+", encoding="utf-8") as ex_fh, self.assertRaises(BlockingIOError):
                fcntl.flock(ex_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

        # P2: File mtime bump must NOT clear a ban/suspension hold.
        conn = sqlite3.connect(":memory:")
        try:
            resilience.ensure_resilience_tables(conn)
            resilience.record_ban_hold(conn, "login:codex", auth_mtime=100.0, now=self.now)
            self.assertFalse(resilience.clear_auth_hold_if_renewed(conn, "login:codex", 200.0))
            self.assertIn("login:codex", resilience.active_auth_holds(conn, now=self.now))
        finally:
            conn.close()

        # P2: Empty exit 0 and partial assistant output + structured error both fail closed.
        lane = LaneSpec(client="codex", service="openai-sub", model="gpt-model-a")
        with patch.object(vendor_adapters, "run_subprocess_adapter", return_value={"ok": True, "state": "done", "answer": "", "returncode": 0}):
            res_empty = vendor_adapters.execute_vendor_lane(lane, "hi", timeout_s=10.0, on_spawn=lambda *a: None)
        self.assertFalse(res_empty["ok"])
        partial = '{"type":"item.completed","item":{"type":"agent_message","text":"partial"}}\n{"type":"error","message":"auth failed"}\n'
        with patch.object(vendor_adapters, "run_subprocess_adapter", return_value={"ok": True, "state": "done", "answer": partial, "returncode": 0}):
            res_err = vendor_adapters.execute_vendor_lane(lane, "hi", timeout_s=10.0, on_spawn=lambda *a: None)
        self.assertFalse(res_err["ok"])
        self.assertIn("auth failed", res_err["error"])

        # P2: Unrelated lane backoff does not mask auth_unavailable:<reason>.
        _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(time.time() - 60)}})
        lanes = [
            LaneSpec(client="grok", service="xai-sub", model="grok-4.7"),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-sonnet-4-5"),
        ]
        store = RouterStore(":memory:", lanes, executor=lambda *a, **k: {"ok": True, "state": "done", "answer": "ok"}, auth_check_home=self.home)
        try:
            resilience.record_lane_backoff(store._conn, lanes[1].key, 600.0)
            with self.assertRaises(LookupError) as ctx:
                store.submit_call("caller", "hi", select={"client": "grok"}, wait_s=5.0)
            self.assertIn("auth_unavailable:grok_expired", str(ctx.exception))
        finally:
            store.close()

    def test_capacity_reports_auth_ready_once_per_client_and_codex_back_at(self) -> None:
        now = time.time()
        _write(self.home / ".codex" / "auth.json", {"last_refresh": _iso(now - 3600), "tokens": {"access_token": _make_jwt(now + 1800)}})
        _write(self.home / ".claude" / ".credentials.json", {"claudeAiOauth": {"expiresAt": int((now + 7200) * 1000)}})
        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra"),
            LaneSpec(client="codex", service="openai-sub", model="gpt-6.2-sol"),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-fable-5-2"),
        ]
        lock_dir = self.home / "locks"
        lock_dir.mkdir()
        store = RouterStore(":memory:", lanes, executor=lambda *a, **k: {"ok": True, "state": "done", "answer": "ok"}, auth_check_home=self.home, renew_lock_dir=lock_dir)
        try:
            seen_clients: list[str] = []
            orig_check = auth_gate.check_lane_auth_ready

            def _counting(client: str, **kw):
                seen_clients.append(client)
                return orig_check(client, **kw)

            with patch.object(auth_gate, "check_lane_auth_ready", side_effect=_counting):
                cap = store.capacity_snapshot()
            self.assertEqual(seen_clients.count("codex"), 1)
            for key in ("codex/openai-sub/gpt-6.3-astra", "codex/openai-sub/gpt-6.2-sol"):
                self.assertFalse(cap["lanes"][key]["auth_ready"])
                self.assertTrue(str(cap["lanes"][key]["auth_reason"]).startswith("codex_refresh_due:back_at="))
                self.assertIn("T", str(cap["lanes"][key]["auth_back_at"]))
            self.assertTrue(cap["lanes"]["claude/anthropic-sub/claude-fable-5-2"]["auth_ready"])

            # Renewal LOCK_EX held -> login_renew_in_progress
            lock_path = lock_dir / "codex_oauth_renew.lock"
            with lock_path.open("a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                cap_locked = store.capacity_snapshot()
            self.assertFalse(cap_locked["lanes"]["codex/openai-sub/gpt-6.3-astra"]["auth_ready"])
            self.assertEqual(cap_locked["lanes"]["codex/openai-sub/gpt-6.3-astra"]["auth_reason"], "login_renew_in_progress")
        finally:
            store.close()

    def test_codex_refusal_persists_across_two_fresh_processes_via_real_classifier(self) -> None:
        import sqlite3
        import subprocess
        import sys

        script_path = Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew"
        secret = "STANDIN_FRESH_PROC_REFRESH_TOKEN"
        auth_path = self.home / ".codex" / "auth.json"
        lock_dir = self.home / "fresh_locks"
        lock_dir.mkdir()
        ledger_path = lock_dir / "ledger.sqlite"
        conn = sqlite3.connect(ledger_path)
        conn.execute("CREATE TABLE runs (lane_key TEXT, state TEXT)")
        conn.commit()
        conn.close()

        stale_ns = datetime.fromtimestamp(time.time() - 8.1 * 86400, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.907354724Z")
        _write(auth_path, {"last_refresh": stale_ns, "tokens": {"access_token": _make_jwt(time.time() + 120), "refresh_token": secret}})
        os.chmod(auth_path, 0o600)

        counter_path = self.home / "vendor_attempts.log"
        fake_bin = self.home / "fake_codex_refuse.py"
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            f"with open({str(counter_path)!r}, 'a', encoding='utf-8') as f: f.write('attempt\\n')\n"
            "sys.stderr.write('Error: 401 Unauthorized - invalid_grant: refresh_token revoked, please log in again\\n')\n"
            "raise SystemExit(1)\n",
            encoding="utf-8",
        )
        os.chmod(fake_bin, 0o700)

        runner = (
            "import importlib.machinery, importlib.util, json\n"
            "from pathlib import Path\n"
            f"p = Path({str(script_path)!r})\n"
            "loader = importlib.machinery.SourceFileLoader('renew_fresh', str(p))\n"
            "spec = importlib.util.spec_from_loader('renew_fresh', loader)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "loader.exec_module(mod)\n"
            f"mod.LOCK_DIR = Path({str(lock_dir)!r})\n"
            f"mod.LEDGER_PATH = Path({str(ledger_path)!r})\n"
            f"mod.VENDOR_PROBES['codex']['auth_file'] = {str(auth_path)!r}\n"
            f"mod.VENDOR_PROBES['codex']['home'] = {str(self.home)!r}\n"
            f"mod.VENDOR_PROBES['codex']['argv'] = [{str(fake_bin)!r}]\n"
            "res = mod.run_locked_renew('codex', prove_once=True, probe_mode='status')\n"
            "print(json.dumps(res))\n"
        )
        p1 = subprocess.run([sys.executable, "-c", runner], capture_output=True, text=True, check=True)
        p2 = subprocess.run([sys.executable, "-c", runner], capture_output=True, text=True, check=True)
        r1 = json.loads(p1.stdout)
        r2 = json.loads(p2.stdout)
        self.assertEqual((r1["ok"], r1["renewed"], r1["reason"]), (False, False, "auth_refused"))
        self.assertEqual((r2["ok"], r2["renewed"], r2["reason"]), (False, False, "auth_refused_latched"))
        self.assertEqual(len(counter_path.read_text(encoding="utf-8").splitlines()), 1)
        self.assertNotIn(secret, p1.stdout + p2.stdout)
        latch_file = lock_dir / "codex_oauth_refused.json"
        self.assertTrue(latch_file.is_file())
        self.assertEqual(latch_file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(secret, latch_file.read_text(encoding="utf-8"))

    def test_router_split_auth_and_resilience_helpers(self) -> None:
        import sqlite3

        from sov_agent_lite import resilience

        self.assertEqual(auth_gate.normalize_login_workers(None), {"login:codex": 1})
        self.assertEqual(auth_gate.normalize_login_workers({"grok": 2, "login:claude": 3}), {"login:codex": 1, "login:grok": 2, "login:claude": 3})
        with self.assertRaises(ValueError):
            auth_gate.normalize_login_workers({"codex": True})
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE runs (lane_key TEXT, state TEXT)")
        conn.executemany("INSERT INTO runs VALUES (?, ?)", [("grok/s/m", "running"), ("grok-build/s/m", "cancelling"), ("grok/s/m", "done"), ("codex/s/m", "running")])
        self.assertEqual(auth_gate.login_scope_running_count(conn, "login:grok"), 2)
        self.assertEqual(auth_gate.login_scope_running_count(conn, "login:codex"), 1)
        resilience.ensure_resilience_tables(conn)
        resilience.record_run_outcome(conn, lane_key="codex/s/m", login_key="login:codex", state="failed", err_redacted="429 rate limit", ans_text="", auth_mtime=None, now=self.now)
        self.assertIn("codex/s/m", resilience.active_lane_backoffs(conn, now=self.now))
        conn.close()

    def test_claude_refuses_when_expiry_shorter_than_deadline_plus_margin(self) -> None:
        _write(self.home / ".claude" / ".credentials.json", {"claudeAiOauth": {"expiresAt": int((time.time() + 600) * 1000)}})
        _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(time.time() + 86400)}})
        seen: list[str] = []
        fake_exec = lambda lane, *_a, **_kw: seen.append(lane.client) or {"ok": True, "state": "done", "answer": "ok", "error": "", "session_id": None}
        st = RouterStore(":memory:", [LaneSpec("claude", "a", "m1"), LaneSpec("grok", "x", "m2")], executor=fake_exec, auth_check_home=self.home, caller_policies={"c": {"allow_extended_deadline": True, "max_deadline_s": 1800}})
        with self.assertRaisesRegex(RuntimeError, "claude_expiry_too_close"):
            st.submit_call("c", "hi", select={"client": "claude"}, deadline_s=720)
        self.assertEqual(seen, [])
        self.assertEqual(st.submit_call("c", "hi", deadline_s=720, wait_s=5)[1]["family"], "xai")
        self.assertEqual(seen, ["grok"])
        st.close()
