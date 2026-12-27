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

    def test_alarm_flags_expired_and_due_soon_without_leaking_secrets(self) -> None:
        secret = "SUPER_SECRET_TOKEN_VALUE_123456"
        _write(
            self.home / ".codex" / "auth.json",
            {
                "last_refresh": _iso(self.now - 7.0 * 86400),
                "tokens": {"access_token": _make_jwt(self.now + 3 * 86400), "refresh_token": secret},
            },
        )
        _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(self.now - 3600), "refresh_token": secret}})
        _write(
            self.home / ".claude" / ".credentials.json",
            {"claudeAiOauth": {"expiresAt": int((self.now + 30 * 60) * 1000), "accessToken": secret}},
        )
        _write(
            self.home / "cursor-lane-home" / ".config" / "cursor" / "auth.json",
            {"accessToken": _make_jwt(self.now + 60 * 86400), "refreshToken": _make_jwt(self.now + 60 * 86400)},
        )
        _write(self.home / ".config" / "muse" / "auth.json", {"providers": {"meta": {"api_key": secret}}})
        _write(self.home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token", secret)

        alarm = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-auth-alarm", "sov_alarm")
        findings = alarm.inspect_vendors(self.home, now=self.now)
        serialized = json.dumps(findings)
        self.assertNotIn(secret, serialized)
        codes = {(f["vendor"], f["code"]) for f in findings}
        self.assertIn(("grok", "expired"), codes)
        self.assertNotIn(("codex", "refresh_due_soon"), codes)
        self.assertIn(("claude", "access_expiring_soon"), codes)

        # Codex without JWT exp falls back to 7.95d refresh_due_soon warning.
        _write(
            self.home / ".codex" / "auth.json",
            {
                "last_refresh": _iso(self.now - 7.0 * 86400),
                "tokens": {"access_token": "opaque-no-exp", "refresh_token": secret},
            },
        )
        fb_codes = {(f["vendor"], f["code"]) for f in alarm.inspect_vendors(self.home, now=self.now)}
        self.assertIn(("codex", "refresh_due_soon"), fb_codes)
        _write(
            self.home / ".codex" / "auth.json",
            {
                "last_refresh": _iso(self.now - 8.1 * 86400),
                "tokens": {"access_token": _make_jwt(self.now + 2 * 86400), "refresh_token": secret},
            },
        )

        # Healthy 6h Claude token does not false-alarm, and paused Grok lanes in lanes.json are skipped.
        _write(
            self.home / ".claude" / ".credentials.json",
            {"claudeAiOauth": {"expiresAt": int((self.now + 6 * 3600) * 1000), "accessToken": secret}},
        )
        lanes_file = self.home / "lanes.json"
        _write(lanes_file, {"lanes": [{"client": "codex", "enabled": True}, {"client": "claude", "enabled": True}, {"client": "grok", "enabled": False}]})
        filtered = alarm.inspect_vendors(self.home, now=self.now, lanes_path=lanes_file)
        filtered_codes = {(f["vendor"], f["code"]) for f in filtered}
        self.assertEqual(filtered_codes, set())

    def test_renew_template_fails_closed_for_unverified_probes(self) -> None:
        renew = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew", "sov_renew")
        for vendor in ("codex", "cursor", "grok", "agy"):
            res = renew.run_locked_renew(vendor)
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "probe_not_enabled_pending_verification")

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

    def test_codex_renewal_verification_cases(self) -> None:
        renew = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew", "sov_renew_verify")
        auth_path = self.home / ".codex" / "auth.json"
        before = self.now - 8.1 * 86400
        # Rollback (older last_refresh) -> rejected
        _write(auth_path, {"last_refresh": _iso(before - 86400), "tokens": {"access_token": _make_jwt(self.now + 86400)}})
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (False, "last_refresh_did_not_advance"))
        # Unchanged -> rejected
        _write(auth_path, {"last_refresh": _iso(before), "tokens": {"access_token": _make_jwt(self.now + 86400)}})
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (False, "last_refresh_did_not_advance"))
        # Invalid timestamp -> rejected
        _write(auth_path, {"last_refresh": "not-a-date", "tokens": {"access_token": _make_jwt(self.now + 86400)}})
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (False, "missing_or_invalid_last_refresh"))
        # Advanced but still expired access_token -> rejected
        _write(auth_path, {"last_refresh": _iso(self.now - 60), "tokens": {"access_token": _make_jwt(self.now - 10)}})
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (False, "access_token_expired"))
        # Advanced and usable with mode 0o600 -> accepted
        _write(auth_path, {"last_refresh": _iso(self.now - 60), "tokens": {"access_token": _make_jwt(self.now + 86400)}})
        os.chmod(auth_path, 0o644)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (False, "auth_mode_unexpected"))
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, now=self.now), (True, "ok"))

        # exp-driven mode: last_refresh moving alone does NOT pass when before_exp_ts is set.
        old_exp = self.now + 120
        _write(auth_path, {"last_refresh": _iso(self.now), "tokens": {"access_token": _make_jwt(old_exp)}})
        os.chmod(auth_path, 0o600)
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, before_exp_ts=old_exp, now=self.now), (False, "access_token_expired"))
        _write(auth_path, {"last_refresh": _iso(self.now), "tokens": {"access_token": _make_jwt(self.now + 3600)}})
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, before_exp_ts=self.now + 3600, now=self.now), (False, "access_exp_did_not_advance"))
        _write(auth_path, {"last_refresh": _iso(self.now), "tokens": {"access_token": _make_jwt(self.now + 7200)}})
        self.assertEqual(renew._verify_codex_renewed(before, auth_path, before_exp_ts=self.now + 3600, now=self.now), (True, "ok"))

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

    def test_codex_locked_renew_window_drain_contention_timeout_and_success(self) -> None:
        renew = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew", "sov_renew_e2e")
        auth_path = self.home / ".codex" / "auth.json"
        lock_dir = self.home / "renew_locks"
        lock_dir.mkdir()
        called: list[list[str]] = []

        with patch.object(renew, "LOCK_DIR", lock_dir), patch.dict(
            renew.VENDOR_PROBES["codex"], {"auth_file": str(auth_path), "home": str(self.home), "argv": ["/bin/true"]}, clear=False
        ):
            # 1. Healthy (exp > now + 70m, even if last_refresh > 8d) -> skip_healthy, 0 probe calls.
            _write(auth_path, {"last_refresh": _iso(self.now - 8.1 * 86400), "tokens": {"access_token": _make_jwt(self.now + 86400), "refresh_token": "standin-refresh"}})
            os.chmod(auth_path, 0o600)
            r1 = renew.run_locked_renew("codex", active_count_fn=lambda _v: 0, now=self.now, allow_disabled_for_test=True, run_cmd_fn=lambda a, e, c: (called.append(a) or 0, "ok"))
            self.assertEqual((r1["ok"], r1["action"], called), (True, "skip_healthy", []))

            # 2. Drain window (exp - 70m .. exp - 4m) -> waiting_for_renew_window, 0 probe calls.
            _write(auth_path, {"last_refresh": _iso(self.now - 8.1 * 86400), "tokens": {"access_token": _make_jwt(self.now + 1800), "refresh_token": "standin-refresh"}})
            os.chmod(auth_path, 0o600)
            r2 = renew.run_locked_renew("codex", active_count_fn=lambda _v: 0, now=self.now, allow_disabled_for_test=True, run_cmd_fn=lambda a, e, c: (called.append(a) or 0, "ok"))
            self.assertEqual((r2["ok"], r2["action"], called), (True, "waiting_for_renew_window", []))
            self.assertIn("T", str(r2["ready_at_utc"]))

            # 3. Due (now >= exp - 4m) but active Codex call never drains -> login_workers_active.
            _write(auth_path, {"last_refresh": _iso(self.now - 8.1 * 86400), "tokens": {"access_token": _make_jwt(self.now + 120), "refresh_token": "standin-refresh"}})
            os.chmod(auth_path, 0o600)
            r3 = renew.run_locked_renew("codex", drain_timeout_s=0.02, poll_interval_s=0.01, active_count_fn=lambda _v: 1, now=self.now, allow_disabled_for_test=True)
            self.assertEqual((r3["ok"], r3["reason"]), (False, "login_workers_active"))

            # 4. Due + LOCK_EX contention -> already_running.
            with (lock_dir / "codex_oauth_renew.lock").open("a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                r4 = renew.run_locked_renew("codex", active_count_fn=lambda _v: 0, now=self.now, allow_disabled_for_test=True)
            self.assertEqual((r4["ok"], r4["reason"]), (True, "already_running"))

            # 5. Due + timeout -> probe_timeout (fail closed).
            r5 = renew.run_locked_renew("codex", active_count_fn=lambda _v: 0, now=self.now, allow_disabled_for_test=True, run_cmd_fn=lambda a, e, c: (-1, "probe_timeout"))
            self.assertEqual((r5["ok"], r5["reason"]), (False, "probe_timeout"))

            # 6. Due + successful host-side refresh advancing last_refresh -> ok=True, renewed=True.
            def _fake_refresh(argv, env, cwd):
                self.assertNotIn("OPENAI_API_KEY", env)
                self.assertEqual(env["HOME"], str(self.home))
                self.assertEqual(env["CODEX_HOME"], str(self.home / ".codex"))
                _write(auth_path, {"last_refresh": _iso(self.now), "tokens": {"access_token": _make_jwt(self.now + 86400)}})
                os.chmod(auth_path, 0o600)
                return 0, "ok"

            r6 = renew.run_locked_renew("codex", active_count_fn=lambda _v: 0, now=self.now, allow_disabled_for_test=True, run_cmd_fn=_fake_refresh)
            self.assertEqual((r6["ok"], r6["renewed"], r6["reason"]), (True, True, "ok"))
            self.assertEqual(r6["auth_mode"], "0o600")

    def test_codex_prove_once_env_pinning_refusal_and_nanoseconds(self) -> None:
        renew = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-oauth-renew", "sov_renew_proof")
        auth_path = self.home / ".codex" / "auth.json"
        lock_dir = self.home / "proof_locks"
        lock_dir.mkdir()
        secret = "SUPER_SECRET_REFRESH_TOKEN_999"

        # 1. prove_once is rejected for non-codex vendors.
        for vendor in ("cursor", "grok", "agy"):
            res = renew.run_locked_renew(vendor, prove_once=True)
            self.assertEqual((res["ok"], res["reason"]), (False, "prove_once_unsupported"))

        # 2. _sanitized_env uses strict allowlist and pins CODEX_HOME even when caller env is poisoned.
        with patch.dict(
            os.environ,
            {
                "CODEX_HOME": "/tmp/evil-codex-home",
                "OPENAI_API_KEY": "sk-evil",
                "OPENAI_BASE_URL": "https://evil.invalid",
                "CODEX_API_KEY": "evil",
                "HTTP_PROXY": "http://evil.invalid:8080",
                "UNRELATED_CALLER_VAR": "leak",
            },
            clear=False,
        ):
            env = renew._sanitized_env("/home/sovagent", vendor="codex")
        self.assertEqual(env["HOME"], "/home/sovagent")
        self.assertEqual(env["CODEX_HOME"], "/home/sovagent/.codex")
        for forbidden in ("OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY", "HTTP_PROXY", "UNRELATED_CALLER_VAR"):
            self.assertNotIn(forbidden, env)

        # 3. prove_once enforces lock, drain, and window gate, then succeeds once with 9-digit ns timestamp.
        stale_ns = datetime.fromtimestamp(self.now - 8.1 * 86400, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.907354724Z")
        fresh_ns = datetime.fromtimestamp(self.now, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        with patch.object(renew, "LOCK_DIR", lock_dir), patch.dict(
            renew.VENDOR_PROBES["codex"], {"auth_file": str(auth_path), "home": str(self.home)}, clear=False
        ):
            # Healthy window -> still skipped even with prove_once=True.
            _write(auth_path, {"last_refresh": fresh_ns, "tokens": {"access_token": _make_jwt(self.now + 86400), "refresh_token": secret}})
            os.chmod(auth_path, 0o600)
            r_healthy = renew.run_locked_renew("codex", prove_once=True, active_count_fn=lambda _v: 0, now=self.now)
            self.assertEqual((r_healthy["ok"], r_healthy["action"]), (True, "skip_healthy"))

            # Stale exp (exp - now <= 4m) + active call -> login_workers_active.
            _write(auth_path, {"last_refresh": stale_ns, "tokens": {"access_token": _make_jwt(self.now + 120), "refresh_token": secret}})
            os.chmod(auth_path, 0o600)
            r_active = renew.run_locked_renew("codex", prove_once=True, drain_timeout_s=0.01, poll_interval_s=0.01, active_count_fn=lambda _v: 2, now=self.now)
            self.assertEqual((r_active["ok"], r_active["reason"]), (False, "login_workers_active"))

            # Stale + refusal -> stops cleanly with auth_refused in exactly 1 attempt, latches on disk across
            # separate runs/restarts (2nd run makes 0 vendor calls), and clears only when auth.json changes.
            calls: list[list[str]] = []

            def _refused(argv, env, cwd):
                calls.append(argv)
                self.assertEqual(env["CODEX_HOME"], str(self.home / ".codex"))
                self.assertNotIn("OPENAI_API_KEY", env)
                return 1, "auth_refused"

            r_ref1 = renew.run_locked_renew("codex", prove_once=True, probe_mode="exec", active_count_fn=lambda _v: 0, now=self.now, run_cmd_fn=_refused)
            self.assertEqual((r_ref1["ok"], r_ref1["renewed"], r_ref1["reason"], len(calls)), (False, False, "auth_refused", 1))
            self.assertEqual(calls[0], list(renew.CODEX_EXEC_PROBE_ARGV))
            self.assertNotIn(secret, json.dumps(r_ref1))
            latch_file = lock_dir / "codex_oauth_refused.json"
            self.assertTrue(latch_file.is_file())
            self.assertEqual(latch_file.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(secret, latch_file.read_text(encoding="utf-8"))

            # Separate second run (fresh timer tick / after restart) with unchanged auth.json -> 0 vendor calls!
            r_ref2 = renew.run_locked_renew("codex", prove_once=True, probe_mode="exec", active_count_fn=lambda _v: 0, now=self.now + 1200, run_cmd_fn=_refused)
            self.assertEqual((r_ref2["ok"], r_ref2["renewed"], r_ref2["reason"], len(calls)), (False, False, "auth_refused_latched", 1))

            # Separate run after auth.json bytes change (human re-signed in) -> latch clears automatically and succeeds.
            _write(auth_path, {"last_refresh": stale_ns, "tokens": {"access_token": _make_jwt(self.now + 120), "refresh_token": secret + "-new"}})
            os.chmod(auth_path, 0o600)

            def _ok_exec(argv, env, cwd):
                _write(auth_path, {"last_refresh": fresh_ns, "tokens": {"access_token": _make_jwt(self.now + 86400), "refresh_token": secret + "-renewed"}})
                os.chmod(auth_path, 0o600)
                return 0, "ok"

            r_ok = renew.run_locked_renew("codex", prove_once=True, probe_mode="exec", active_count_fn=lambda _v: 0, now=self.now, run_cmd_fn=_ok_exec)
            self.assertEqual((r_ok["ok"], r_ok["renewed"], r_ok["reason"]), (True, True, "ok"))
            self.assertFalse(latch_file.exists())
            self.assertEqual((r_ok["before_last_refresh"], r_ok["after_last_refresh"], r_ok["auth_mode"]), (stale_ns, fresh_ns, "0o600"))
            self.assertNotIn(secret, json.dumps(r_ok))

            # 4. Pre-probe order of checks: due login with OPENAI_API_KEY or unverified tokens/mode makes ZERO vendor calls.
            pre_calls: list[list[str]] = []

            def _should_not_run(argv, env, cwd):
                pre_calls.append(argv)
                return 0, "ok"

            _write(auth_path, {"OPENAI_API_KEY": "sk-dummy-forbidden", "last_refresh": stale_ns, "tokens": {"access_token": _make_jwt(self.now + 86400), "refresh_token": secret}})
            os.chmod(auth_path, 0o600)
            r_apikey = renew.run_locked_renew("codex", prove_once=True, probe_mode="exec", active_count_fn=lambda _v: 0, now=self.now, run_cmd_fn=_should_not_run)
            self.assertEqual((r_apikey["ok"], r_apikey["renewed"], r_apikey["reason"], len(pre_calls)), (False, False, "api_key_forbidden", 0))

            _write(auth_path, {"last_refresh": stale_ns, "tokens": {"access_token": _make_jwt(self.now + 86400)}})
            os.chmod(auth_path, 0o600)
            r_unverified = renew.run_locked_renew("codex", prove_once=True, probe_mode="exec", active_count_fn=lambda _v: 0, now=self.now, run_cmd_fn=_should_not_run)
            self.assertEqual((r_unverified["ok"], r_unverified["renewed"], r_unverified["reason"], len(pre_calls)), (False, False, "missing_subscription_tokens", 0))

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

    def test_alarm_standin_failure_atomic_state_and_recovery_reset(self) -> None:
        alarm = _load_script(Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-vendor-auth-alarm", "sov_alarm_standin")
        secret = "SUPER_SECRET_ALARM_TEST_TOKEN"
        stale_ns = datetime.fromtimestamp(time.time() - 8.1 * 86400, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.907354724Z")
        state_path = self.home / "alarm_state.json"
        posted: list[tuple[str, str]] = []

        def _populate(codex_lr: str, codex_exp_offset_s: float) -> None:
            _write(self.home / ".codex" / "auth.json", {"last_refresh": codex_lr, "tokens": {"access_token": _make_jwt(time.time() + codex_exp_offset_s), "refresh_token": secret}})
            _write(self.home / ".grok" / "auth.json", {"xai::acct": {"expires_at": _iso(time.time() + 2 * 86400)}})
            _write(self.home / ".claude" / ".credentials.json", {"claudeAiOauth": {"expiresAt": int((time.time() + 2 * 86400) * 1000)}})
            _write(self.home / "cursor-lane-home" / ".config" / "cursor" / "auth.json", {"accessToken": _make_jwt(time.time() + 60 * 86400), "refreshToken": _make_jwt(time.time() + 60 * 86400)})
            _write(self.home / ".config" / "muse" / "auth.json", {"providers": {"meta": {}}})
            _write(self.home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token", "opaque")

        with patch.object(alarm, "_post_hq", side_effect=lambda _tok, topic, body: posted.append((topic, body))):
            # 1. Expired >30m past exp -> exit 1, critical alert, 0o600 atomic state file, no secret leaked.
            _populate(stale_ns, -1900)
            rc1 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual(rc1, 1)
            self.assertEqual(len(posted), 1)
            self.assertIn("access_expired_past_grace", posted[0][1])
            self.assertNotIn(secret, posted[0][1])
            self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

            # 2. Recovery (exp +2d even with old 8.1d last_refresh!) clears state signature -> exit 0, no new alert.
            _populate(stale_ns, 2 * 86400)
            rc2 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual((rc2, len(posted)), (0, 1))
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["last_signature"], "")

            # 3. Subsequent failure after recovery alerts immediately without cooldown suppression.
            _populate(stale_ns, -1900)
            rc3 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual((rc3, len(posted)), (1, 2))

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
