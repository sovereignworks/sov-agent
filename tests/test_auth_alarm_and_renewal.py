"""Tests for vendor auth alarm, renewal template, and Codex locked-window renewal."""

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



class AuthAlarmAndRenewalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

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
        self.assertIn(("grok", "expired_past_grace"), codes)
        self.assertNotIn(("codex", "refresh_due_soon"), codes)
        self.assertNotIn(("claude", "access_expiring_soon"), codes)

        # Codex without JWT exp falls back to 7.95d refresh_due_soon warning.
        _write(
            self.home / ".codex" / "auth.json",
            {
                "last_refresh": _iso(self.now - 7.0 * 86400),
                "tokens": {"access_token": "opaque-no-exp", "refresh_token": secret},
            },
        )
        fb_codes = {(f["vendor"], f["code"]) for f in alarm.inspect_vendors(self.home, now=self.now)}
        self.assertIn(("codex", "missing_access_exp"), fb_codes)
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

        orig_route = alarm._route_and_send
        with patch.object(alarm, "_route_and_send", side_effect=lambda *a, **kw: orig_route(*a, send_fn=lambda _tok, _recip, topic, body: posted.append((topic, body)), **kw)):
            # 1. Expired >30m past exp -> exit 1, critical alert, 0o600 atomic state file, no secret leaked.
            _populate(stale_ns, -1900)
            rc1 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--codex-renew-state", str(self.home / "none-codex.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual(rc1, 1)
            self.assertEqual(len(posted), 1)
            self.assertIn("access_expired_past_grace", posted[0][1])
            self.assertNotIn(secret, posted[0][1])
            self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

            # 2. Recovery (exp +2d even with old 8.1d last_refresh!) clears state signature -> exit 0, no new alert.
            _populate(stale_ns, 2 * 86400)
            rc2 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--codex-renew-state", str(self.home / "none-codex.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual((rc2, len(posted)), (0, 1))
            st = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual((st["last_signature_neon"], st["last_signature_hq"]), ("", ""))

            # 3. Subsequent failure after recovery alerts immediately without cooldown suppression.
            _populate(stale_ns, -1900)
            rc3 = alarm.main(["--home", str(self.home), "--state", str(state_path), "--ledger", str(self.home / "none.sqlite"), "--claude-renew-state", str(self.home / "none.json"), "--codex-renew-state", str(self.home / "none-codex.json"), "--lanes", str(self.home / "none.json")])
            self.assertEqual((rc3, len(posted)), (1, 2))

    def test_timer_renewers_fail_closed_on_missing_ledger_and_count_cancelling(self) -> None:
        import sqlite3

        root = Path(__file__).resolve().parent.parent / "deploy" / "auth"
        codex_mod = _load_script(root / "sov-codex-oauth-renew", "sov_codex_renew_active_test")
        claude_mod = _load_script(root / "sov-claude-oauth-renew", "sov_claude_renew_active_test")
        missing = self.home / "missing.sqlite"
        self.assertEqual(codex_mod._active_codex_runs(missing), (None, "ledger_missing"))
        self.assertEqual(claude_mod._active_claude_runs(missing), (None, "ledger_missing"))

        db = self.home / "ledger.sqlite"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE runs (lane_key TEXT, state TEXT)")
        conn.executemany(
            "INSERT INTO runs (lane_key, state) VALUES (?, ?)",
            [
                ("codex/gpt-6.3-astra", "cancelling"),
                ("codex/gpt-6.3-astra", "done"),
                ("claude/claude-opus-5-5", "cancelling"),
                ("claude/claude-opus-5-5", "failed"),
                ("cursor/composer-2.5", "running"),
            ],
        )
        conn.commit()
        conn.close()
        self.assertEqual(codex_mod._active_codex_runs(db), (1, ""))
        self.assertEqual(claude_mod._active_claude_runs(db), (1, ""))

        bad_db = self.home / "corrupt.sqlite"
        bad_db.write_text("not a sqlite database", encoding="utf-8")
        c_cnt, c_err = codex_mod._active_codex_runs(bad_db)
        a_cnt, a_err = claude_mod._active_claude_runs(bad_db)
        self.assertIsNone(c_cnt)
        self.assertTrue(c_err)
        self.assertIsNone(a_cnt)
        self.assertTrue(a_err)

