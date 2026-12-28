"""Real-boundary tests for Claude OAuth expiry margin guard and host-side renewal rules."""

from __future__ import annotations

import concurrent.futures
import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite import auth_gate
from sov_agent_lite.router import LaneSpec, RouterStore

RENEW_SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-claude-oauth-renew"

# Stand-in `claude` binary modeling the inferred vendor behavior:
# - Within the last 9 min (540s) before expiresAt (or after expiry), consumes the single-use
#   refresh token in VENDOR_STATE_FILE and rotates it.
# - When `.credentials.json` is read-only (as in bwrap --ro-bind), it cannot persist the new pair,
#   leaving the spent token on disk; the very next call refuses with `invalid_grant` / revoked.
# - When `.credentials.json` is writable (host-side renewer), it persists the rotated token cleanly.
STANDIN_CLAUDE_PY = f"""#!{sys.executable}
import json, os, sys, time
from pathlib import Path

home = Path(os.environ["HOME"])
cred_path = home / ".claude" / ".credentials.json"
vendor_path = Path(os.environ["VENDOR_STATE_FILE"])
now = time.time()
cred = json.loads(cred_path.read_text(encoding="utf-8"))
oa = cred.get("claudeAiOauth", {{}})
rt = oa.get("refreshToken", "")
exp_s = float(oa.get("expiresAt", 0)) / 1000.0
vendor = json.loads(vendor_path.read_text(encoding="utf-8"))

if not rt or rt != vendor["active_refresh"]:
    print(json.dumps({{"is_error": True, "result": "Failed to authenticate: OAuth token revoked (invalid_grant)"}}))
    sys.exit(1)

if exp_s - now <= 540.0:
    new_rt = f"rt-gen-{{vendor['gen'] + 1}}"
    new_exp_ms = int((now + 8 * 3600) * 1000)
    vendor["active_refresh"] = new_rt
    vendor["gen"] += 1
    vendor_path.write_text(json.dumps(vendor), encoding="utf-8")
    try:
        cred["claudeAiOauth"]["refreshToken"] = new_rt
        cred["claudeAiOauth"]["expiresAt"] = new_exp_ms
        cred_path.write_text(json.dumps(cred), encoding="utf-8")
    except OSError:
        # Read-only mount/file: vendor already consumed old refresh token, save failed.
        pass

print(json.dumps({{"is_error": False, "result": "OK"}}))
"""


def _load_renew():
    loader = importlib.machinery.SourceFileLoader("sov_claude_oauth_renew_test", str(RENEW_SCRIPT))
    spec = importlib.util.spec_from_loader("sov_claude_oauth_renew_test", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_cred(home: Path, *, expires_s: float | str | None, refresh_token: str = "rt-gen-1", refresh_exp_s: float | None = None) -> Path:
    cred_path = home / ".claude" / ".credentials.json"
    cred_path.parent.mkdir(parents=True, exist_ok=True)
    oa: dict[str, object] = {"accessToken": "at-standin", "refreshToken": refresh_token}
    if expires_s is not None:
        oa["expiresAt"] = int(expires_s * 1000) if isinstance(expires_s, (int, float)) else expires_s
    if refresh_exp_s is not None:
        oa["refreshTokenExpiresAt"] = int(refresh_exp_s * 1000)
    cred_path.write_text(json.dumps({"claudeAiOauth": oa}), encoding="utf-8")
    os.chmod(cred_path, 0o600)
    return cred_path


def _init_ledger(path: Path, rows: list[tuple[str, str, str]]) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, lane_key TEXT, state TEXT)")
    conn.executemany("INSERT INTO runs (id, lane_key, state) VALUES (?, ?, ?)", rows)
    conn.commit()
    conn.close()


class ClaudeOAuthGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.standin = self.root / "standin-claude"
        self.standin.write_text(STANDIN_CLAUDE_PY, encoding="utf-8")
        os.chmod(self.standin, 0o755)
        self.vendor_state = self.root / "vendor_state.json"
        self.vendor_state.write_text(json.dumps({"active_refresh": "rt-gen-1", "gen": 1}), encoding="utf-8")

    def tearDown(self) -> None:
        cred = self.home / ".claude" / ".credentials.json"
        if cred.exists():
            os.chmod(cred, 0o600)
        self._tmp.cleanup()

    def _run_standin_ro(self, cred_path: Path) -> subprocess.CompletedProcess[str]:
        os.chmod(cred_path, 0o444)
        env = {"HOME": str(self.home), "PATH": os.environ["PATH"], "VENDOR_STATE_FILE": str(self.vendor_state)}
        try:
            return subprocess.run([str(self.standin), "-p", "OK"], env=env, capture_output=True, text=True, timeout=10, check=False)
        finally:
            os.chmod(cred_path, 0o600)

    def test_standin_ro_call_in_last_9m_burns_token_and_guard_prevents_it(self) -> None:
        now = time.time()
        cred_path = _write_cred(self.home, expires_s=now + 360.0, refresh_exp_s=now + 86400.0)

        def _exec_with_standin(_lane, *_a, **_kw):
            proc = self._run_standin_ro(cred_path)
            msg = proc.stdout.strip()
            return {"ok": proc.returncode == 0, "state": "done" if proc.returncode == 0 else "failed", "answer": msg if proc.returncode == 0 else "", "error": "" if proc.returncode == 0 else msg, "session_id": None}

        lane = LaneSpec("claude", "anthropic", "claude-opus-5-5")
        policy = {"c": {"allow_extended_deadline": True, "max_deadline_s": 1800}}

        # Guarded router (default claude_expiry_margin_s=900s) refuses before invoking stand-in,
        # so the vendor single-use refresh token is NOT burned and host renewal succeeds cleanly.
        guarded = RouterStore(":memory:", [lane], executor=_exec_with_standin, auth_check_home=self.home, caller_policies=policy)
        try:
            with self.assertRaisesRegex(RuntimeError, "claude_expiry_too_close"):
                guarded.submit_call("c", "hi", select={"client": "claude"}, deadline_s=120)
            cap = guarded.capacity_snapshot()["lanes"][lane.key]
            self.assertFalse(cap["auth_ready"])
            self.assertIn("claude_expiry_too_close", str(cap["auth_reason"]))
            self.assertEqual(json.loads(self.vendor_state.read_text(encoding="utf-8"))["gen"], 1)
        finally:
            guarded.close()

        # Host-side renewer runs stand-in with writable credentials and rotates cleanly.
        renew = _load_renew()
        with (
            patch.object(renew, "CRED_FILE", cred_path),
            patch.object(renew, "CLAUDE_BIN", str(self.standin)),
            patch.object(renew, "_build_refresh_env", return_value={"HOME": str(self.home), "PATH": os.environ["PATH"], "VENDOR_STATE_FILE": str(self.vendor_state)}),
        ):
            before = renew._read_cred_meta()
            rc, _st, payload = renew._evaluate_step(
                now=now,
                meta=before,
                state={},
                force=False,
                dry_run=False,
                run_refresh=lambda: (*renew._run_claude_refresh(), renew._read_cred_meta()),
                alert_fn=lambda *_a: False,
                active_runs_fn=lambda: (0, ""),
                reachability_fn=lambda: (True, "ok"),
                proof_fn=lambda *_a: False,
            )
        self.assertEqual((rc, payload["action"], payload["result"]), (0, "renewed", "renewed"))
        self.assertTrue(payload["who"].startswith("sovworks-claude-oauth-renew:"))
        self.assertIsNotNone(payload["expires_before_utc"])
        self.assertIsNotNone(payload["expires_after_utc"])
        self.assertNotIn("rt-gen-", json.dumps(payload))
        self.assertEqual(json.loads(self.vendor_state.read_text(encoding="utf-8"))["gen"], 2)

    def test_long_job_crossing_line_refused_short_job_admitted(self) -> None:
        now = time.time()
        _write_cred(self.home, expires_s=now + 1100.0, refresh_exp_s=now + 86400.0)
        seen: list[str] = []
        st = RouterStore(
            ":memory:",
            [LaneSpec("claude", "anthropic", "claude-opus-5-5")],
            executor=lambda lane, *_a, **_kw: seen.append(lane.client) or {"ok": True, "state": "done", "answer": "ok", "error": "", "session_id": None},
            auth_check_home=self.home,
            caller_policies={"hq-director": {"allow_extended_deadline": True, "max_deadline_s": 1800}},
        )
        try:
            with self.assertRaisesRegex(RuntimeError, "claude_expiry_too_close"):
                st.submit_call("hq-director", "long", select={"client": "claude"}, deadline_s=600)
            self.assertEqual(seen, [])
            code, row = st.submit_call("hq-director", "short", select={"client": "claude"}, deadline_s=60, wait_s=5)
            self.assertEqual((code, row["state"], seen), (200, "done", ["claude"]))
        finally:
            st.close()

    def test_missing_zero_invalid_and_unreadable_expiry_fail_closed(self) -> None:
        for bad_exp in (None, "not-a-timestamp", 0.0, -5.0):
            _write_cred(self.home, expires_s=bad_exp, refresh_exp_s=time.time() + 86400.0)
            ok, reason = auth_gate.check_lane_auth_ready("claude", host_home=self.home)
            self.assertFalse(ok)
            self.assertIn(reason, ("claude_missing_expires_at", "claude_access_expired"))
        cred_path = self.home / ".claude" / ".credentials.json"
        cred_path.write_text("{corrupt-json", encoding="utf-8")
        ok, reason = auth_gate.check_lane_auth_ready("claude", host_home=self.home)
        self.assertEqual((ok, reason), (False, "auth_unreadable"))

    def test_renewer_skips_cancelling_job_and_dead_network_without_wiping(self) -> None:
        renew = _load_renew()
        now = time.time()
        cred_path = _write_cred(self.home, expires_s=now + 600.0, refresh_exp_s=now + 86400.0)
        original_bytes = cred_path.read_text(encoding="utf-8")
        ledger = self.root / "ledger.sqlite"
        _init_ledger(ledger, [("r1", "claude/anthropic-sub/claude-opus-5-5", "cancelling")])

        count, err = renew._active_claude_runs(ledger)
        self.assertEqual((count, err), (1, ""))

        called: list[str] = []
        busy_meta = {"exists": True, "mtime": 1.0, "expires_s": now + 600.0, "refresh_expires_s": now + 86400.0, "has_refresh": True}
        rc_busy, _st, payload_busy = renew._evaluate_step(
            now=now,
            meta=busy_meta,
            state={},
            force=False,
            dry_run=False,
            run_refresh=lambda: (called.append("run") or True, "ok", busy_meta),
            alert_fn=lambda *_a: False,
            active_runs_fn=lambda: renew._active_claude_runs(ledger),
            reachability_fn=lambda: (True, "ok"),
            proof_fn=lambda *_a: False,
        )
        self.assertEqual((rc_busy, payload_busy["action"], called), (0, "skip_busy", []))

        # Real TCP reachability failure against a closed loopback port.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
        sock.close()
        ok_net, net_err = renew._check_vendor_reachable("127.0.0.1", dead_port, 0.5)
        self.assertFalse(ok_net)
        self.assertTrue(net_err.startswith("network_unreachable:"))

        alerts: list[str] = []
        with patch.object(renew, "CRED_FILE", cred_path):
            rc_net, st_net, payload_net = renew._evaluate_step(
                now=now,
                meta=renew._read_cred_meta(),
                state={},
                force=False,
                dry_run=False,
                run_refresh=lambda: (called.append("run") or True, "ok", renew._read_cred_meta()),
                alert_fn=lambda status, *_a: alerts.append(status) or True,
                active_runs_fn=lambda: (0, ""),
                reachability_fn=lambda: renew._check_vendor_reachable("127.0.0.1", dead_port, 0.5),
                proof_fn=lambda *_a: False,
            )
        self.assertEqual((rc_net, payload_net["action"], st_net["last_status"], called, alerts), (0, "skip_network_unreachable", "network_unreachable", [], []))
        self.assertEqual(cred_path.read_text(encoding="utf-8"), original_bytes)

    def test_transient_and_ambiguous_errors_are_not_reauth_required(self) -> None:
        renew = _load_renew()
        now = time.time()
        meta = {"exists": True, "mtime": 1.0, "expires_s": now - 10.0, "refresh_expires_s": now + 86400.0, "has_refresh": True}
        for detail in (
            "HTTP 503 Service Unavailable",
            "HTTP 502 Bad Gateway",
            "claude_refresh_timeout",
            "OAuth session expired and could not be refreshed",
            "Not logged in; please log in again",
            "network error with invalid_grant timeout",
        ):
            alerts: list[str] = []
            rc, st, payload = renew._evaluate_step(
                now=now, meta=meta, state={}, force=False, dry_run=False,
                run_refresh=lambda d=detail: (False, d, meta),
                alert_fn=lambda status, *_a, out=alerts: out.append(status) or True,
                active_runs_fn=lambda: (0, ""),
                reachability_fn=lambda: (True, "ok"),
                proof_fn=lambda *_a: False,
            )
            self.assertEqual((rc, payload["status"], st["last_status"], alerts), (1, "refresh_failed", "refresh_failed", ["refresh_failed"]), detail)
            self.assertEqual(payload["result"], "refresh_failed")

        for detail in ("invalid_grant", "Failed to authenticate: OAuth token revoked", "refresh_token_expired"):
            alerts = []
            rc, st, payload = renew._evaluate_step(
                now=now, meta=meta, state={}, force=False, dry_run=False,
                run_refresh=lambda d=detail: (False, d, meta),
                alert_fn=lambda status, *_a, out=alerts: out.append(status) or True,
                active_runs_fn=lambda: (0, ""),
                reachability_fn=lambda: (True, "ok"),
                proof_fn=lambda *_a: False,
            )
            self.assertEqual((rc, payload["status"], st["last_status"], alerts), (1, "reauth_required", "reauth_required", ["reauth_required"]), detail)

    def test_two_callers_serialized_with_renew_lock(self) -> None:
        now = time.time()
        _write_cred(self.home, expires_s=now + 3600.0, refresh_exp_s=now + 86400.0)
        lock_dir = self.root / "locks"
        lock_dir.mkdir()
        db_path = self.root / "agent.sqlite"
        barrier = threading.Barrier(2)
        seen: list[str] = []

        def _exec(lane, *_a, **_kw):
            seen.append(lane.client)
            return {"ok": True, "state": "done", "answer": "ok", "error": "", "session_id": None}

        st = RouterStore(
            str(db_path),
            [LaneSpec("claude", "anthropic", "claude-opus-5-5", workers=2)],
            executor=_exec,
            auth_check_home=self.home,
            renew_lock_dir=lock_dir,
            caller_policies={"c1": {}, "c2": {}},
        )
        try:
            lock_path = lock_dir / "claude_oauth_renew.lock"
            with lock_path.open("a+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    def _call(caller: str) -> str:
                        barrier.wait(timeout=5)
                        try:
                            st.submit_call(caller, "hi", select={"client": "claude"}, wait_s=2)
                            return "admitted"
                        except RuntimeError as exc:
                            return str(exc)

                    results = list(pool.map(_call, ("c1", "c2")))
            self.assertEqual(seen, [])
            self.assertTrue(all("login_renewal_in_progress" in r for r in results), results)

            # Once exclusive lock is released, both callers proceed concurrently.
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                barrier = threading.Barrier(2)
                def _call_ok(caller: str) -> int:
                    barrier.wait(timeout=5)
                    return st.submit_call(caller, "hi", select={"client": "claude"}, wait_s=5)[0]

                codes = list(pool.map(_call_ok, ("c1", "c2")))
            self.assertEqual(codes, [200, 200])
            self.assertEqual(len(seen), 2)
        finally:
            st.close()

    def test_capacity_max_deadline_lifetime_reason_and_log_rate_limit(self) -> None:
        now = float(int(time.time()))
        _write_cred(self.home, expires_s=now + 3600.0, refresh_exp_s=now + 86400.0)
        cap = auth_gate.client_capacity_auth_state("claude", host_home=self.home, lock_dir=None, auth_holds={}, now=now)
        self.assertTrue(cap["auth_ready"])
        self.assertEqual(cap["auth_expires_in_s"], 3600)
        self.assertEqual(cap["auth_max_deadline_s"], 2700)

        # Deadline exceeding login lifetime gives a distinct reason (not too_close).
        ok_lt, reason_lt = auth_gate.check_lane_auth_ready("claude", host_home=self.home, now=now, call_deadline_s=8 * 3600)
        self.assertFalse(ok_lt)
        self.assertTrue(reason_lt.startswith("deadline_exceeds_login_lifetime:"), reason_lt)

        # Repeated identical refusals inside the interval emit only one log line.
        _write_cred(self.home, expires_s=now + 300.0, refresh_exp_s=now + 86400.0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            for dt in (0, 5, 10):
                auth_gate.check_lane_auth_ready("claude", host_home=self.home, now=now + dt, call_deadline_s=60)
            auth_gate.check_lane_auth_ready("claude", host_home=self.home, now=now + 70, call_deadline_s=60)
        lines = [ln for ln in buf.getvalue().splitlines() if "refusing claude call" in ln]
        self.assertEqual(len(lines), 2, lines)

        # Floor enforcement: margins below 900s (including 0) refuse to start.
        for bad in (0, 899, -1, True):
            with self.assertRaisesRegex(ValueError, "claude_expiry_margin_below_floor|invalid_claude_expiry_margin_s"):
                RouterStore(":memory:", [], claude_expiry_margin_s=bad)
        with patch.dict(os.environ, {"CLAUDE_REFRESH_MARGIN_S": "899"}), self.assertRaisesRegex(ValueError, "claude_refresh_margin_below_floor"):
            _load_renew()
