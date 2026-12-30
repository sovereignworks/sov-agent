"""Tests for gateway-owned periodic recovery sweep clock and stale-write guards."""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from sov_agent_lite.cli import _resolve_sweep_interval_s
from sov_agent_lite.privacy import redact_log_text, register_process_secrets
from sov_agent_lite.resilience import (
    DEFAULT_RECOVERY_SWEEP_INTERVAL_S,
    MAX_RECOVERY_SWEEP_INTERVAL_S,
    RecoverySweeper,
    reap_expired_running,
    sweep_stale_in_doubt,
    validate_recovery_sweep_interval_s,
)
from sov_agent_lite.router import LaneSpec, RouterStore


def _lane() -> LaneSpec:
    return LaneSpec(
        client="claude", service="sub", model="opus", family="anthropic",
        workers=1, review_tier="top", allowed_roles=("review",),
    )


def _insert_run(
    conn: sqlite3.Connection, run_id: str, state: str, *,
    error: str = "", lease_until: float, updated_at: float, trace_path: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO runs (id, caller, request_hash, lane_key, family, review_tier, state, attempt_id, "
        "error, lease_until, created_at, updated_at, trace_path) "
        "VALUES (?, 'neon', ?, 'claude/sub/opus', 'anthropic', 'top', ?, ?, ?, ?, ?, ?, ?)",
        (run_id, f"h-{run_id}", state, f"a-{run_id}", error, lease_until, updated_at - 10, updated_at, trace_path),
    )


class RecoveryClockTest(unittest.TestCase):
    def test_validate_and_resolve_sweep_interval(self) -> None:
        self.assertEqual(DEFAULT_RECOVERY_SWEEP_INTERVAL_S, 60.0)
        self.assertEqual(MAX_RECOVERY_SWEEP_INTERVAL_S, 60.0)
        self.assertEqual(validate_recovery_sweep_interval_s(0.05), 0.05)
        self.assertEqual(validate_recovery_sweep_interval_s(60), 60.0)
        for bad in (0, -1, 60.01, float("nan"), float("inf"), True, False, "60"):
            with self.assertRaises(ValueError):
                validate_recovery_sweep_interval_s(bad)
        orig = os.environ.pop("SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S", None)
        try:
            self.assertEqual(_resolve_sweep_interval_s({}), 60.0)
            self.assertEqual(_resolve_sweep_interval_s({"recovery_sweep_interval_s": 12.5}), 12.5)
            os.environ["SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S"] = "5"
            self.assertEqual(_resolve_sweep_interval_s({"recovery_sweep_interval_s": 12.5}), 5.0)
            os.environ["SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S"] = "bad"
            with self.assertRaises(ValueError):
                _resolve_sweep_interval_s({})
        finally:
            if orig is None:
                os.environ.pop("SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S", None)
            else:
                os.environ["SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S"] = orig

    def test_idle_periodic_sweep_without_capacity_calls_preserves_healthy_and_avoids_duplicates(self) -> None:
        provider_calls: list[str] = []
        logs: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "ledger.sqlite")
            trace = Path(td) / "stale.jsonl"
            trace.write_text('{"event":"start"}\n', encoding="utf-8")
            store = RouterStore(
                db, [_lane()],
                executor=lambda *a, **kw: provider_calls.append("called") or {"ok": True, "state": "done", "answer": "ok"},
            )
            sweeper = RecoverySweeper(store.reap_orphans, interval_s=0.05, log_fn=logs.append, redact_fn=redact_log_text)
            try:
                now = time.time()
                with store.lock:
                    _insert_run(store._conn, "stale_id", "in_doubt", error="timeout", lease_until=now - 900, updated_at=now - 900, trace_path=str(trace))
                    _insert_run(store._conn, "fresh_id", "in_doubt", error="timeout", lease_until=now - 10, updated_at=now - 10)
                    _insert_run(store._conn, "exp_run", "running", lease_until=now - 30, updated_at=now - 90)
                    _insert_run(store._conn, "healthy", "running", lease_until=now + 600, updated_at=now)
                sweeper.start()
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    if store.get_run("stale_id")["state"] == "failed" and store.get_run("exp_run")["state"] == "in_doubt":
                        break
                    time.sleep(0.02)
                # Let extra idle ticks fire to verify zero duplicate settlements or provider work
                time.sleep(0.15)
                self.assertEqual(store.get_run("stale_id")["state"], "failed")
                self.assertEqual(store.get_run("stale_id")["error"], "timeout|settled_stale_in_doubt")
                self.assertEqual(store.get_run("exp_run")["state"], "in_doubt")
                self.assertEqual(store.get_run("exp_run")["error"], "orphan_lease_expired")
                self.assertEqual(store.get_run("fresh_id")["state"], "in_doubt")
                self.assertEqual(store.get_run("healthy")["state"], "running")
                self.assertEqual(provider_calls, [])
                self.assertGreater(store._last_sweep_at, 0.0)
                trace_events = [json.loads(ln)["event"] for ln in trace.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(trace_events, ["start", "settled_stale_in_doubt"])
                self.assertGreaterEqual(sweeper.sweeps, 2)
                self.assertEqual(sweeper.errors, 0)
                self.assertEqual(sweeper.settled_total, 2)
            finally:
                self.assertTrue(sweeper.stop(timeout_s=2.0))
                store.close()
        self.assertTrue(any("recovery_sweep_started" in ln for ln in logs))
        self.assertTrue(any("recovery_sweep_settled count=2 total=2" in ln for ln in logs))
        self.assertTrue(any("recovery_sweep_stopped" in ln for ln in logs))

    def test_guarded_updates_prevent_stale_overwrites_and_duplicate_trace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "ledger.sqlite")
            trace = Path(td) / "race.jsonl"
            trace.write_text('{"event":"start"}\n', encoding="utf-8")
            store = RouterStore(db, [_lane()])
            try:
                now = time.time()
                with store.lock:
                    _insert_run(store._conn, "r1", "running", lease_until=now - 50, updated_at=now - 60)
                    _insert_run(store._conn, "d1", "in_doubt", error="timeout", lease_until=now - 900, updated_at=now - 900, trace_path=str(trace))

                class _RacingConn:
                    def __init__(self, inner: sqlite3.Connection, racer) -> None:
                        self._inner = inner
                        self._racer = racer
                        self._fired = False

                    def execute(self, sql: str, params=()):
                        res = self._inner.execute(sql, params)
                        if not self._fired and sql.startswith("SELECT "):
                            self._fired = True
                            self._racer(self._inner)
                        return res

                raced_run = _RacingConn(
                    store._conn,
                    lambda c: c.execute("UPDATE runs SET state='done', answer='ok', updated_at=?, finished_at=? WHERE id='r1'", (now, now)),
                )
                self.assertEqual(reap_expired_running(raced_run, now=now), 0)
                self.assertEqual(store.get_run("r1")["state"], "done")

                raced_doubt = _RacingConn(
                    store._conn,
                    lambda c: c.execute("UPDATE runs SET state='cancelled', error='cancelled', updated_at=? WHERE id='d1'", (now,)),
                )
                self.assertEqual(sweep_stale_in_doubt(raced_doubt, now=now), 0)
                self.assertEqual(store.get_run("d1")["state"], "cancelled")
                trace_events = [json.loads(ln)["event"] for ln in trace.read_text(encoding="utf-8").splitlines()]
                self.assertEqual(trace_events, ["start"])
            finally:
                store.close()

    def test_transient_failure_is_redacted_and_later_sweeps_recover(self) -> None:
        secret = "tok-super-secret-recovery-987654"
        register_process_secrets(secret)
        logs: list[str] = []
        done = threading.Event()
        calls = 0

        def flaky_sweep() -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError(f"sqlite locked while using {secret}")
            done.set()
            return 1

        sweeper = RecoverySweeper(flaky_sweep, interval_s=0.05, log_fn=logs.append, redact_fn=redact_log_text)
        sweeper.start()
        try:
            self.assertTrue(done.wait(timeout=2.0))
        finally:
            self.assertTrue(sweeper.stop(timeout_s=2.0))
        self.assertEqual(sweeper.errors, 1)
        self.assertGreaterEqual(sweeper.sweeps, 1)
        joined = "\n".join(logs)
        self.assertIn("recovery_sweep_error", joined)
        self.assertNotIn(secret, joined)

    @unittest.skipUnless(shutil.which("bwrap"), "bwrap required for cli serve")
    def test_cli_serve_restart_idle_recovery_and_clean_shutdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ledger.sqlite"
            cfg = Path(td) / "lanes.json"
            tok = Path(td) / "tokens"
            cfg.write_text(json.dumps({"lanes": [{"client": "claude", "service": "sub", "model": "opus", "family": "anthropic", "workers": 1, "review_tier": "top", "allowed_roles": ["review"]}]}), encoding="utf-8")
            tok.write_text(json.dumps({"test-tok": "neon"}), encoding="utf-8")
            os.chmod(tok, 0o600)
            init_store = RouterStore(str(db), [_lane()])
            now = time.time()
            with init_store.lock:
                _insert_run(init_store._conn, "old_doubt", "in_doubt", error="timeout", lease_until=now - 900, updated_at=now - 900)
                _insert_run(init_store._conn, "crash_run", "running", lease_until=now + 600, updated_at=now)
            init_store.close()
            env = {**os.environ, "SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S": "0.05"}
            proc = subprocess.Popen(
                [sys.executable, "-m", "sov_agent_lite.cli", "serve", "--host", "127.0.0.1", "--port", "0", "--db", str(db), "--config", str(cfg), "--tokens-file", str(tok)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            try:
                conn = sqlite3.connect(str(db), timeout=5.0)
                conn.row_factory = sqlite3.Row
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    old_r = conn.execute("SELECT state FROM runs WHERE id='old_doubt'").fetchone()
                    crash_r = conn.execute("SELECT state, error FROM runs WHERE id='crash_run'").fetchone()
                    if old_r and old_r["state"] == "failed" and crash_r and crash_r["state"] == "in_doubt":
                        break
                    time.sleep(0.05)
                self.assertEqual(conn.execute("SELECT state FROM runs WHERE id='old_doubt'").fetchone()["state"], "failed")
                self.assertEqual(conn.execute("SELECT error FROM runs WHERE id='crash_run'").fetchone()["error"], "startup_orphan_reaped")
                # Now insert a stale in_doubt and a healthy running row while idle (NO HTTP status/capacity read!)
                now2 = time.time()
                _insert_run(conn, "idle_doubt", "in_doubt", error="timeout", lease_until=now2 - 900, updated_at=now2 - 900)
                _insert_run(conn, "live_ok", "running", lease_until=now2 + 600, updated_at=now2)
                conn.commit()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if conn.execute("SELECT state FROM runs WHERE id='idle_doubt'").fetchone()["state"] == "failed":
                        break
                    time.sleep(0.05)
                self.assertEqual(conn.execute("SELECT state, error FROM runs WHERE id='idle_doubt'").fetchone()["error"], "timeout|settled_stale_in_doubt")
                self.assertEqual(conn.execute("SELECT state FROM runs WHERE id='live_ok'").fetchone()["state"], "running")
                conn.close()
                proc.send_signal(signal.SIGTERM)
                _, stderr = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertIn("recovery_startup_reaped count=2", stderr)
                self.assertIn("recovery_sweep_started interval_s=0.05", stderr)
                self.assertIn("recovery_sweep_settled count=1 total=1", stderr)
                self.assertIn("recovery_sweep_stopped", stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
