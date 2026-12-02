import concurrent.futures
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from sov_agent_lite.adapters import read_proc_start_ticks, run_subprocess_adapter
from sov_agent_lite.router import LaneSpec, RouterStore


class ReaperLeasesOrphanKillAttackTests(unittest.TestCase):
    def _tempdir(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def _make_store(self, target, executor, lease_s=30.0):
        store = RouterStore(target, [LaneSpec("codex", "openai-sub", "m1", "openai", workers=1)], executor=executor, lease_s=lease_s)
        self.addCleanup(store.close)
        return store

    def test_orphan_grandchild_killed_when_parent_exits_or_ignores_sigterm(self):
        tmp = self._tempdir()
        pid_file = tmp / "grandchild.pid"
        tmp_pid_file = tmp / "grandchild.pid.tmp"
        grandchild_lines = [
            "import os, signal, time",
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
            "with open(" + repr(str(tmp_pid_file)) + ", 'w', encoding='utf-8') as handle:",
            "    handle.write(str(os.getpid()))",
            "os.replace(" + repr(str(tmp_pid_file)) + ", " + repr(str(pid_file)) + ")",
            "time.sleep(30)",
        ]
        grandchild_code = chr(10).join(grandchild_lines)
        script_lines = [
            "import os, subprocess, sys, time",
            "gc = subprocess.Popen([sys.executable, '-c', " + repr(grandchild_code) + "])",
            "while not os.path.exists(" + repr(str(pid_file)) + "):",
            "    time.sleep(0.01)",
            "os._exit(0)",
        ]
        script = chr(10).join(script_lines)
        result = run_subprocess_adapter([sys.executable, "-c", script], "", timeout_s=2.0)
        self.assertEqual(result["state"], "in_doubt")
        gpid = int(pid_file.read_text(encoding="utf-8").strip())

        def _kill_grandchild(pid=gpid):
            subprocess.run(["kill", "-9", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

        self.addCleanup(_kill_grandchild)
        dead = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            stat_path = Path(f"/proc/{gpid}/stat")
            if not Path(f"/proc/{gpid}").exists():
                dead = True
                break
            if stat_path.exists():
                try:
                    stat_parts = stat_path.read_text(encoding="utf-8").rsplit(") ", 1)
                except (FileNotFoundError, ProcessLookupError):
                    dead = True
                    break
                state = stat_parts[-1].split(" ", 1)[0] if len(stat_parts) == 2 else ""
                if state == "Z":
                    dead = True
                    break
            time.sleep(0.05)
        self.assertTrue(dead, "grandchild " + str(gpid) + " survived orphan kill")

    def test_heartbeat_renews_lease_so_live_running_call_is_not_reaped(self):
        tmp = self._tempdir()
        db_path = str(tmp / "router.db")

        def slow_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            time.sleep(0.85)
            return {"ok": True, "state": "done", "answer": "survived", "error": ""}

        store = self._make_store(db_path, slow_executor, lease_s=0.3)
        status, row = store.submit_call("test-caller", "hello", input_tiers=["external_ok"], wait_s=0)
        call_id = row["id"]
        initial_lease = float(row["lease_until"])
        time.sleep(0.5)
        reaped = store.reap_stale_runs()
        self.assertEqual(reaped, [])
        live_row = store.get_run(call_id, caller="test-caller")
        self.assertIsNotNone(live_row)
        self.assertGreater(float(live_row["lease_until"]), initial_lease)
        final_row = live_row
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            final_row = store.get_run(call_id, caller="test-caller")
            if final_row is not None and final_row["state"] == "done":
                break
            time.sleep(0.05)
        self.assertIsNotNone(final_row)
        self.assertEqual(final_row["state"], "done")
        self.assertEqual(final_row["answer"], "survived")

    def test_reaper_reaps_and_kills_crashed_server_orphan_with_live_child_on_pg17_or_sqlite(self):
        tmp = self._tempdir()
        pg_dsn = os.environ.get("SOV_AGENT_PG_TEST_DSN")
        target = pg_dsn if pg_dsn else str(tmp / "router.db")

        def dummy_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            return {"ok": True, "state": "done", "answer": "unused", "error": ""}

        store = self._make_store(target, dummy_executor, lease_s=0.3)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)

        def _kill_proc(p=proc):
            subprocess.run(["kill", "-s", "KILL", "--", f"-{p.pid}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            p.wait()

        self.addCleanup(_kill_proc)
        call_id = uuid.uuid4().hex
        attempt_id = uuid.uuid4().hex
        now = time.time()
        ticks = read_proc_start_ticks(proc.pid)
        with store._transaction() as cur:
            store.backend.execute(cur, "INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, state, attempt_id, lease_until, cost_micros, cost_reserved_micros, cost_actual_micros, answer, error, privacy_tier, created_at, updated_at, child_pid, child_pgid, child_start_ticks) VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?)", (call_id, "test-caller", "orphan-" + call_id, "0" * 64, "codex", attempt_id, now - 10.0, 0, 0, 0, "standard", now, now, proc.pid, proc.pid, ticks))

        def _delete_run(s=store, cid=call_id):
            with s._transaction() as cur:
                s.backend.execute(cur, "DELETE FROM runs WHERE id=?", (cid,))

        self.addCleanup(_delete_run)
        reaped = store.reap_stale_runs()
        self.assertIn(call_id, reaped)
        row = store.get_run(call_id, caller="test-caller")
        self.assertIsNotNone(row)
        self.assertEqual(row["state"], "in_doubt")
        self.assertEqual(row["error"], "lease_expired")
        dead = False
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            stat_path = Path(f"/proc/{proc.pid}/stat")
            if not Path(f"/proc/{proc.pid}").exists():
                dead = True
                break
            if stat_path.exists():
                stat_parts = stat_path.read_text(encoding="utf-8").rsplit(") ", 1)
                state = stat_parts[-1].split(" ", 1)[0] if len(stat_parts) == 2 else ""
                if state == "Z":
                    dead = True
                    break
            time.sleep(0.05)
        self.assertTrue(dead, "crashed-server orphan child " + str(proc.pid) + " survived reaper")

    def test_sqlite_reaper_acquires_store_lock_under_concurrent_transactions(self):
        tmp = self._tempdir()
        db_path = str(tmp / "router.db")

        def dummy_executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            return {"ok": True, "state": "done", "answer": "unused", "error": ""}

        store = self._make_store(db_path, dummy_executor, lease_s=30.0)
        for cycle in range(20):
            entered = threading.Event()
            stamps = {}

            def hold_tx(entered_event=entered, stamp_dict=stamps, s=store):
                with s._transaction() as cur:
                    s.backend.execute(cur, "SELECT 1", ())
                    stamp_dict["tx_enter"] = time.monotonic()
                    entered_event.set()
                    time.sleep(0.15)
                    stamp_dict["tx_exit"] = time.monotonic()

            def run_reap(entered_event=entered, stamp_dict=stamps, s=store):
                entered_event.wait(2.0)
                result = s.reap_stale_runs()
                stamp_dict["reap_done"] = time.monotonic()
                return result

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                tx_future = pool.submit(hold_tx)
                reap_future = pool.submit(run_reap)
                tx_future.result(timeout=5.0)
                try:
                    reap_future.result(timeout=5.0)
                except sqlite3.OperationalError as exc:
                    raise AssertionError("reap_stale_runs raised OperationalError: " + str(exc)) from exc
            self.assertIn("tx_exit", stamps)
            self.assertIn("reap_done", stamps)
            self.assertGreaterEqual(stamps["reap_done"], stamps["tx_exit"], "cycle " + str(cycle) + ": reap completed while transaction held store.lock")


if __name__ == "__main__":
    unittest.main()
