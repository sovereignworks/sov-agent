"""Tests for free-memory admission gate, startup reserves, fail-closed meminfo, and FIFO wait."""

from __future__ import annotations

import pathlib
import tempfile
import threading
import time
import unittest

from sov_agent_lite import auth_gate
from sov_agent_lite.router import LaneSpec, RouterStore


class MemoryGateTests(unittest.TestCase):
    def test_meminfo_parsing_and_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "meminfo"
            p.write_text("MemTotal: 12583364 kB\nMemAvailable: 2049024 kB\n", encoding="utf-8")
            self.assertEqual(auth_gate.read_mem_available_mb(p), 2001)
            p.write_text("MemTotal: 12583364 kB\n", encoding="utf-8")
            self.assertIsNone(auth_gate.read_mem_available_mb(p))
            self.assertIsNone(auth_gate.read_mem_available_mb(pathlib.Path(td) / "missing"))

        for bad in (0, -1, True, 2048.5, "2048"):
            with self.assertRaises(ValueError):
                auth_gate.MemoryGate(bad)  # type: ignore[arg-type]
        for bad_res in (-1, True, 1.5):
            with self.assertRaises(ValueError):
                auth_gate.MemoryGate(2048, reserve_mb=bad_res)  # type: ignore[arg-type]
        for bad_s in (-1, True, float("inf"), 301.0):
            with self.assertRaises(ValueError):
                auth_gate.MemoryGate(2048, reserve_s=bad_s)

    def test_burst_reserves_prevent_overshoot_and_fail_closed_on_unreadable_meminfo(self) -> None:
        avail = [3200]
        started: list[threading.Event] = []
        release = threading.Event()
        mu = threading.Lock()

        def exec_fn(lane, prompt, timeout_s, on_spawn, **kw):
            ev = threading.Event()
            ev.set()
            with mu:
                started.append(ev)
            release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        lanes = [LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", workers=10)]
        # 3200 MB free, need 2048 MB free, 600 MB startup reserve per call:
        # Call 1: 3200 >= 2048 -> ok (effective becomes 2600)
        # Call 2: 2600 >= 2048 -> ok (effective becomes 2000)
        # Call 3: 2000 < 2048 -> blocked with login_busy (login="memory")!
        store = RouterStore(
            ":memory:", lanes, executor=exec_fn, login_workers={"codex": 10},
            min_free_mb=2048, startup_reserve_mb=600, startup_reserve_s=30.0, mem_reader=lambda: avail[0],
        )
        try:
            store.submit_call("c", "p1", select={"client": "codex"}, wait_s=0.0)
            store.submit_call("c", "p2", select={"client": "codex"}, wait_s=0.0)
            deadline = time.time() + 2.0
            while len(started) < 2 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(started), 2)

            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store.submit_call("c", "p3", select={"client": "codex"}, queue_wait_s=0.0)
            self.assertEqual((ctx.exception.login, ctx.exception.running, ctx.exception.limit), ("memory", 2000, 2048))
            payload = ctx.exception.to_payload()
            self.assertEqual(payload["error"], "login_busy")
            self.assertIn("low memory: 2000 MB free (need 2048 MB)", str(payload["message"]))

            # Queued call waits until a worker exits and releases its reserve.
            out: list[tuple[int, dict]] = []
            qt = threading.Thread(target=lambda: out.append(store.submit_call("c", "p3_q", select={"client": "codex"}, queue_wait_s=3.0, wait_s=2.0)))
            qt.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:memory") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:memory"), 1)
            release.set()
            qt.join(timeout=5.0)
            self.assertEqual((out[0][0], out[0][1]["answer"]), (200, "ok:p3_q"))

            # Unreadable /proc/meminfo fails closed.
            avail[0] = None  # type: ignore[assignment]
            with self.assertRaises(auth_gate.LoginBusyError) as ctx_none:
                store.submit_call("c", "p_none", select={"client": "codex"}, queue_wait_s=0.0)
            self.assertEqual((ctx_none.exception.login, ctx_none.exception.running, ctx_none.exception.limit), ("memory", 0, 2048))
        finally:
            release.set()
            store.close()
