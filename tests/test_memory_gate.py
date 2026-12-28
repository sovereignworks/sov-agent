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

        # Exact boundary with default 512 MB reserve and 2048 MB floor:
        # 2559 MB denies (need 2560); 2560 MB admits and leaves 2048 MB after charging incoming reserve.
        gate = auth_gate.MemoryGate(2048, reserve_mb=512, reserve_s=15.0, mem_reader=lambda: 2559)
        self.assertEqual(gate.check(100.0), (False, 2559, 2560))
        gate_ok = auth_gate.MemoryGate(2048, reserve_mb=512, reserve_s=15.0, mem_reader=lambda: 2560)
        self.assertEqual(gate_ok.check(100.0), (True, 2560, 2560))
        gate_ok.reserve("c1", 100.0)
        self.assertEqual(gate_ok.check(101.0), (False, 2048, 2560))
        # Expiry restores eligibility.
        self.assertEqual(gate_ok.check(115.0), (True, 2560, 2560))
        # Disabled reserve (reserve_s=0 or reserve_mb=0) charges 0 incoming.
        gate_dis = auth_gate.MemoryGate(2048, reserve_mb=512, reserve_s=0.0, mem_reader=lambda: 2048)
        self.assertEqual(gate_dis.check(100.0), (True, 2048, 2048))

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
        # 3200 MB free, floor 2048 MB, incoming reserve 600 MB -> need 2648 MB to admit:
        # Call 1: 3200 >= 2648 -> ok (effective becomes 2600, protecting >=2048)
        # Call 2: 2600 < 2648 -> blocked with login_busy (login="memory")!
        store = RouterStore(
            ":memory:", lanes, executor=exec_fn, login_workers={"codex": 10},
            min_free_mb=2048, startup_reserve_mb=600, startup_reserve_s=30.0, mem_reader=lambda: avail[0],
        )
        try:
            store.submit_call("c", "p1", select={"client": "codex"}, wait_s=0.0)
            deadline = time.time() + 2.0
            while len(started) < 1 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(started), 1)

            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store.submit_call("c", "p2", select={"client": "codex"}, queue_wait_s=0.0)
            self.assertEqual((ctx.exception.login, ctx.exception.running, ctx.exception.limit), ("memory", 2600, 2648))
            payload = ctx.exception.to_payload()
            self.assertEqual(payload["error"], "login_busy")
            self.assertIn("low memory: 2600 MB free (need 2648 MB)", str(payload["message"]))

            # Queued call waits until worker exits and releases its reserve.
            out: list[tuple[int, dict]] = []
            qt = threading.Thread(target=lambda: out.append(store.submit_call("c", "p2_q", select={"client": "codex"}, queue_wait_s=3.0, wait_s=2.0)))
            qt.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:memory") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:memory"), 1)
            release.set()
            qt.join(timeout=5.0)
            self.assertEqual((out[0][0], out[0][1]["answer"]), (200, "ok:p2_q"))

            # Unreadable /proc/meminfo fails closed.
            avail[0] = None  # type: ignore[assignment]
            with self.assertRaises(auth_gate.LoginBusyError) as ctx_none:
                store.submit_call("c", "p_none", select={"client": "codex"}, queue_wait_s=0.0)
            self.assertEqual((ctx_none.exception.login, ctx_none.exception.running, ctx_none.exception.limit), ("memory", 0, 2648))
        finally:
            release.set()
            store.close()

    def test_queued_login_waiter_requeues_onto_memory_and_rechecks_periodically(self) -> None:
        avail = [3000]
        started = threading.Event()
        release = threading.Event()

        def exec_fn(lane, prompt, timeout_s, on_spawn, **kw):
            if prompt == "blocker":
                started.set()
                release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        lanes = [LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", workers=2)]
        store = RouterStore(
            ":memory:", lanes, executor=exec_fn, login_workers={"codex": 1},
            min_free_mb=2048, startup_reserve_mb=0, startup_reserve_s=0.0, mem_reader=lambda: avail[0],
        )
        try:
            store.submit_call("c", "blocker", select={"client": "codex"}, wait_s=0.0)
            self.assertTrue(started.wait(timeout=2.0))

            out: list[tuple[int, dict]] = []
            errs: list[BaseException] = []

            def waiter() -> None:
                try:
                    out.append(store.submit_call("c", "queued", select={"client": "codex"}, queue_wait_s=2.5, wait_s=2.5))
                except auth_gate.LoginBusyError as exc:
                    errs.append(exc)

            qt = threading.Thread(target=waiter)
            qt.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:codex"), 1)

            # Drop memory before releasing the login worker so the waiter hits memory pressure on wakeup.
            avail[0] = 1000
            release.set()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:memory") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:memory"), 1)
            self.assertEqual(store._login_queue.waiting("login:codex"), 0)

            # Restore memory without notifying _slot_cond; periodic 1.0s memory recheck must admit before 2.5s deadline.
            time.sleep(0.15)
            avail[0] = 3000
            qt.join(timeout=4.0)
            self.assertFalse(errs, f"unexpected error: {errs}")
            self.assertEqual(len(out), 1)
            self.assertEqual((out[0][0], out[0][1]["answer"]), (200, "ok:queued"))
        finally:
            release.set()
            store.close()
