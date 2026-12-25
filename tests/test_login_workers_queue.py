"""Tests for config-driven login_workers, FIFO per-login wait queue, login_busy, and cancel drain."""

from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.error
import urllib.request

from sov_agent_lite import auth_gate
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


def _codex_lanes(*models: str, workers: int = 2) -> list[LaneSpec]:
    return [LaneSpec(client="codex", service="openai-sub", model=m, workers=workers) for m in models]


class LoginWorkersAndQueueTests(unittest.TestCase):
    def test_config_login_workers_preserves_codex_default_one_and_supports_2_or_3(self) -> None:
        self.assertEqual(auth_gate.normalize_login_workers(None), {"login:codex": 1})
        self.assertEqual(auth_gate.normalize_login_workers({"codex": 2}), {"login:codex": 2})
        self.assertEqual(auth_gate.normalize_login_workers({"codex": 3}), {"login:codex": 3})
        for bad in (0, -1, True, 2.5, "2"):
            with self.assertRaises(ValueError):
                auth_gate.normalize_login_workers({"codex": bad})  # type: ignore[dict-item]
        for bad_cfg in ("codex=2", 2, ["codex"], {"": 2}):
            with self.assertRaises(ValueError):
                auth_gate.normalize_login_workers(bad_cfg)  # type: ignore[arg-type]

        entered: list[threading.Event] = []
        release = threading.Event()
        mu = threading.Lock()

        def slow_exec(lane, prompt, timeout_s, on_spawn, **kw):
            ev = threading.Event()
            ev.set()
            with mu:
                entered.append(ev)
            release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": lane.model}

        # With login_workers={"codex": 2}: 2 calls run across distinct models, 3rd gets login_busy.
        lanes = _codex_lanes("gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-luna", workers=2)
        store2 = RouterStore(":memory:", lanes, executor=slow_exec, login_workers={"codex": 2})
        try:
            store2.submit_call("c", "p1", select={"model": "gpt-6.3-astra"}, wait_s=0.0)
            store2.submit_call("c", "p2", select={"model": "gpt-6.2-sol"}, wait_s=0.0)
            deadline = time.time() + 2.0
            while len(entered) < 2 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(entered), 2)
            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store2.submit_call("c", "p3", select={"model": "gpt-6-luna"}, wait_s=0.0)
            self.assertEqual((ctx.exception.login, ctx.exception.running, ctx.exception.limit, ctx.exception.waiting), ("codex", 2, 2, 0))
        finally:
            release.set()
            store2.close()

        # Flipping config to 3 allows all 3 simultaneously across the 3 models with zero code changes.
        entered.clear()
        release.clear()
        store3 = RouterStore(":memory:", lanes, executor=slow_exec, login_workers={"codex": 3})
        try:
            for i, model in enumerate(("gpt-6.3-astra", "gpt-6.2-sol", "gpt-6-luna")):
                code, _ = store3.submit_call("c", f"p{i}", select={"model": model}, wait_s=0.0)
                self.assertEqual(code, 202)
            deadline = time.time() + 2.0
            while len(entered) < 3 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(entered), 3)
        finally:
            release.set()
            store3.close()

        # Rollback (absent login_workers config) preserves safe codex=1 across two models.
        entered.clear()
        release.clear()
        store_none = RouterStore(":memory:", lanes, executor=slow_exec, login_workers=None)
        try:
            store_none.submit_call("c", "p1", select={"model": "gpt-6.3-astra"}, wait_s=0.0)
            deadline = time.time() + 2.0
            while len(entered) < 1 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(entered), 1)
            with self.assertRaises(auth_gate.LoginBusyError) as ctx_rb:
                store_none.submit_call("c", "p2", select={"model": "gpt-6.2-sol"}, wait_s=0.0)
            self.assertEqual((ctx_rb.exception.login, ctx_rb.exception.running, ctx_rb.exception.limit), ("codex", 1, 1))
        finally:
            release.set()
            store_none.close()

    def test_fifo_queue_ordering_and_timeout_and_wait_s_semantics(self) -> None:
        order: list[str] = []
        order_lock = threading.Lock()
        first_started = threading.Event()
        release_first = threading.Event()

        def exec_fn(lane, prompt, timeout_s, on_spawn, **kw):
            with order_lock:
                order.append(prompt)
            if prompt == "p1":
                first_started.set()
                release_first.wait(timeout=5.0)
            else:
                time.sleep(0.03)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        store = RouterStore(":memory:", _codex_lanes("gpt-6.3-astra", workers=2), executor=exec_fn, login_workers={"codex": 1})
        try:
            code1, _ = store.submit_call("c", "p1", select={"client": "codex"}, wait_s=0.0)
            self.assertEqual(code1, 202)
            self.assertTrue(first_started.wait(timeout=2.0))

            results: dict[str, tuple[int, dict]] = {}
            errors: dict[str, Exception] = {}

            def enqueue_submit(name: str, queue_wait_s: float, wait_s: float = 0.0) -> None:
                try:
                    results[name] = store.submit_call("c", name, select={"client": "codex"}, queue_wait_s=queue_wait_s, wait_s=wait_s)
                except auth_gate.LoginBusyError as exc:
                    errors[name] = exc

            t2 = threading.Thread(target=enqueue_submit, args=("p2", 3.0, 2.0))
            t2.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:codex"), 1)

            t3 = threading.Thread(target=enqueue_submit, args=("p3", 3.0, 2.0))
            t3.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 2 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:codex"), 2)

            # A caller that times out reports login_busy with accurate waiting count.
            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store.submit_call("c", "p_timeout", select={"client": "codex"}, queue_wait_s=0.05)
            self.assertEqual((ctx.exception.login, ctx.exception.running, ctx.exception.limit, ctx.exception.waiting), ("codex", 1, 1, 2))

            release_first.set()
            t2.join(timeout=5.0)
            t3.join(timeout=5.0)
            self.assertEqual(errors, {})
            # Both waited in FIFO order AND wait_s=2.0 waited for their own completion (HTTP 200).
            self.assertEqual(order, ["p1", "p2", "p3"])
            self.assertEqual(results["p2"][0], 200)
            self.assertEqual(results["p2"][1]["answer"], "ok:p2")
            self.assertEqual(results["p3"][0], 200)
            self.assertEqual(results["p3"][1]["answer"], "ok:p3")
        finally:
            release_first.set()
            store.close()

    def test_http_login_busy_never_unavailable_and_cancel_holds_slot_until_worker_exits(self) -> None:
        in_worker = threading.Event()
        allow_worker_exit = threading.Event()
        run_count = 0

        def stub_exec(lane, prompt, timeout_s, on_spawn, **kw):
            nonlocal run_count
            run_count += 1
            if prompt == "slow":
                in_worker.set()
                allow_worker_exit.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        store = RouterStore(":memory:", _codex_lanes("gpt-6.3-astra", workers=2), executor=stub_exec, login_workers={"codex": 1})
        srv = create_server(store, {"tok": "caller"}, "127.0.0.1", 0)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        def http_json(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{path}", data=data, method=method,
                headers={"Authorization": "Bearer tok", **({"Content-Type": "application/json"} if data is not None else {})},
            )
            try:
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    return resp.status, json.loads(resp.read())
            except urllib.error.HTTPError as err:
                try:
                    return err.code, json.loads(err.read())
                finally:
                    err.close()

        try:
            st1, body1 = http_json("POST", "/v1/calls", {"prompt": "slow", "select": {"client": "codex"}})
            self.assertEqual(st1, 202)
            self.assertTrue(in_worker.wait(timeout=2.0))
            cid1 = body1["id"]

            # Full login -> HTTP 429 login_busy (never 503 unavailable).
            st_busy, busy = http_json("POST", "/v1/calls", {"prompt": "fast", "select": {"client": "codex"}, "queue_wait_s": 0.0})
            self.assertEqual(st_busy, 429)
            self.assertEqual(busy["error"], "login_busy")
            self.assertEqual((busy["login"], busy["running"], busy["limit"], busy["waiting"]), ("codex", 1, 1, 0))
            self.assertIn("busy 1 of 1", busy["message"])

            # Invalid queue_wait_s -> 400.
            st_bad, _ = http_json("POST", "/v1/calls", {"prompt": "fast", "queue_wait_s": -1})
            self.assertEqual(st_bad, 400)

            # Cancel while worker is still blocked -> state is 'cancelling', slot STILL held!
            st_can, can = http_json("DELETE", f"/v1/calls/{cid1}")
            self.assertEqual(st_can, 200)
            self.assertEqual(can["state"], "cancelling")

            st_still_busy, still_busy = http_json("POST", "/v1/calls", {"prompt": "fast", "select": {"client": "codex"}})
            self.assertEqual(st_still_busy, 429)
            self.assertEqual(still_busy["error"], "login_busy")

            # Start a queued caller; it must wait until worker truly exits.
            queued_out: list[tuple[int, dict]] = []
            qt = threading.Thread(target=lambda: queued_out.append(http_json("POST", "/v1/calls", {"prompt": "after-cancel", "select": {"client": "codex"}, "queue_wait_s": 3.0, "wait_s": 2.0})))
            qt.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:codex"), 1)
            self.assertEqual(run_count, 1)

            allow_worker_exit.set()
            qt.join(timeout=5.0)
            self.assertEqual(len(queued_out), 1)
            self.assertEqual(queued_out[0][0], 200)
            self.assertEqual(queued_out[0][1]["answer"], "ok:after-cancel")
            self.assertEqual(store.get_run(cid1)["state"], "cancelled")
        finally:
            allow_worker_exit.set()
            srv.shutdown()
            srv.server_close()
            store.close()

    def test_queued_recheck_last_daily_slot_duplicate_and_fresh_lease(self) -> None:
        from sov_agent_lite.resilience import DailyCapExceeded

        started = threading.Event()
        release = threading.Event()
        runs = 0

        def exec_fn(lane, prompt, timeout_s, on_spawn, **kw):
            nonlocal runs
            runs += 1
            if prompt == "blocker":
                started.set()
                release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        store = RouterStore(
            ":memory:", _codex_lanes("gpt-6.3-astra", workers=2), executor=exec_fn,
            caller_policies={"limited": {"daily_call_cap": 2}, "other": {}}, login_workers={"codex": 1},
        )
        try:
            # Blocker occupies the single Codex slot from another caller.
            store.submit_call("other", "blocker", select={"client": "codex"}, wait_s=0.0)
            self.assertTrue(started.wait(timeout=2.0))

            # Two queued calls from 'limited' (2 daily slots left: 1 blocker? No, 'other' used 0 for 'limited', so insert 1 prior run today).
            now = time.time()
            store._conn.execute(
                "INSERT INTO runs (id, caller, request_hash, lane_key, state, attempt_id, lease_until, created_at, updated_at) VALUES (?, ?, ?, ?, 'done', ?, ?, ?, ?)",
                ("prior1", "limited", "h0", "codex/openai-sub/gpt-6.3-astra", "a0", now + 60, now, now),
            )
            q_out: dict[str, tuple[int, dict]] = {}
            q_err: dict[str, BaseException] = {}

            def run_q(tag: str, prompt: str, idem: str) -> None:
                try:
                    q_out[tag] = store.submit_call("limited", prompt, idempotency_key=idem, select={"client": "codex"}, queue_wait_s=3.0, wait_s=2.0)
                except DailyCapExceeded as exc:
                    q_err[tag] = exc

            t_a = threading.Thread(target=run_q, args=("a", "last-slot", "dup-key"))
            t_a.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 1 and time.time() < deadline:
                time.sleep(0.005)
            # Same prompt+idempotency key queued behind A -> replayed after A, not executed twice.
            t_dup = threading.Thread(target=run_q, args=("dup", "last-slot", "dup-key"))
            t_dup.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 2 and time.time() < deadline:
                time.sleep(0.005)
            # Different call queued behind dup -> rejected by daily_call_cap recheck at admission.
            t_b = threading.Thread(target=run_q, args=("b", "over-cap", "key-b"))
            t_b.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:codex") < 3 and time.time() < deadline:
                time.sleep(0.005)

            before_release = time.time()
            time.sleep(0.05)
            release.set()
            for t in (t_a, t_dup, t_b):
                t.join(timeout=5.0)
            self.assertEqual(q_out["a"][0], 200)
            self.assertEqual(q_out["dup"][0], 200)
            self.assertEqual(q_out["dup"][1]["id"], q_out["a"][1]["id"])
            self.assertIsInstance(q_err.get("b"), DailyCapExceeded)
            self.assertEqual(runs, 2)  # blocker + last-slot only
            row_a = store._conn.execute("SELECT created_at, lease_until FROM runs WHERE id=?", (q_out["a"][1]["id"],)).fetchone()
            self.assertGreaterEqual(row_a["created_at"], before_release)
            self.assertGreaterEqual(row_a["lease_until"], row_a["created_at"] + 60.0)
        finally:
            release.set()
            store.close()

    def test_racing_newcomer_blocked_by_waiter_and_expired_wake_not_granted(self) -> None:
        # 1. With a waiter already queued and a free slot present, an immediate newcomer gets login_busy.
        store = RouterStore(":memory:", _codex_lanes("gpt-6.3-astra", workers=1), executor=lambda *a, **k: {"ok": True, "state": "done", "answer": "ok"}, login_workers={"codex": 1})
        try:
            waiter = store._login_queue.enqueue("login:codex")
            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store.submit_call("c", "newcomer", select={"client": "codex"}, queue_wait_s=0.0)
            self.assertEqual(ctx.exception.waiting, 1)
            # Head waiter itself can acquire the slot.
            chosen = store._choose_lane(({"client": "codex"},), None, caller="c", writable_workspace=False, queue_ticket=waiter)
            self.assertEqual(chosen.client, "codex")
            store._login_queue.remove("login:codex", waiter)
        finally:
            store.close()

        # 2. Fake clock crosses deadline while asleep -> wait_for_login_slot raises WITHOUT granting even though lane is free.
        fake_now = [0.0]
        calls = [0]
        q = auth_gate.LoginWaitQueue()
        lk = threading.RLock()

        class FakeCond:
            def wait(self, timeout=None):
                fake_now[0] += float(timeout or 0.0) + 1.0
                return False

            def notify_all(self):
                pass

        def choose(ticket):
            calls[0] += 1
            if calls[0] == 1:
                raise auth_gate.LoginBusyError("codex", 1, 1, 0)
            raise AssertionError("must not grant slot after deadline expired")

        with lk, self.assertRaises(auth_gate.LoginBusyError) as ctx_exp:
            auth_gate.wait_for_login_slot(FakeCond(), q, choose, queue_wait_s=1.0, clock=lambda: fake_now[0])
        self.assertEqual((ctx_exp.exception.login, ctx_exp.exception.running, ctx_exp.exception.limit, ctx_exp.exception.waiting), ("codex", 1, 1, 0))

    def test_max_total_workers_caps_combined_logins_with_fifo_queue(self) -> None:
        self.assertIsNone(auth_gate.normalize_max_total_workers(None))
        self.assertEqual(auth_gate.normalize_max_total_workers(12), 12)
        for bad in (0, -1, True, 2.5, "12"):
            with self.assertRaises(ValueError):
                auth_gate.normalize_max_total_workers(bad)  # type: ignore[arg-type]

        started: dict[str, threading.Event] = {k: threading.Event() for k in ("c1", "c2", "c3")}
        release = threading.Event()

        def exec_fn(lane, prompt, timeout_s, on_spawn, **kw):
            if prompt in started:
                started[prompt].set()
                if prompt in ("c1", "c2"):
                    release.wait(timeout=5.0)
            return {"ok": True, "state": "done", "answer": f"ok:{prompt}"}

        lanes = [
            LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", workers=10),
            LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", workers=10),
            LaneSpec(client="cursor", service="cursor-ultra", model="composer-2.5", workers=10),
        ]
        store = RouterStore(
            ":memory:", lanes, executor=exec_fn,
            login_workers={"codex": 10, "claude": 10, "cursor": 10}, max_total_workers=2,
        )
        try:
            store.submit_call("c", "c1", select={"client": "codex"}, wait_s=0.0)
            store.submit_call("c", "c2", select={"client": "claude"}, wait_s=0.0)
            self.assertTrue(started["c1"].wait(timeout=2.0) and started["c2"].wait(timeout=2.0))

            # 3rd login is free per-login (0/10) but blocked by machine cap (2/2).
            with self.assertRaises(auth_gate.LoginBusyError) as ctx:
                store.submit_call("c", "c3_now", select={"client": "cursor"}, queue_wait_s=0.0)
            self.assertEqual((ctx.exception.login, ctx.exception.running, ctx.exception.limit, ctx.exception.waiting), ("machine", 2, 2, 0))

            # Queued 3rd call waits in machine FIFO and runs immediately once a slot frees.
            out: list[tuple[int, dict]] = []
            qt = threading.Thread(target=lambda: out.append(store.submit_call("c", "c3", select={"client": "cursor"}, queue_wait_s=3.0, wait_s=2.0)))
            qt.start()
            deadline = time.time() + 1.0
            while store._login_queue.waiting("login:machine") < 1 and time.time() < deadline:
                time.sleep(0.005)
            self.assertEqual(store._login_queue.waiting("login:machine"), 1)
            release.set()
            qt.join(timeout=5.0)
            self.assertEqual(len(out), 1)
            self.assertEqual((out[0][0], out[0][1]["answer"]), (200, "ok:c3"))
        finally:
            release.set()
            store.close()
