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
    def test_config_login_workers_has_no_codex_default_and_supports_2_or_3(self) -> None:
        self.assertEqual(auth_gate.normalize_login_workers(None), {})
        self.assertEqual(auth_gate.normalize_login_workers({"codex": 2}), {"login:codex": 2})
        self.assertEqual(auth_gate.normalize_login_workers({"codex": 3}), {"login:codex": 3})
        for bad in (0, -1, True, 2.5, "2"):
            with self.assertRaises(ValueError):
                auth_gate.normalize_login_workers({"codex": bad})  # type: ignore[dict-item]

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

        # No login_workers config means no hardcoded codex=1 cap.
        entered.clear()
        release.clear()
        store_none = RouterStore(":memory:", lanes, executor=slow_exec, login_workers=None)
        try:
            store_none.submit_call("c", "p1", select={"model": "gpt-6.3-astra"}, wait_s=0.0)
            store_none.submit_call("c", "p2", select={"model": "gpt-6.2-sol"}, wait_s=0.0)
            deadline = time.time() + 2.0
            while len(entered) < 2 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(entered), 2)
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
