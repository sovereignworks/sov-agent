import importlib
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path

try:
    from tests.pg_worker_isolation import drop_worker_schema, ensure_worker_schema, worker_isolated_dsn
except ModuleNotFoundError:
    from pg_worker_isolation import drop_worker_schema, ensure_worker_schema, worker_isolated_dsn
from sov_agent_lite.db_backend import migrate_pg
from sov_agent_lite.doctor import run_doctor
from sov_agent_lite.quota import QuotaWindow
from sov_agent_lite.router import LaneSpec, RouterStore

DSN = os.environ.get("SOV_AGENT_TEST_DSN")


def _uniq(prefix):
    return prefix + "-" + uuid.uuid4().hex[:12]


def _val(row, name, index):
    if isinstance(row, dict):
        return row[name] if name in row else list(row.values())[index]
    return row[index]


def _budget(store):
    row = store.db.execute("SELECT cap_micros, spent_micros, reserved_micros FROM budget WHERE id=1").fetchone()
    return (_val(row, "cap_micros", 0), _val(row, "spent_micros", 1), _val(row, "reserved_micros", 2))


def _lane(service, workers=1, cost=100):
    return LaneSpec(client="pgtest", service=service, model="m1", family="fam", cost_per_call_micros=cost, workers=workers)


def _make_store(lane, executor, max_workers=1):
    store = RouterStore(DSN, [lane], budget_cap_micros=10**12, executor=executor, max_workers=max_workers)
    try:
        store.db.execute("UPDATE budget SET cap_micros=? WHERE id=1", (10**12,))
        store.db.commit()
    except Exception:
        pass
    return store


def _select(lane):
    return {"client": lane.client, "service": lane.service, "model": lane.model}


def _create_server(store, tokens=None):
    errors = []
    if tokens is None:
        tokens = {}
    for mod_name in ("sov_agent_lite.server", "sov_agent_lite.http_server", "sov_agent_lite.api"):
        try:
            module = importlib.import_module(mod_name)
            factory = getattr(module, "create_server")
        except Exception as exc:
            errors.append(exc)
            continue
        try:
            return factory(store, tokens, host="127.0.0.1", port=0)
        except TypeError as exc:
            errors.append(exc)
            continue
    raise AssertionError("create_server unavailable: %r" % (errors[-1],))


def _http_resume_status(store, caller, session_id):
    tokens = {f"tok-{caller}": caller}
    server = _create_server(store, tokens)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        payload = json.dumps({"prompt": "resume", "resume_session_id": session_id, "wait_s": 0, "input_tiers": ["external_ok"]}).encode()
        statuses = []
        tok = "tok-" + caller
        for path in ("/v1/calls",):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=payload, method="POST", headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok, "X-Caller": caller, "X-Caller-Id": caller})
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    statuses.append(resp.status)
            except urllib.error.HTTPError as exc:
                statuses.append(exc.code)
                if exc.code == 403:
                    return 403
            except Exception:
                statuses.append(None)
        return statuses[0] if statuses else None
    finally:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
        thread.join(timeout=5)


@unittest.skipUnless(DSN, "SOV_AGENT_TEST_DSN not set")
class TestPg17Runtime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global DSN
        super().setUpClass()
        cls._orig_dsn = DSN
        isolated, cls._worker_schema = worker_isolated_dsn(DSN)
        ensure_worker_schema(DSN, cls._worker_schema)
        DSN = isolated

    @classmethod
    def tearDownClass(cls):
        global DSN
        DSN = cls._orig_dsn
        try:
            drop_worker_schema(cls._orig_dsn, cls._worker_schema)
        finally:
            super().tearDownClass()

    def test_pg17_migrations_idempotent_and_tamper_guard(self):
        first = migrate_pg(DSN)
        second = migrate_pg(DSN)
        self.assertEqual([], second["applied"])
        self.assertEqual(first["current_version"], second["current_version"])
        self.assertGreaterEqual(second["total_migrations"], 1)
        from sov_agent_lite.db_backend import _default_migrations_dir
        src = Path(_default_migrations_dir())
        self.assertTrue((src / "0001_init.sql").is_file())
        with tempfile.TemporaryDirectory() as tmp:
            for item in src.iterdir():
                if item.is_file():
                    shutil.copy2(item, Path(tmp) / item.name)
            target = Path(tmp) / "0001_init.sql"
            target.write_bytes(target.read_bytes() + b"\n-- tampered\n")
            with self.assertRaises(ValueError):
                migrate_pg(DSN, tmp)

    def test_pg17_restart_persists_sessions_quota_and_backoff(self):
        session_id = str(uuid.uuid4())
        lane_service = _uniq("lane")
        quota_service = _uniq("quota")
        lane = _lane(lane_service, workers=2, cost=100)
        select = _select(lane)
        def executor(lane_, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            return {"ok": True, "answer": "ok", "session_id": session_id}
        store = _make_store(lane, executor, max_workers=2)
        try:
            _, run = store.submit_call("caller-a", "hello", select=select, input_tiers=("external_ok",), wait_s=10, timeout_s=30)
            self.assertEqual("done", run["state"])
            self.assertEqual(session_id, run.get("session_id"))
            now = time.time()
            store.record_quota_window(QuotaWindow(service=quota_service, window="7d", used=100.0, limit=100.0, resets_at=now + 3600, observed_at=now, confidence="observed"))
            store.record_service_rate_limit(quota_service, 3600)
        finally:
            store.close()
        store2 = _make_store(lane, executor, max_workers=2)
        try:
            row = store2.db.execute('SELECT used, quota_limit FROM quota_windows WHERE service=? AND "window"=?', (quota_service, "7d")).fetchone()
            self.assertEqual(100.0, float(_val(row, "used", 0)))
            self.assertEqual(100.0, float(_val(row, "quota_limit", 1)))
            brow = store2.db.execute("SELECT backoff_until FROM service_backoffs WHERE service=?", (quota_service,)).fetchone()
            self.assertGreater(float(_val(brow, "backoff_until", 0)), time.time())
            self.assertFalse(store2.quota_tracker.score_lane(quota_service)["allow_dispatch"])
            _, resumed = store2.submit_call("caller-a", "again", select=select, input_tiers=("external_ok",), wait_s=10, timeout_s=30, resume_session_id=session_id)
            self.assertEqual("done", resumed["state"])
            with self.assertRaises(PermissionError):
                store2.submit_call("caller-b", "again", select=select, input_tiers=("external_ok",), wait_s=0, timeout_s=30, resume_session_id=session_id)
            self.assertEqual(403, _http_resume_status(store2, "caller-b", session_id))
            shared_service = _uniq("shared")
            shared_lane = _lane(shared_service, workers=1, cost=100)
            concurrent_a = _make_store(shared_lane, executor, max_workers=1)
            concurrent_b = _make_store(shared_lane, executor, max_workers=1)
            try:
                concurrent_a.record_service_rate_limit(shared_service, 3600)
                with self.assertRaises(RuntimeError):
                    concurrent_b.submit_call("caller-a", "blocked", select=_select(shared_lane), input_tiers=("external_ok",), wait_s=0, timeout_s=30)
            finally:
                concurrent_a.close()
                concurrent_b.close()
        finally:
            store2.close()

    def test_pg17_cancelling_state_holds_capacity_until_exit(self):
        lane = _lane(_uniq("cancel"), workers=1, cost=100)
        select = _select(lane)
        started, hook_started, hook_release, executor_release = threading.Event(), threading.Event(), threading.Event(), threading.Event()
        def hook():
            hook_started.set()
            hook_release.wait(10)
            executor_release.set()
        def executor(lane_, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            if on_cancel_hook is not None:
                on_cancel_hook(hook)
            started.set()
            executor_release.wait(10)
            return {"ok": True, "answer": "late"}
        store = _make_store(lane, executor, max_workers=1)
        try:
            _, run = store.submit_call("caller-a", "slow", select=select, input_tiers=("external_ok",), wait_s=0, timeout_s=30)
            run_id = run["id"]
            self.assertTrue(started.wait(10))
            outcome = {}
            def do_cancel():
                try:
                    outcome["run"] = store.cancel_run(run_id, caller="caller-a")
                except Exception as exc:
                    outcome["error"] = exc
            thread = threading.Thread(target=do_cancel)
            thread.start()
            self.assertTrue(hook_started.wait(10))
            self.assertEqual("cancelling", store.get_run(run_id, caller="caller-a")["state"])
            with self.assertRaises(RuntimeError):
                store.submit_call("caller-a", "second", select=select, input_tiers=("external_ok",), wait_s=0, timeout_s=30)
            hook_release.set()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertNotIn("error", outcome)
            self.assertEqual("in_doubt", store.get_run(run_id, caller="caller-a")["state"])
            self.assertEqual("in_doubt", outcome["run"]["state"])
        finally:
            hook_release.set()
            executor_release.set()
            store.close()

    def test_pg17_multicaller_concurrency_and_doctor(self):
        lane = _lane(_uniq("conc"), workers=2, cost=1000)
        select = _select(lane)
        def executor(lane_, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            time.sleep(0.05)
            return {"ok": True, "answer": "ok"}
        store = _make_store(lane, executor, max_workers=2)
        try:
            _, spent0, reserved0 = _budget(store)
            results, errors = [], []
            lock = threading.Lock()
            barrier = threading.Barrier(6)
            def worker(index):
                caller = "caller-a" if index % 2 == 0 else "caller-b"
                try:
                    barrier.wait(10)
                    deadline = time.time() + 20
                    while True:
                        try:
                            _, run = store.submit_call(caller, "work-%d" % index, select=select, input_tiers=("external_ok",), wait_s=10, timeout_s=30)
                            break
                        except RuntimeError:
                            if time.time() > deadline:
                                raise
                            time.sleep(0.05)
                    with lock:
                        results.append(run)
                except Exception as exc:
                    with lock:
                        errors.append(exc)
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30)
            self.assertFalse(any(t.is_alive() for t in threads))
            self.assertEqual([], [repr(e) for e in errors])
            self.assertEqual(6, len(results))
            self.assertTrue(all(r["state"] == "done" for r in results))
            _, spent1, reserved1 = _budget(store)
            self.assertEqual(spent0 + 6000, spent1)
            self.assertEqual(reserved0, reserved1)
            self.assertTrue(run_doctor(store)["ledger"]["ok"])
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
