import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

from sov_agent_lite.autopsy import classify_failure
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import execute_vendor_lane


class BudgetAutopsyQuotaLocalAttackTests(unittest.TestCase):
    def _tempdir(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_budget_cap_reloads_on_restart_and_stale_in_doubt_releases_reservation(self):
        tmp = self._tempdir()
        db_path = str(tmp / "router.db")
        lane = LaneSpec("codex", "openai-sub", "m1", "openai", workers=1, cost_mode="metered", cost_per_call_micros=500)

        def in_doubt_executor(exec_lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            return {"ok": False, "state": "in_doubt", "answer": "", "error": "timeout"}

        store = RouterStore(db_path, [lane], executor=in_doubt_executor, budget_cap_micros=500)
        self.addCleanup(store.close)
        status, row = store.submit_call("test-caller", "hello", input_tiers=["external_ok"], wait_s=5.0)
        call_id = row["id"]
        self.assertEqual(row["state"], "in_doubt")
        self.assertEqual(store.capacity_snapshot()["budget"]["reserved_micros"], 500)
        store2 = RouterStore(db_path, [lane], executor=in_doubt_executor, budget_cap_micros=2000)
        self.addCleanup(store2.close)
        self.assertEqual(store2.capacity_snapshot()["budget"]["cap_micros"], 2000)
        with store2._transaction() as cur:
            store2.backend.execute(cur, "UPDATE runs SET updated_at=? WHERE id=?", (time.time() - 7200, call_id))
        store2.reap_stale_runs()
        self.assertEqual(store2.capacity_snapshot()["budget"]["reserved_micros"], 0)

    def test_autopsy_ignores_bare_401_403_substrings_but_catches_real_http_auth_errors(self):
        res = classify_failure(1, "worker failed on port 4010 at line 403 of config.toml", "")
        self.assertNotEqual(res.kind, "auth_expired")
        self.assertEqual(res.kind, "cli_error")
        self.assertEqual(classify_failure(1, "HTTP 401 Unauthorized: invalid token", "").kind, "auth_expired")
        self.assertEqual(classify_failure(1, "status 403 Forbidden: access denied", "").kind, "auth_expired")

    def test_live_quota_feed_ingested_from_call_result_into_quota_tracker(self):
        tmp = self._tempdir()
        db_path = str(tmp / "router.db")
        lane = LaneSpec("muse", "muse-sub", "muse-wonder-1.0", "meta", workers=1)

        def quota_executor(exec_lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
            return {"ok": True, "state": "done", "answer": "ok", "error": "", "quota_windows": [{"service": "muse-sub", "window": "5h", "used": 98.0, "limit": 100.0, "resets_at": time.time() + 1800.0, "observed_at": time.time(), "confidence": "observed"}]}

        store = RouterStore(db_path, [lane], executor=quota_executor)
        self.addCleanup(store.close)
        status, row = store.submit_call("test-caller", "hello", input_tiers=["external_ok"], wait_s=5.0)
        self.assertEqual(row["state"], "done")
        windows = store.quota_tracker.snapshot()["windows"]
        matches = [entry for entry in windows if entry["service"] == "muse-sub" and entry["window"] == "5h"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["used"], 98.0)
        self.assertEqual(matches[0]["limit"], 100.0)

    def test_is_local_true_without_verified_endpoint_rejected_at_config_and_execution(self):
        with self.assertRaises((ValueError, PermissionError)):
            LaneSpec("local", "local", "qwen3", "local", is_local=True, endpoint_url="")
        with self.assertRaises((ValueError, PermissionError)):
            LaneSpec("codex", "openai-sub", "m1", "openai", is_local=True, endpoint_url="")
        with unittest.mock.patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter") as mock_run:
            res = execute_vendor_lane({"client": "codex", "is_local": True, "endpoint_url": ""}, "top secret local prompt")
        self.assertIs(res["ok"], False)
        self.assertTrue("endpoint" in res["error"].lower() or "local" in res["error"].lower())
        mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
