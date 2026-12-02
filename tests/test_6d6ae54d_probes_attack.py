import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from sov_agent_lite.probes import probe_lane
from sov_agent_lite.probes import reconcile_lane_health
from sov_agent_lite.router import LaneSpec, RouterStore


def _lane():
    return LaneSpec(client="codex", service="openai-sub", model="m1", family="openai", workers=1)


def _expires(db_path, lane_key):
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT held_until FROM lane_holds WHERE lane_key=?", (lane_key,)
        ).fetchone()
    finally:
        conn.close()
    if row is None or row[0] is None:
        return None
    return float(row[0])


def _held(store, lane_key):
    snapshot = store.capacity_snapshot()
    lanes = snapshot.get("lanes", {})
    row = lanes.get(lane_key, {}) if isinstance(lanes, dict) else {}
    return bool(row.get("held")) if isinstance(row, dict) else False


class ProbesAttackTests(unittest.TestCase):
    def _make_store(self, lane):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmpdir = tmp.name
        db_path = Path(tmpdir) / "db.sqlite"
        self._db_path = db_path
        store = RouterStore(db_path, [lane])
        self.addCleanup(store.close)
        return store, db_path

    def test_metered_lane_skipped_by_default(self):
        calls = []

        def executor(lane, prompt, timeout_s):
            calls.append(prompt)
            return "PROBE_OK"

        lane = LaneSpec(client="codex", service="openai-sub", model="m1", family="openai", workers=1, cost_mode="metered")
        result = probe_lane(lane, executor)
        self.assertFalse(result.get("ok"))
        self.assertTrue(result.get("skipped"))
        self.assertEqual(result.get("reason"), "metered_probe_refused")
        self.assertEqual(calls, [])
        store, db_path = self._make_store(lane)
        outcome = reconcile_lane_health(store, lane, executor)
        self.assertFalse(outcome.get("healthy"))
        self.assertEqual(outcome.get("action"), "skipped")
        self.assertEqual(outcome.get("reason"), "metered_probe_refused")
        self.assertEqual(calls, [])
        self.assertFalse(_held(store, lane.key))
        self.assertIsNone(_expires(db_path, lane.key))

    def test_passing_probe_clears_expired_hold(self):
        lane = _lane()
        store, db_path = self._make_store(lane)
        store.set_hold(lane.key, "transient", 1)
        self.assertIsNotNone(_expires(db_path, lane.key))
        self.assertTrue(_held(store, lane.key))
        future = time.time() + 7200.0

        def executor(lane_arg, prompt, timeout_s):
            self.assertIn("PROBE_OK", prompt)
            return "PROBE_OK"

        outcome = reconcile_lane_health(store, lane, executor, now=future)
        self.assertTrue(outcome.get("healthy"))
        self.assertEqual(outcome.get("action"), "recovered")
        expires = _expires(db_path, lane.key)
        self.assertTrue(expires is None or expires <= future)
        self.assertFalse(_held(store, lane.key))

    def test_failing_auth_probe_sets_non_shortening_hold(self):
        lane = _lane()
        store, db_path = self._make_store(lane)
        store.set_hold(lane.key, "auth_expired", 7200)
        before = _expires(db_path, lane.key)
        self.assertIsNotNone(before)
        self.assertTrue(_held(store, lane.key))

        def executor(lane_arg, prompt, timeout_s):
            raise RuntimeError("401 authentication expired")

        now = time.time()
        outcome = reconcile_lane_health(store, lane, executor, now=now)
        self.assertFalse(outcome.get("healthy"))
        self.assertEqual(outcome.get("action"), "held")
        self.assertEqual(outcome.get("reason"), "auth_expired")
        after = _expires(db_path, lane.key)
        self.assertIsNotNone(after)
        self.assertGreaterEqual(after, before - 5.0)
        self.assertTrue(_held(store, lane.key))

    def test_failing_quota_probe_sets_hold(self):
        lane = _lane()
        store, db_path = self._make_store(lane)
        self.assertIsNone(_expires(db_path, lane.key))
        self.assertFalse(_held(store, lane.key))

        def executor(lane_arg, prompt, timeout_s):
            raise RuntimeError("insufficient_quota")

        now = time.time()
        outcome = reconcile_lane_health(store, lane, executor, now=now)
        self.assertFalse(outcome.get("healthy"))
        self.assertEqual(outcome.get("action"), "held")
        self.assertEqual(outcome.get("reason"), "quota_exhausted")
        after = _expires(db_path, lane.key)
        self.assertIsNotNone(after)
        self.assertGreater(after, now)
        self.assertLessEqual(after, now + 905.0)
        self.assertTrue(_held(store, lane.key))


if __name__ == "__main__":
    unittest.main()
