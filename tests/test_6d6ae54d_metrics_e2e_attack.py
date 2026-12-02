"""End-to-end attack tests for authenticated /metrics rendering."""
import http.client
import tempfile
import threading
import unittest
from pathlib import Path

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server

CANARY_TOKEN = "canary-token-6d6ae54d-do-not-leak"
UP_1 = 'sov_agent_lane_up{client="codex",service="openai-sub",model="m1"} 1'
UP_0 = 'sov_agent_lane_up{client="codex",service="openai-sub",model="m1"} 0'
WORKERS = (
    'sov_agent_lane_workers{client="codex",service="openai-sub",'
    'model="m1"} 2'
)


class TestMetricsE2EAttack(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.lane = LaneSpec(
            client="codex",
            service="openai-sub",
            model="m1",
            family="openai",
            workers=2,
        )
        self.store = RouterStore(
            Path(self.tmpdir.name) / "db.sqlite",
            [self.lane],
            budget_cap_micros=5_000_000,
        )
        self.server = create_server(
            self.store,
            {CANARY_TOKEN: "ops-monitor"},
            host="127.0.0.1",
            port=0,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())
        self.store.close()
        self.tmpdir.cleanup()

    def _get_metrics(self, authenticated):
        headers = {}
        if authenticated:
            headers["Authorization"] = "Bear" + "er " + CANARY_TOKEN
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=5
        )
        try:
            conn.request("GET", "/metrics", headers=headers)
            response = conn.getresponse()
            body = response.read().decode("utf-8")
            content_type = response.getheader("Content-Type") or ""
            return response.status, content_type, body
        finally:
            conn.close()

    def test_metrics_requires_auth_and_renders_live_prometheus_vital_signs(self):
        status, _ctype, _body = self._get_metrics(authenticated=False)
        self.assertEqual(status, 401)
        status, content_type, body = self._get_metrics(authenticated=True)
        self.assertEqual(status, 200)
        self.assertTrue(
            content_type.startswith("text/plain; version=0.0.4")
        )
        self.assertIn(UP_1, body)
        self.assertIn(WORKERS, body)
        self.assertIn("sov_agent_holds_active 0", body)
        self.assertIn("sov_agent_budget_cap_micros 5000000", body)
        self.assertNotIn(CANARY_TOKEN, body)

    def test_metrics_reflects_live_lane_hold_transition(self):
        self.store.set_hold(self.lane.key, "auth_expired", 3600)
        status, content_type, body = self._get_metrics(authenticated=True)
        self.assertEqual(status, 200)
        self.assertTrue(
            content_type.startswith("text/plain; version=0.0.4")
        )
        self.assertIn(UP_0, body)
        self.assertIn("sov_agent_holds_active 1", body)
        self.assertNotIn(CANARY_TOKEN, body)


if __name__ == "__main__":
    unittest.main()
