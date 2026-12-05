import http.client
import json
import threading
import unittest
import uuid
from unittest.mock import patch

from sov_agent_lite.router import LaneSpec, RouterStore, _NoCapacity
from sov_agent_lite.server import create_server


class ExplicitOnlyLaneTests(unittest.TestCase):
    def setUp(self):
        shared = {"client": "claude", "service": "claude", "family": "claude",
                  "review_tier": "standard", "capabilities": ("work",)}
        self.regular = LaneSpec(model="regular-model", **shared)
        self.reserved = LaneSpec(model="claude-sonnet-5-5", explicit_only=True, **shared)
        self.store = RouterStore(
            ":memory:", [self.regular, self.reserved],
            aliases={"reserved": {"model": self.reserved.model},
                     "family-only": {"family": "claude"}},
        )
        self.addCleanup(self.store.close)

    def submit(self, selector):
        return self.store.submit_call(
            "tester", "hello", select=selector, input_tiers=("external_ok",),
        )

    def test_implicit_selectors_cannot_fall_through_to_reserved_lane(self):
        # Suppress worker execution so the first run keeps its slot occupied.
        with patch.object(self.store.pool, "submit"):
            status, run = self.submit({})
            self.assertEqual((202, self.regular.key), (status, run["lane_key"]))
            selectors = (None, {}, {"capability": "work"},
                         {"review_tier": "standard"}, {"family": "claude"},
                         {"client": "claude"}, {"service": "claude"},
                         {"is_local": False}, {"alias": "family-only"},
                         {"model": self.regular.model}, {"model": ""})
            for selector in selectors:
                with self.subTest(selector=selector):
                    with self.assertRaises(_NoCapacity) as raised:
                        self.submit(selector)
                    self.assertEqual("no_capacity_or_budget", str(raised.exception))

    def test_explicit_only_requires_boolean(self):
        for value in (None, 0, 1, "false", "true"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    LaneSpec("claude", "claude", self.reserved.model, "claude", explicit_only=value)
                self.assertEqual("invalid_explicit_only", str(raised.exception))

    def test_exact_model_selects_reserved_lane(self):
        with patch.object(self.store.pool, "submit"):
            status, run = self.submit({"model": self.reserved.model})
        self.assertEqual((202, self.reserved.key), (status, run["lane_key"]))

    def test_alias_with_exact_model_selects_reserved_lane(self):
        with patch.object(self.store.pool, "submit"):
            status, run = self.submit({"alias": "reserved"})
        self.assertEqual((202, self.reserved.key), (status, run["lane_key"]))

    def test_capacity_reports_explicit_only_for_each_lane(self):
        token = uuid.uuid4().hex
        server = create_server(self.store, {token: "tester"},
                               host="127.0.0.1", port=0)
        with server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                connection = http.client.HTTPConnection(*server.server_address, timeout=5)
                try:
                    connection.request("GET", "/v1/capacity", headers={
                        "Authorization": "Bearer " + token,
                    })
                    response = connection.getresponse()
                    self.assertEqual(200, response.status)
                    lanes = json.loads(response.read())["lanes"]
                finally:
                    connection.close()
            finally:
                server.shutdown()
                thread.join()
        self.assertCountEqual([self.regular.key, self.reserved.key], lanes.keys())
        self.assertIs(lanes[self.regular.key]["explicit_only"], False)
        self.assertIs(lanes[self.reserved.key]["explicit_only"], True)
