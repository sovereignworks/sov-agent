import unittest

from sov_agent_lite.metrics import render_prometheus_metrics

_SECRET = "".join(["SECRET", "_MARKER_", "98765"])
_PROMPT = "".join(["PROMPT", "_MARKER_", "98765"])


def _snapshot():
    return {
        "lanes": [
            {
                "key": "lane-1",
                "client": "cli",
                "service": "svc",
                "model": "mdl",
                "healthy": True,
                "in_flight": 2,
                "workers": 3,
                "prompt": _PROMPT,
                "api_key": _SECRET,
            },
            {
                "key": "lane-2",
                "client": "cli2",
                "service": "svc",
                "model": "mdl",
                "healthy": True,
                "in_flight": 0,
                "workers": 1,
                "hold": {"active": True},
            },
        ],
        "budget": {"spent_micros": 111, "reserved_micros": 22, "cap_micros": 333},
    }


class MetricsAttackTests(unittest.TestCase):
    def test_emits_all_vital_signs(self):
        output = render_prometheus_metrics(_snapshot())
        self.assertIn("sov_agent_lane_up", output)
        self.assertIn("sov_agent_lane_in_flight", output)
        self.assertIn("sov_agent_lane_workers", output)
        self.assertIn("sov_agent_holds_active", output)
        self.assertIn("sov_agent_budget_spent_micros 111", output)
        self.assertIn("sov_agent_budget_reserved_micros 22", output)
        self.assertIn("sov_agent_budget_cap_micros 333", output)
        self.assertIn("sov_agent_holds_active 1", output)
        self.assertIn('sov_agent_lane_up{client="cli",service="svc",model="mdl"} 1', output)
        self.assertIn("sov_agent_lane_in_flight", output)
        self.assertTrue(output.endswith(chr(10)))

    def test_escapes_quotes_backslashes_and_newlines(self):
        snapshot = _snapshot()
        bad = "a" + chr(34) + "b" + chr(92) + "c" + chr(10) + "d" + chr(13) + "e"
        snapshot["lanes"][0]["client"] = bad
        output = render_prometheus_metrics(snapshot)
        escaped = (
            "a" + chr(92) + chr(34) + "b" + chr(92) + chr(92)
            + "c" + chr(92) + "n" + "d" + chr(92) + "n" + "e"
        )
        self.assertIn(escaped, output)
        self.assertNotIn(bad, output)
        for line in output.splitlines():
            if "sov_agent_lane_up" in line and escaped in line:
                self.assertIn(chr(34) + escaped + chr(34), line)

    def test_emits_zero_secrets(self):
        output = render_prometheus_metrics(_snapshot())
        self.assertNotIn(_SECRET, output)
        self.assertNotIn(_PROMPT, output)
        self.assertNotIn("api_key", output)
        self.assertNotIn("prompt", output)
        lowered = output.lower()
        self.assertNotIn("secret_marker", lowered)
        self.assertNotIn("prompt_marker", lowered)


if __name__ == "__main__":
    unittest.main()
