"""End-to-end tests for sov_agent_lite.boot_check over real sockets."""

import json
import subprocess
import sys
import unittest
from urllib.parse import quote

from sov_agent_lite.boot_check import BootCheckServer, run_boot_check


_CUSTOM_FAKE_CODEX = """
import sys

sys.stdin.read()
print("custom-fake-answer-7f3a", flush=True)
"""


def _select():
    return {"client": "codex", "service": "openai-sub", "model": "gpt-6-astra"}


class BootCheckE2ETests(unittest.TestCase):
    def test_run_boot_check_passes_and_supports_extra_checks(self):
        invoked = []

        def check_me(server, result):
            status, data = server.request("GET", "/v1/me", token="boot-tok")
            self.assertEqual(status, 200)
            self.assertTrue(isinstance(data, dict))
            self.assertEqual(data.get("caller"), "boot-caller")
            invoked.append(data.get("caller"))

        result = run_boot_check(extra_checks=[check_me])

        self.assertEqual(invoked, ["boot-caller"])
        self.assertIs(result["ok"], True)
        self.assertEqual(
            result["checks"],
            {
                "health": True,
                "unauth_refused": True,
                "known_answer_call": True,
            },
        )
        self.assertEqual(result["errors"], [])
        self.assertTrue(isinstance(result["call_id"], str))
        self.assertTrue(result["call_id"])

    def test_extra_check_failure_fails_closed(self):
        def failing_check(server, result):
            raise AssertionError("intentional extra check failure")

        result = run_boot_check(extra_checks=[failing_check])

        self.assertIs(result["ok"], False)
        self.assertTrue(
            any(
                error.get("check") == "extra_check_0" for error in result["errors"]
            )
        )

    def test_boot_check_cli_entrypoint_exits_zero_with_json(self):
        completed = subprocess.run(
            [sys.executable, "-W", "error", "-m", "sov_agent_lite.boot_check"],
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )

        self.assertEqual(completed.returncode, 0)
        payload = json.loads(completed.stdout)
        self.assertIs(payload["ok"], True)
        self.assertIs(payload["checks"]["health"], True)
        self.assertIs(payload["checks"]["unauth_refused"], True)
        self.assertIs(payload["checks"]["known_answer_call"], True)

    def test_boot_check_server_refuses_bad_token_and_runs_custom_fake_cli(self):
        with BootCheckServer(fake_clis={"codex": _CUSTOM_FAKE_CODEX}) as server:
            health_status, _health_data = server.request("GET", "/health")
            self.assertEqual(health_status, 200)

            unauth_status, _unauth_data = server.request("GET", "/v1/me")
            self.assertEqual(unauth_status, 401)

            bad_status, _bad_data = server.request(
                "POST", "/v1/calls", token="[REDACTED]", body={}
            )
            self.assertEqual(bad_status, 401)

            status, data = server.request(
                "POST",
                "/v1/calls",
                token="boot-tok",
                body={
                    "prompt": "Return the custom fake answer",
                    "wait_s": 10,
                    "input_tiers": ["external_ok"],
                    "select": _select(),
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(isinstance(data, dict))
            self.assertEqual(data.get("state"), "done")
            self.assertEqual(data["answer"].strip(), "custom-fake-answer-7f3a")
            call_id = data.get("id")
            self.assertTrue(isinstance(call_id, str))
            self.assertTrue(call_id)

            saved_status, saved = server.request(
                "GET", "/v1/calls/" + quote(call_id, safe=""), token="boot-tok"
            )
            self.assertEqual(saved_status, 200)
            self.assertTrue(isinstance(saved, dict))
            self.assertEqual(saved.get("state"), "done")
            self.assertTrue(isinstance(saved.get("answer"), str))
            self.assertIn("custom-fake-answer-7f3a", saved["answer"])
            self.assertEqual(saved["id"], call_id)
            self.assertEqual(saved["answer"], data["answer"])


if __name__ == "__main__":
    unittest.main()
