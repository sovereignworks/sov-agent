"""End-to-end tests for sov_agent_lite.boot_check over real sockets."""

import contextlib
import io
import json
import subprocess
import sys
import time
import unittest
import unittest.mock
from urllib.parse import quote

import sov_agent_lite.boot_check as boot_check_module
from sov_agent_lite.boot_check import BootCheckServer, run_boot_check


_CUSTOM_FAKE_CODEX = """
import sys

sys.stdin.read()
print("custom-fake-answer-7f3a", flush=True)
"""


def _select():
    return {"client": "codex", "service": "openai-sub", "model": "gpt-6-astra"}


class _FakeProc:
    def __init__(self, *, poll_result, stderr_bytes=b""):
        self._poll_result = poll_result
        self._stderr_bytes = stderr_bytes
        self.stdout = None
        self.stderr = None

    def poll(self):
        return self._poll_result

    def communicate(self, timeout=None):
        return (b"", self._stderr_bytes)

    def wait(self, timeout=None):
        return self._poll_result if self._poll_result is not None else 0

    def terminate(self):
        if self._poll_result is None:
            self._poll_result = 0

    def kill(self):
        if self._poll_result is None:
            self._poll_result = 0


def _stepped_monotonic(step=10.0):
    state = {"now": 0.0}

    def fake_monotonic():
        state["now"] += step
        return state["now"]

    return fake_monotonic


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

    def test_health_failure_records_assertion_error(self):
        original_request = BootCheckServer.request

        def fake_health_request(self, method, path, *, token=None, body=None, timeout_s=15.0):
            if method == "GET" and path == "/health" and timeout_s == 15.0:
                return (503, {"ok": False})
            return original_request(
                self, method, path, token=token, body=body, timeout_s=timeout_s
            )

        with unittest.mock.patch.object(
            BootCheckServer, "request", fake_health_request
        ):
            result = run_boot_check()

        self.assertIs(result["ok"], False)
        self.assertIs(result["checks"]["health"], False)
        self.assertIn(
            {"check": "health", "error": "AssertionError"}, result["errors"]
        )

    def test_unauth_refused_failure_records_assertion_error(self):
        original_request = BootCheckServer.request

        def fake_unauth_request(self, method, path, *, token=None, body=None, timeout_s=15.0):
            if method == "GET" and path == "/health" and timeout_s == 15.0:
                return (200, {"ok": True})
            if method == "GET" and path == "/v1/me" and token is None:
                return (200, {"caller": "leaked"})
            return original_request(
                self, method, path, token=token, body=body, timeout_s=timeout_s
            )

        with unittest.mock.patch.object(
            BootCheckServer, "request", fake_unauth_request
        ):
            result = run_boot_check()

        self.assertIs(result["checks"]["health"], True)
        self.assertIs(result["checks"]["unauth_refused"], False)
        self.assertIs(result["ok"], False)
        self.assertIn(
            {"check": "unauth_refused", "error": "AssertionError"},
            result["errors"],
        )

    def test_known_answer_failure_records_assertion_error(self):
        original_class = BootCheckServer

        def factory(*args, **kwargs):
            kwargs["fake_clis"] = {
                "codex": "import sys\nsys.stdin.read()\nprint('WRONG_ANSWER', flush=True)\n"
            }
            return original_class(*args, **kwargs)

        with unittest.mock.patch.object(
            boot_check_module, "BootCheckServer", factory
        ):
            result = run_boot_check()

        self.assertIs(result["checks"]["health"], True)
        self.assertIs(result["checks"]["unauth_refused"], True)
        self.assertIs(result["checks"]["known_answer_call"], False)
        self.assertIs(result["ok"], False)
        self.assertIn(
            {"check": "known_answer_call", "error": "AssertionError"},
            result["errors"],
        )

    def test_startup_stderr_redacts_line_containing_token(self):
        server = BootCheckServer(tokens={"command failed": "caller"})
        server.proc = _FakeProc(
            poll_result=1, stderr_bytes=b"ValueError: command failed\n"
        )
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            server._startup_stderr()
        output = captured.getvalue()
        self.assertNotIn("command failed", output)
        self.assertIn("[stderr line redacted]", output)

    def test_startup_stderr_allows_line_without_token(self):
        server = BootCheckServer(tokens={"unrelated-tok": "caller"})
        server.proc = _FakeProc(
            poll_result=1, stderr_bytes=b"ValueError: command failed\n"
        )
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            server._startup_stderr()
        output = captured.getvalue()
        self.assertIn("ValueError: command failed", output)
        self.assertNotIn("[stderr line redacted]", output)

    def test_startup_failure_token_never_appears_in_result(self):
        fake_proc = _FakeProc(
            poll_result=1, stderr_bytes=b"ValueError: command failed\n"
        )
        original_class = BootCheckServer

        def factory(*args, **kwargs):
            kwargs["tokens"] = {"command failed": "caller"}
            return original_class(*args, **kwargs)

        captured = io.StringIO()
        with unittest.mock.patch.object(
            boot_check_module, "BootCheckServer", factory
        ):
            with unittest.mock.patch.object(
                subprocess, "Popen", return_value=fake_proc
            ):
                with contextlib.redirect_stderr(captured):
                    result = run_boot_check()

        self.assertIs(result["ok"], False)
        self.assertEqual(
            result["errors"], [{"check": "startup", "error": "RuntimeError"}]
        )
        self.assertNotIn("command failed", json.dumps(result))
        self.assertNotIn("command failed", json.dumps(result["errors"]))
        self.assertNotIn("command failed", captured.getvalue())
        self.assertIn("[stderr line redacted]", captured.getvalue())

    def test_server_exited_before_readiness_raises_runtime_error(self):
        fake_proc = _FakeProc(
            poll_result=1, stderr_bytes=b"ValueError: command failed\n"
        )
        captured = io.StringIO()
        with unittest.mock.patch.object(
            subprocess, "Popen", return_value=fake_proc
        ):
            with unittest.mock.patch.object(
                time, "monotonic", _stepped_monotonic()
            ):
                with contextlib.redirect_stderr(captured):
                    with self.assertRaises((RuntimeError, TimeoutError)) as ctx:
                        with BootCheckServer():
                            pass
        self.assertIsInstance(ctx.exception, RuntimeError)
        self.assertEqual(
            str(ctx.exception), "boot server exited before readiness"
        )

    def test_server_readiness_timeout_raises_timeout_error(self):
        fake_proc = _FakeProc(poll_result=None, stderr_bytes=b"")

        def refused_request(self, method, path, *, token=None, body=None, timeout_s=15.0):
            raise OSError("refused")

        captured = io.StringIO()
        with unittest.mock.patch.object(
            subprocess, "Popen", return_value=fake_proc
        ):
            with unittest.mock.patch.object(
                time, "monotonic", _stepped_monotonic()
            ):
                with unittest.mock.patch.object(
                    BootCheckServer, "request", refused_request
                ):
                    with contextlib.redirect_stderr(captured):
                        with self.assertRaises(
                            (TimeoutError, RuntimeError, OSError)
                        ) as ctx:
                            with BootCheckServer():
                                pass
        self.assertIsInstance(ctx.exception, TimeoutError)
        self.assertEqual(
            str(ctx.exception), "boot server readiness timed out"
        )

    def test_server_context_already_entered_raises_runtime_error(self):
        with BootCheckServer() as server:
            with self.assertRaises((RuntimeError, OSError)) as ctx:
                server.__enter__()
            self.assertIsInstance(ctx.exception, RuntimeError)
            self.assertEqual(
                str(ctx.exception), "server context already entered"
            )

    def test_invalid_fake_cli_name_raises_value_error(self):
        with self.assertRaises((ValueError, OSError)) as ctx:
            with BootCheckServer(fake_clis={"../bad/name": "print(1)"}):
                pass
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(str(ctx.exception), "invalid fake CLI name")

    def test_fake_bwrap_override_raises_value_error(self):
        with self.assertRaises(
            (ValueError, RuntimeError, TimeoutError, OSError)
        ) as ctx:
            with BootCheckServer(fake_clis={"bwrap": "print(1)"}):
                pass
        self.assertIsInstance(ctx.exception, ValueError)
        self.assertEqual(str(ctx.exception), "fake bwrap cannot be overridden")


if __name__ == "__main__":
    unittest.main()
