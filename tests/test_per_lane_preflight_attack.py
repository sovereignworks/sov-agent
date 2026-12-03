"""Offline per-lane startup regression using synthetic credentials and stores."""
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from sov_agent_lite.preflight import PreflightError, run_preflight


ROOT = Path(__file__).resolve().parents[1]
TOKEN = "[REDACTED]"


class ProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_args):
        pass


class PerLanePreflightAttackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="preflight-attack-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.serial = 0

        # Never inherit deployment credential paths or database settings.
        keep = (
            "PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL",
            "LD_LIBRARY_PATH",
        )
        self.env = {key: os.environ[key] for key in keep if key in os.environ}
        self.env.update({
            "HOME": str(self.base),
            "TMPDIR": str(self.base),
            "SOV_AGENT_SANDBOX": "bwrap",
            "PYTHONWARNINGS": "error",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        environment = patch.dict(os.environ, self.env, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

        self.tokens = self.base / "tokens.json"
        self.tokens.write_text(json.dumps({TOKEN: "attack-test"}),
                               encoding="utf-8")
        self.tokens.chmod(0o600)
        self.empty_tokens = self.base / "empty-tokens.json"
        self.empty_tokens.write_text("{}", encoding="utf-8")
        self.empty_tokens.chmod(0o600)

        stub = self.base / "healthy.py"
        stub.write_text(
            "import sys\n"
            "sys.stdout.write('PREFLIGHT_OK\\n')\n",
            encoding="utf-8",
        )
        self.healthy = {
            "client": "cli",
            "service": "cli",
            "model": "healthy",
            "family": "test",
            "workers": 1,
            "cost_mode": "subscription",
            "binary": shlex.join([sys.executable, str(stub)]),
        }
        self.missing_binary = {
            **self.healthy,
            "model": "missing-binary",
            "binary": str(self.base / "absent-executable"),
        }

        self.probe = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
        self.probe.daemon_threads = True
        thread = threading.Thread(target=self.probe.serve_forever,
                                  kwargs={"poll_interval": 0.02})
        thread.start()

        def close_probe():
            self.probe.shutdown()
            self.probe.server_close()
            thread.join(timeout=5)

        self.addCleanup(close_probe)
        self.missing_key = {
            "client": "openrouter",
            "service": "openrouter",
            "model": "missing-key",
            "family": "test",
            "workers": 1,
            "cost_mode": "metered",
            "api_key_file": str(self.base / "absent-api-key"),
            "endpoint_url": (
                "http://127.0.0.1:"
                + str(self.probe.server_address[1])
                + "/probe"
            ),
        }

    @staticmethod
    def _key(lane):
        return "/".join(lane[name] for name in ("client", "service", "model"))

    def _preflight(self, lanes, **overrides):
        options = {
            "tokens": {TOKEN: "attack-test"},
            "tokens_file": str(self.tokens),
            "db": str(self.base / "unused-preflight.db"),
            "openrouter_probe": lambda _url, _timeout: 200,
        }
        options.update(overrides)
        return run_preflight(lanes, {"lanes": lanes}, **options)

    def _degraded(self, lanes, broken, **overrides):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                with self.assertLogs(
                    "sov_agent_lite.preflight", level="ERROR"
                ) as logs:
                    result = self._preflight(lanes, **overrides)
            except PreflightError as exc:
                self.fail(f"expected degraded startup, got: {exc}")

        self.assertTrue(result.get("ok"))
        self.assertEqual(result.get("usable_lanes"), [self._key(self.healthy)])
        holds = result.get("held_lanes")
        self.assertIsInstance(holds, dict)
        self.assertEqual(set(holds), {self._key(broken)})
        self.assertTrue(holds[self._key(broken)])
        for output in (stderr.getvalue(), "\n".join(logs.output)):
            self.assertIn("preflight_lane_unavailable", output)
            self.assertNotIn(TOKEN, output)
        return result

    @contextlib.contextmanager
    def _server(self, lanes, *, sandbox="bwrap", tokens=None):
        self.serial += 1
        directory = self.base / ("server-" + str(self.serial))
        directory.mkdir()
        config = directory / "config.json"
        config.write_text(json.dumps({"lanes": lanes}), encoding="utf-8")

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        env = {**self.env, "SOV_AGENT_SANDBOX": sandbox}
        command = [
            sys.executable, "-W", "error", "-m", "sov_agent_lite.cli",
            "serve", "--host", "127.0.0.1", "--port", str(port),
            "--db", str(directory / "calls.db"),
            "--config", str(config),
            "--tokens-file", str(tokens or self.tokens),
        ]
        with tempfile.TemporaryFile(mode="w+b") as output:
            proc = subprocess.Popen(
                command, cwd=str(ROOT), env=env,
                stdin=subprocess.DEVNULL,
                stdout=output, stderr=output,
            )
            try:
                yield proc, port, output
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    @staticmethod
    def _output(output):
        output.seek(0)
        return output.read().decode("utf-8", errors="replace")

    @staticmethod
    def _request(port, method, path, payload=None):
        connection = http.client.HTTPConnection(
            "127.0.0.1", port, timeout=2
        )
        headers = {"Authorization": "Bear" + "er " + TOKEN}
        body = None
        if payload is not None:
            body = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def _ready(self, proc, port):
        import socket

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return False
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.1)
                connected = sock.connect_ex(("127.0.0.1", port)) == 0
            if connected:
                status, _body = self._request(port, "GET", "/health")
                if status == 200:
                    return True
            time.sleep(0.025)
        return False

    def _exercise_server(self, broken):
        with self._server([self.healthy, broken]) as (proc, port, output):
            ready = self._ready(proc, port)
            self.assertTrue(ready, "expected degraded cli serve startup")
            self.assertIsNone(proc.poll())

            status, _body = self._request(port, "GET", "/health")
            self.assertEqual(status, 200)
            status, body = self._request(port, "GET", "/v1/capacity")
            self.assertEqual(status, 200)
            lanes = json.loads(body)["lanes"]
            self.assertFalse(lanes[self._key(self.healthy)]["held"])
            held = lanes[self._key(broken)]
            self.assertTrue(held["held"])
            self.assertTrue(held.get("hold_reason"))

            status, body = self._request(
                port, "POST", "/v1/calls",
                {"prompt": "Reply PREFLIGHT_OK",
                 "input_tiers": ["external_ok"],
                 "wait_s": 5.0,
                 "select": {name: self.healthy[name]
                            for name in ("client", "service", "model")}},
            )
            self.assertEqual(status, 200)
            payload = json.loads(body)
            self.assertEqual(payload.get("state"), "done")
            self.assertIn("PREFLIGHT_OK", payload.get("answer", ""))

            # This exercises RouterStore dispatch through the real server.
            status, _body = self._request(
                port, "POST", "/v1/calls",
                {"prompt": "Reply PREFLIGHT_OK",
                 "input_tiers": ["external_ok"],
                 "wait_s": 5.0,
                 "select": {name: broken[name]
                            for name in ("client", "service", "model")}},
            )
            self.assertEqual(status, 503)

            # No selector must also exclude the held lane.
            status, body = self._request(
                port, "POST", "/v1/calls",
                {"prompt": "Reply PREFLIGHT_OK",
                 "input_tiers": ["external_ok"],
                 "wait_s": 5.0},
            )
            self.assertEqual(status, 200)
            payload = json.loads(body)
            self.assertEqual(payload.get("state"), "done")
            self.assertIn("PREFLIGHT_OK", payload.get("answer", ""))

            diagnostics = self._output(output)
            self.assertIn("preflight_lane_unavailable", diagnostics)
            self.assertNotIn(TOKEN, diagnostics)

    def _refused_server(self, lanes, **options):
        with self._server(lanes, **options) as (proc, _port, output):
            try:
                code = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.fail("cli serve did not refuse startup")
            self.assertNotEqual(code, 0)
            diagnostics = self._output(output)
            self.assertIn("preflight_failed", diagnostics)
            self.assertNotIn(TOKEN, diagnostics)

    def test_degraded_startup_dispatch_and_fail_closed_boundaries(self):
        # BASE must fail here with AssertionError, before any new API access.
        # Keep unchanged refusal checks in this same behavioral regression.
        self._exercise_server(self.missing_key)
        self._degraded([self.healthy, self.missing_key], self.missing_key)

        self._degraded(
            [self.healthy, self.missing_binary], self.missing_binary
        )
        self._exercise_server(self.missing_binary)

        # Isolate reachability failure from missing credentials.
        key = self.base / "synthetic-api-key"
        key.write_text("synthetic-provider-value", encoding="utf-8")
        key.chmod(0o600)
        unreachable = {
            **self.missing_key,
            "model": "unreachable",
            "api_key_file": str(key),
        }
        self._degraded(
            [self.healthy, unreachable], unreachable,
            openrouter_probe=lambda _url, _timeout: False,
        )

        broken = [self.missing_binary, self.missing_key]
        with self.assertRaises(PreflightError):
            self._preflight(broken)
        self._refused_server(broken)

        with patch.dict(os.environ, {"SOV_AGENT_SANDBOX": "none"}):
            with self.assertRaises(PreflightError):
                self._preflight([self.healthy])
        self._refused_server([self.healthy], sandbox="none")

        with self.assertRaises(PreflightError):
            self._preflight(
                [self.healthy], tokens={},
                tokens_file=str(self.empty_tokens),
            )
        self._refused_server([self.healthy], tokens=self.empty_tokens)

        vendor = {**self.healthy, "client": "codex"}
        with self.assertRaisesRegex(PreflightError, "missing bwrap"):
            self._preflight(
                [vendor],
                which=lambda name: None if name == "bwrap"
                else sys.executable,
            )

        # Exercise global DSN validation without opening any database.
        with self.assertRaises(PreflightError):
            self._preflight(
                [self.healthy],
                dsn_file=str(self.base / "absent-synthetic-dsn"),
            )


if __name__ == "__main__":
    unittest.main()
