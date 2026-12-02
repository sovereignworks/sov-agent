import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class StartupPreflightAttackTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self._processes = []
        self.addCleanup(self._cleanup_processes)
        self.valid_tokens = self._write_secret(
            self.root / "valid-tokens.json",
            json.dumps({"tok-preflight-1": "tester"}),
        )

    @staticmethod
    def _close_pipes(proc):
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def _cleanup_processes(self):
        for proc in list(self._processes):
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            finally:
                self._close_pipes(proc)
        self._processes.clear()

    def _write_executable(self, path, body="#!/bin/sh\nexit 0\n"):
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        return path

    def _write_secret(self, path, content):
        path.write_text(content, encoding="utf-8")
        path.chmod(0o400)
        return path

    def _write_config(self, name, lanes, extra=None):
        payload = {"lanes": lanes, "aliases": {}}
        if extra:
            payload.update(extra)
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _codex_lane(self):
        return {
            "id": "codex-main",
            "name": "codex-main",
            "lane_id": "codex-main",
            "client": "codex",
            "service": "openai-sub",
            "model": "gpt-6-astra",
            "family": "openai",
            "binary": "codex",
            "enabled": True,
        }

    def _openrouter_lane(self, endpoint_url, api_key_file):
        return {
            "id": "openrouter-main",
            "name": "openrouter-main",
            "lane_id": "openrouter-main",
            "client": "openrouter",
            "service": "openrouter",
            "model": "openai/gpt-4o-mini",
            "family": "openrouter",
            "endpoint_url": endpoint_url,
            "api_key_file": str(api_key_file),
            "enabled": True,
        }

    def _env(self, path_value):
        env = os.environ.copy()
        for key in (
            "CREDENTIALS_DIRECTORY",
            "SOV_AGENT_DSN_FILE",
            "SOV_AGENT_SANDBOX",
            "SOV_AGENT_TOKENS_FILE",
        ):
            env.pop(key, None)
        env["PATH"] = str(path_value)
        repo_root = str(Path(__file__).resolve().parent.parent)
        existing_pythonpath = env.get("PYTHONPATH")
        if existing_pythonpath:
            env["PYTHONPATH"] = (
                f"{repo_root}{os.pathsep}{existing_pythonpath}"
            )
        else:
            env["PYTHONPATH"] = repo_root
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _serve_command(self, config_path, port, tokens_file=None):
        command = [
            sys.executable,
            "-W",
            "error",
            "-m",
            "sov_agent_lite.cli",
            "serve",
            "--db",
            str(self.root / "agent.db"),
            "--config",
            str(config_path),
            "--port",
            str(port),
        ]
        command.extend(
            [
                "--tokens-file",
                str(self.valid_tokens if tokens_file is None else tokens_file),
            ]
        )
        return command

    def _start_serve(self, command, env):
        proc = subprocess.Popen(
            command,
            cwd=str(self.root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._processes.append(proc)
        return proc

    def _start_stub_server(self, port):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *_args):
                return

        stub = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        thread = threading.Thread(target=stub.serve_forever, daemon=True)
        thread.start()
        return stub, thread

    def _stop_stub_server(self, stub, thread):
        stub.shutdown()
        stub.server_close()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())

    def _assert_refused(self, command, env, expected_error, port=None):
        proc = self._start_serve(command, env)
        returncode = None
        stderr = ""
        try:
            deadline = time.monotonic() + 2.5
            while proc.poll() is None:
                if port is not None:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                        probe.settimeout(1)
                        self.assertNotEqual(
                            probe.connect_ex(("127.0.0.1", port)),
                            0,
                            f"port {port} accepted a connection during/after refused startup",
                        )
                if time.monotonic() >= deadline:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    finally:
                        self._close_pipes(proc)
                    self.fail("cli serve did not refuse startup on preflight failure")
                time.sleep(0.02)
            returncode = proc.poll()
            try:
                _stdout, stderr = proc.communicate(timeout=5)
            finally:
                self._close_pipes(proc)
        finally:
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            finally:
                self._close_pipes(proc)
        if port is not None:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(1)
                self.assertNotEqual(
                    probe.connect_ex(("127.0.0.1", port)),
                    0,
                    f"port {port} accepted a connection during/after refused startup",
                )
        self.assertNotEqual(returncode, 0)
        self.assertIn(expected_error, stderr)
        return stderr

    def _health_status(self, port):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            response.read()
            return int(response.status)
        finally:
            connection.close()

    def _assert_starts(self, command, env, port):
        proc = self._start_serve(command, env)
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                try:
                    _stdout, stderr = proc.communicate(timeout=5)
                finally:
                    self._close_pipes(proc)
                self.fail(f"cli serve exited before health check: {stderr}")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                ready = probe.connect_ex(("127.0.0.1", port)) == 0
            if not ready:
                time.sleep(0.1)
                continue
            status = self._health_status(port)
            self.assertEqual(status, 200)
            return proc
        self._terminate(proc)
        self.fail("cli serve did not expose /health")

    def _terminate(self, proc):
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
                self._close_pipes(proc)
                self.fail("cli serve did not terminate after SIGTERM")
            self.assertIsNotNone(proc.poll())
        finally:
            self._close_pipes(proc)

    def test_missing_bwrap_refuses_cli_serve_and_present_bwrap_starts(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self._write_executable(bin_dir / "codex")
        config = self._write_config("codex-config.json", [self._codex_lane()])
        env = self._env(bin_dir)

        refused_port = _free_port()
        self._assert_refused(
            self._serve_command(config, refused_port),
            env,
            "preflight_failed: missing bwrap",
            port=refused_port,
        )

        self._write_executable(bin_dir / "bwrap")
        started_port = _free_port()
        proc = self._assert_starts(
            self._serve_command(config, started_port),
            env,
            started_port,
        )
        try:
            self.assertEqual(self._health_status(started_port), 200)
        finally:
            self._terminate(proc)

    def test_missing_lane_binary_refuses_cli_serve(self):
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        self._write_executable(bin_dir / "bwrap")
        config = self._write_config("missing-codex-config.json", [self._codex_lane()])
        refused_port = _free_port()
        stderr = self._assert_refused(
            self._serve_command(config, refused_port),
            self._env(bin_dir),
            "preflight_failed: missing lane binary: codex",
            port=refused_port,
        )
        self.assertIn("preflight_failed: missing lane binary: codex", stderr)

    def test_empty_or_missing_credential_files_refuse_cli_serve(self):
        empty_tokens = self._write_secret(
            self.root / "tokens.txt",
            "   \n",
        )
        no_lane_config = self._write_config("no-lanes.json", [])
        refused_port = _free_port()
        stderr = self._assert_refused(
            self._serve_command(
                no_lane_config,
                refused_port,
                tokens_file=empty_tokens,
            ),
            self._env(os.environ.get("PATH", "")),
            "preflight_failed: empty tokens credential file",
            port=refused_port,
        )
        self.assertIn("preflight_failed: empty tokens credential file", stderr)

        missing_credential = self.root / "missing-credential.txt"
        missing_config = self._write_config(
            "missing-credential.json",
            [],
            {"credential_files": [str(missing_credential)]},
        )
        refused_port = _free_port()
        self._assert_refused(
            self._serve_command(missing_config, refused_port),
            self._env(os.environ.get("PATH", "")),
            "preflight_failed: credential: missing credential file",
            port=refused_port,
        )

        empty_credential = self._write_secret(
            self.root / "empty-credential.txt",
            "",
        )
        empty_config = self._write_config(
            "empty-credential.json",
            [],
            {"credential_files": [str(empty_credential)]},
        )
        refused_port = _free_port()
        self._assert_refused(
            self._serve_command(empty_config, refused_port),
            self._env(os.environ.get("PATH", "")),
            "preflight_failed: credential: empty credential file",
            port=refused_port,
        )

        non_list_config = self._write_config(
            "non-list-credential.json",
            [],
            {"credential_files": "/tmp/foo"},
        )
        refused_port = _free_port()
        self._assert_refused(
            self._serve_command(non_list_config, refused_port),
            self._env(os.environ.get("PATH", "")),
            "preflight_failed: invalid credential_files config",
            port=refused_port,
        )

        stub_port = _free_port()
        endpoint = f"http://127.0.0.1:{stub_port}/api/v1/models"
        stub, thread = self._start_stub_server(stub_port)
        try:
            missing_key = self.root / "missing-openrouter-key.txt"
            missing_key_config = self._write_config(
                "openrouter-missing-key.json",
                [self._openrouter_lane(endpoint, missing_key)],
            )
            refused_port = _free_port()
            self._assert_refused(
                self._serve_command(missing_key_config, refused_port),
                self._env(os.environ.get("PATH", "")),
                "preflight_failed: openrouter_api_key: missing credential file",
                port=refused_port,
            )

            empty_key = self._write_secret(
                self.root / "empty-openrouter-key.txt",
                " \n",
            )
            empty_key_config = self._write_config(
                "openrouter-empty-key.json",
                [self._openrouter_lane(endpoint, empty_key)],
            )
            refused_port = _free_port()
            self._assert_refused(
                self._serve_command(empty_key_config, refused_port),
                self._env(os.environ.get("PATH", "")),
                "preflight_failed: openrouter_api_key: empty credential file",
                port=refused_port,
            )
        finally:
            self._stop_stub_server(stub, thread)

    def test_openrouter_unreachable_refuses_cli_serve_and_reachable_starts(self):
        api_key = self._write_secret(
            self.root / "openrouter-key.txt",
            "test-openrouter-key\n",
        )
        dead_port = _free_port()
        endpoint = f"http://127.0.0.1:{dead_port}/api/v1/models"
        config = self._write_config(
            "openrouter-config.json",
            [self._openrouter_lane(endpoint, api_key)],
        )
        env = self._env(os.environ.get("PATH", ""))

        refused_port = _free_port()
        self._assert_refused(
            self._serve_command(config, refused_port),
            env,
            "preflight_failed: openrouter unreachable",
            port=refused_port,
        )

        stub, thread = self._start_stub_server(dead_port)
        try:
            started_port = _free_port()
            proc = self._assert_starts(
                self._serve_command(config, started_port),
                env,
                started_port,
            )
            try:
                self.assertEqual(self._health_status(started_port), 200)
            finally:
                self._terminate(proc)
        finally:
            self._stop_stub_server(stub, thread)


if __name__ == "__main__":
    unittest.main()
