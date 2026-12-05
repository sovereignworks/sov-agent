import http.client
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from sov_agent_lite import cli
from sov_agent_lite.router import RouterStore, _NoCapacity


def lane_config(service, model, family, explicit_only):
    binary = shlex.quote(sys.executable) + " -c " + shlex.quote("print('ok')")
    return {
        "client": "probe-cli",
        "service": service,
        "model": model,
        "family": family,
        "review_tier": "standard",
        "capabilities": ["work"],
        "workers": 2,
        "binary": binary,
        "explicit_only": explicit_only,
    }


def write_config(path, lanes, aliases):
    path.write_text(
        json.dumps({"lanes": lanes, "aliases": aliases}),
        encoding="utf-8",
    )


def request_json(connection, method, path, headers=None, payload=None):
    headers = dict(headers or {})
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    connection.request(method, path, body=body, headers=headers)
    with connection.getresponse() as response:
        raw = response.read()
        return response.status, json.loads(raw)


def lanes_by_key(capacity):
    lanes = capacity["lanes"]
    if isinstance(lanes, dict):
        return lanes
    return {lane.get("lane_key", lane.get("key")): lane for lane in lanes}


def stop_server(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


class ExplicitOnlyLaneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.lane_configs = [
            dict(lane_config("probe", "regular-model", "claude", False), workers=1),
            dict(lane_config("probe", "claude-sonnet-5-5", "claude", True), workers=1),
        ]
        self.config_path = self.base / "config.json"
        write_config(self.config_path, self.lane_configs, {})
        lanes, *_ = cli._load_config(self.config_path)
        self.regular, self.reserved = lanes

    def _start_server(self, config_path):
        host = "127.0.0.1"
        token = "explicit-only-test-token"
        tokens_path = self.base / "tokens.json"
        tokens_path.write_text(json.dumps({token: "tester"}), encoding="utf-8")
        os.chmod(tokens_path, 0o400)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind((host, 0))
            port = reservation.getsockname()[1]

        log_path = self.base / "serve.log"
        log_handle = log_path.open("wb")
        self.addCleanup(log_handle.close)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sov_agent_lite.cli",
                "serve",
                "--db",
                str(self.base / "db.sqlite3"),
                "--config",
                str(config_path),
                "--tokens-file",
                str(tokens_path),
                "--host",
                host,
                "--port",
                str(port),
            ],
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )
        self.addCleanup(stop_server, proc)

        ready = False
        for _ in range(100):
            if proc.poll() is not None:
                log = log_path.read_text(encoding="utf-8", errors="replace")
                self.fail(f"cli serve exited with status {proc.returncode}\n{log}")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.1)
                ready = probe.connect_ex((host, port)) == 0
            if ready:
                break
            time.sleep(0.1)

        self.assertTrue(ready, f"cli serve did not listen on {host}:{port}")
        connection = http.client.HTTPConnection(host, port, timeout=10)
        self.addCleanup(connection.close)
        return connection, {"Authorization": f"Bearer {token}"}

    def test_capacity_reports_explicit_only_for_each_lane(self):
        connection, headers = self._start_server(self.config_path)
        status, body = request_json(connection, "GET", "/v1/capacity", headers)
        self.assertEqual(status, 200, body)
        lanes = lanes_by_key(body)
        self.assertIs(lanes[self.regular.key].get("explicit_only"), False)
        self.assertIs(lanes[self.reserved.key].get("explicit_only"), True)

    def test_explicit_only_requires_boolean(self):
        bad_path = self.base / "bad-config.json"
        for invalid in (None, 0, 1, "false", "true"):
            lanes = [
                self.lane_configs[0],
                dict(self.lane_configs[1], explicit_only=invalid),
            ]
            write_config(bad_path, lanes, {})
            with self.assertRaises(ValueError) as raised:
                cli._load_config(bad_path)
            self.assertEqual(str(raised.exception), "invalid_explicit_only")

    def test_implicit_selectors_cannot_fall_through_to_reserved_lane(self):
        store = RouterStore(
            str(self.base / "db.sqlite3"),
            [self.regular, self.reserved],
            aliases={
                "family-only": {"family": "claude"},
                "reserved": {"model": self.reserved.model},
            },
        )
        self.addCleanup(store.close)
        caller = "tester"
        input_tiers = ("external_ok",)

        with patch.object(store.pool, "submit"):
            status, run = store.submit_call(caller, "hi", input_tiers=input_tiers)
            self.assertEqual((status, run["lane_key"]), (202, self.regular.key))

            for selector in (
                None,
                {},
                {"capability": "work"},
                {"review_tier": "standard"},
                {"family": "claude"},
                {"client": "probe-cli"},
                {"service": "probe"},
                {"is_local": False},
                {"alias": "family-only"},
                {"model": self.regular.model},
                {"model": ""},
            ):
                with self.subTest(selector=selector):
                    with self.assertRaises(_NoCapacity) as raised:
                        store.submit_call(
                            caller, "hi", select=selector, input_tiers=input_tiers
                        )
                    self.assertEqual(str(raised.exception), "no_capacity_or_budget")

        for selector in (
            {"model": self.reserved.model},
            {"alias": "reserved"},
        ):
            with self.subTest(selector=selector):
                explicit_store = RouterStore(
                    ":memory:",
                    [self.regular, self.reserved],
                    aliases={"reserved": {"model": self.reserved.model}},
                )
                self.addCleanup(explicit_store.close)
                with patch.object(explicit_store.pool, "submit"):
                    status, run = explicit_store.submit_call(
                        caller, "hi", select=selector, input_tiers=input_tiers
                    )
                    self.assertEqual((status, run["lane_key"]), (202, self.reserved.key))
                    explicit_store.cancel_run(run["id"], caller=caller)

    def test_cli_serve_boot_check_explicit_only_routing(self):
        config_path = self.base / "boot-config.json"
        write_config(
            config_path,
            [
                lane_config("probe-alpha", "alpha-model", "alpha", False),
                lane_config("probe-beta", "beta-reserved-model", "beta", True),
            ],
            {"reserved-beta": {"model": "beta-reserved-model"}},
        )
        configured_lanes, *_ = cli._load_config(config_path)
        alpha, beta = configured_lanes
        alpha_key, beta_key = alpha.key, beta.key
        connection, headers = self._start_server(config_path)

        connection.request("GET", "/health")
        with connection.getresponse() as response:
            response.read()
            self.assertEqual(response.status, 200)

        status, body = request_json(connection, "GET", "/v1/capacity", headers)
        self.assertEqual(status, 200, body)
        lanes = lanes_by_key(body)
        self.assertIs(lanes[alpha_key].get("explicit_only"), False)
        self.assertIs(lanes[beta_key].get("explicit_only"), True)

        call = {"prompt": "hi", "input_tiers": ["external_ok"], "wait_s": 10}
        status, body = request_json(
            connection,
            "POST",
            "/v1/calls",
            headers,
            dict(call, select={"family": "beta"}),
        )
        self.assertIn(status, (429, 503), body)

        for selector in (
            {"model": "beta-reserved-model"},
            {"alias": "reserved-beta"},
        ):
            status, body = request_json(
                connection,
                "POST",
                "/v1/calls",
                headers,
                dict(call, select=selector),
            )
            self.assertEqual(status, 200, (selector, body))
            self.assertEqual(body.get("state"), "done", (selector, body))
            self.assertEqual(body.get("lane_key"), beta_key, (selector, body))


if __name__ == "__main__":
    unittest.main()
