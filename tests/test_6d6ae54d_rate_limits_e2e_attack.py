import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

AUTH = "Bear" + "er "
ALICE = "tok-alice-6d6ae54d"
BOB = "tok-bob-6d6ae54d"


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _lane(sleep_s=0.0, workers=1):
    if sleep_s:
        code = f"import time; time.sleep({sleep_s}); print('ok')"
    else:
        code = "print('ok')"
    binary = sys.executable + ' -c "' + code + '"'
    return {
        "client": "cli",
        "service": "local",
        "model": "local",
        "family": "local",
        "workers": workers,
        "binary": binary,
    }


def _request(port, token, payload=None, method="POST", path="/v1/calls"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        body = json.dumps(payload) if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = AUTH + token
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, json.loads(raw) if raw else {}
    finally:
        conn.close()


def _state(payload):
    run = payload.get("run") if isinstance(payload.get("run"), dict) else payload
    return run.get("state")


class RateLimitsE2EAttackTest(unittest.TestCase):
    def _write_files(self, tmp, rate_limits, sleep_s=0.0, workers=1):
        work = Path(tempfile.mkdtemp(dir=tmp))
        cfg = work / "config.json"
        cfg.write_text(json.dumps({
            "lanes": [_lane(sleep_s, workers=workers)],
            "rate_limits": rate_limits,
        }), encoding="utf-8")
        tokens = work / "tokens.txt"
        tokens.write_text(f"{ALICE}:alice,{BOB}:bob", encoding="utf-8")
        os.chmod(tokens, 0o400)
        return cfg, tokens

    def _start(self, tmp, cfg, tokens):
        port = _free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "sov_agent_lite.cli", "serve",
             "--db", str(Path(tmp) / "db.sqlite3"),
             "--config", str(cfg), "--tokens-file", str(tokens),
             "--host", "127.0.0.1", "--port", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            with socket.socket() as sock:
                ready = sock.connect_ex(("127.0.0.1", port)) == 0
            if ready:
                status, _, payload = _request(
                    port, None, method="GET", path="/health")
                if status == 200 and payload.get("ok") is True:
                    return proc, port
            time.sleep(0.1)
        self._stop(proc)
        raise AssertionError("server did not start")

    def _stop(self, proc):
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()

    def test_rpm_limit_and_unconfigured_caller(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, tokens = self._write_files(
                tmp, {"alice": {"rpm": 1, "max_in_flight": 1}})
            proc, port = self._start(tmp, cfg, tokens)
            try:
                s1, _, p1 = _request(port, ALICE, {"prompt": "hi", "wait_s": 5, "input_tiers": ["external_ok"]})
                self.assertEqual(s1, 200)
                self.assertEqual(_state(p1), "done")
                s2, h2, p2 = _request(port, ALICE, {"prompt": "hi", "wait_s": 5, "input_tiers": ["external_ok"]})
                self.assertEqual(s2, 429)
                self.assertEqual(p2.get("ok"), False)
                self.assertEqual(p2.get("error"), "rate_cap")
                self.assertGreater(float(p2.get("retry_after_s", 0)), 0)
                self.assertIn("retry-after", h2)
                self.assertGreaterEqual(int(h2["retry-after"]), 1)
                s3, _, p3 = _request(port, BOB, {"prompt": "hi", "wait_s": 5, "input_tiers": ["external_ok"]})
                self.assertEqual(s3, 403)
                self.assertEqual(p3.get("ok"), False)
                self.assertEqual(p3.get("error"), "caller_limit_not_configured")
            finally:
                self._stop(proc)

    def test_max_in_flight_concurrency_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg, tokens = self._write_files(
                tmp, {"alice": {"rpm": 10, "max_in_flight": 1}}, sleep_s=0.8, workers=2)
            proc, port = self._start(tmp, cfg, tokens)
            try:
                barrier = threading.Barrier(3)
                results = []
                lock = threading.Lock()

                def fire():
                    barrier.wait(timeout=10)
                    outcome = _request(
                        port, ALICE, {"prompt": "hi", "wait_s": 5, "input_tiers": ["external_ok"]})
                    with lock:
                        results.append(outcome)

                threads = [threading.Thread(target=fire) for _ in range(2)]
                for t in threads:
                    t.start()
                barrier.wait(timeout=10)
                for t in threads:
                    t.join(timeout=15)
                self.assertFalse(any(t.is_alive() for t in threads))
                self.assertEqual(len(results), 2)
                statuses = sorted(r[0] for r in results)
                self.assertIn(429, statuses)
                self.assertTrue(any(s in (200, 202) for s in statuses))
                rejected = [r for r in results if r[0] == 429]
                self.assertEqual(len(rejected), 1)
                self.assertEqual(rejected[0][2].get("ok"), False)
                self.assertEqual(rejected[0][2].get("error"), "concurrency_cap")
                self.assertGreater(float(rejected[0][2].get("retry_after_s", 0)), 0)
                self.assertIn("retry-after", rejected[0][1])
                self.assertGreaterEqual(int(rejected[0][1]["retry-after"]), 1)
                accepted = [r for r in results if r[0] in (200, 202)]
                self.assertEqual(len(accepted), 1)
            finally:
                self._stop(proc)

    def test_invalid_rate_limits_refuses_startup(self):
        from sov_agent_lite import cli
        with tempfile.TemporaryDirectory() as tmp:
            for bad in ("bad", {"alice": "bad"}, {"alice": {"rpm": 1}}, {"alice": {"rpm": -1, "max_in_flight": 1}}):
                cfg, tokens = self._write_files(tmp, bad)
                proc = subprocess.run(
                    [sys.executable, "-m", "sov_agent_lite.cli", "serve",
                     "--db", str(Path(tmp) / "db.sqlite3"),
                     "--config", str(cfg), "--tokens-file", str(tokens),
                     "--host", "127.0.0.1", "--port", str(_free_port())],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, timeout=15)
                self.assertEqual(proc.returncode, 2)
                self.assertIn('ValueError:', proc.stderr)
            for bad in ("bad", {"alice": "bad"}, {"alice": {"rpm": 1}}):
                with self.assertRaises(ValueError) as ctx:
                    cli._rate_limiter_from_config({'rate_limits': bad})
                self.assertIn('invalid rate_limits', str(ctx.exception))
            with self.assertRaises(ValueError) as ctx: cli._rate_limiter_from_config({'rate_limits': {123: {'rpm': 1, 'max_in_flight': 1}}})
            self.assertIn('invalid rate_limits', str(ctx.exception))
            from sov_agent_lite.server import create_server
            with self.assertRaises(TypeError):
                create_server(None, {ALICE: 'alice'}, rate_limiter='bad')


if __name__ == "__main__":
    unittest.main()
