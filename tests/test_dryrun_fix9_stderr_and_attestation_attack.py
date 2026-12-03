"""Fix9 regression tests: stderr handling, truncation, vendor lane
stderr classification, and call attestation privacy.

These tests use real subprocesses and a real HTTP server.  The only
patch applied to the vendor path replaces ``_sandbox_argv`` with an
identity wrapper so ``run_subprocess_adapter`` still executes the real
CLI script; this avoids nested-``bwrap`` failures in CI containers
while keeping every other part of the subprocess path real.
"""

import dataclasses
import http.client
import inspect
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import sov_agent_lite.vendor_adapters as vendor_adapters
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import execute_vendor_lane, run_subprocess_adapter

_MASKED_ANSWER = "vendor-answer"
_TOKENS = {"token-a": "A", "token-review": "sovworks-review"}
_SENSITIVE_KEYS = (
    "prompt",
    "answer",
    "error",
    "caller",
    "session_id",
    "request_hash",
    "idempotency_key",
)


def _result_answer(result):
    for key in ("answer", "output", "stdout", "text"):
        value = result.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _result_stderr(result):
    for key in ("stderr", "stderr_text", "stderr_output"):
        value = result.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _executor(lane, prompt, *args, **kwargs):
    if "FAILED_SECRET_PROMPT_222" in str(prompt):
        return {
            "ok": False,
            "state": "failed",
            "answer": "",
            "error": "FAILED_SECRET_ERROR_444",
            "session_id": "sess_fail_333",
        }
    return {
        "ok": True,
        "state": "done",
        "answer": "SECRET_ANSWER_TOKEN_999",
        "error": "NOISY_EXECUTOR_WARNING_888",
        "session_id": "sess_secret_777",
    }


def _make_lane(client, family, binary=None):
    values = {
        "key": f"{client}/{family}/test-model",
        "name": f"{client}-{family}",
        "client": client,
        "kind": client,
        "service": family,
        "model": "test-model",
        "family": family,
        "review_tier": "top",
        "tier": "top",
        "alias": f"{client}-{family}",
        "binary": binary or "",
        "binary_path": binary or "",
        "is_local": False,
        "local": False,
    }
    if dataclasses.is_dataclass(LaneSpec):
        kwargs = {}
        for field in dataclasses.fields(LaneSpec):
            if field.name in values:
                kwargs[field.name] = values[field.name]
            elif field.default is dataclasses.MISSING and field.default_factory is dataclasses.MISSING:
                kwargs[field.name] = False if "local" in field.name else ""
        return LaneSpec(**kwargs)
    return LaneSpec(**values)


def _make_store(lanes):
    params = inspect.signature(RouterStore).parameters
    kwargs = {}
    for name in ("executor", "execute_lane", "lane_executor", "execute", "runner"):
        if name in params:
            kwargs[name] = _executor
            break
    return RouterStore(":memory:", lanes, **kwargs)


def _make_server(store):
    params = inspect.signature(create_server).parameters
    kwargs = {}
    if "host" in params:
        kwargs["host"] = "127.0.0.1"
    if "port" in params:
        kwargs["port"] = 0
    for name in ("tokens", "token_map", "auth_tokens", "token_to_caller", "callers"):
        if name in params:
            kwargs[name] = dict(_TOKENS)
            break
    store_param = None
    for name in ("store", "router", "router_store", "app"):
        if name in params:
            store_param = name
            break
    if store_param is not None:
        server = create_server(**{store_param: store, **kwargs})
    else:
        server = create_server(store, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _request(port, method, path, token=None, payload=None):
    headers = {}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bear" + "er " + token
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    status = response.status
    conn.close()
    if raw.startswith(b"{") or raw.startswith(b"["):
        parsed = json.loads(raw.decode("utf-8"))
    elif raw:
        parsed = {"text": raw.decode("utf-8", "replace")}
    else:
        parsed = {}
    return status, parsed


def _write_script(directory, name, stdout_text, stderr_text, exit_code=0):
    script = Path(directory) / name
    lines = [
        "#!/usr/bin/env python3",
        "import sys",
        f"sys.stdout.write({stdout_text!r})",
        "sys.stdout.flush()",
        f"sys.stderr.write({stderr_text!r})",
        "sys.stderr.flush()",
        f"raise SystemExit({int(exit_code)})",
        "",
    ]
    script.write_text("\n".join(lines), encoding="utf-8")
    script.chmod(0o755)
    return script


class TestDryRunFix9StderrAndAttestationAttack(unittest.TestCase):
    def _start_server(self, lanes):
        def _executor(lane, prompt, *args, **kwargs):
            if "FAILED_SECRET" not in prompt:
                result = run_subprocess_adapter([sys.executable, "-c", "import sys; sys.stdout.write('SECRET_ANSWER_TOKEN_999'); sys.stderr.write('NOISY_EXECUTOR_WARNING_888\\n')"], "", timeout_s=10.0)
                result["session_id"] = "sess_secret_777"
                return result
            return {"ok": False, "state": "failed", "answer": "", "error": "FAILED_SECRET_ERROR_444", "session_id": "sess_fail_333"}

        if isinstance(lanes, dict):
            for _lane in lanes.values():
                if isinstance(_lane, dict) and "executor" in _lane:
                    _lane["executor"] = _executor
                elif hasattr(_lane, "executor"):
                    _lane.executor = _executor
        elif lanes:
            for _lane in lanes:
                if isinstance(_lane, dict) and "executor" in _lane:
                    _lane["executor"] = _executor
                elif hasattr(_lane, "executor"):
                    _lane.executor = _executor

        store = _make_store(lanes)
        if hasattr(store, "executor"):
            store.executor = _executor
        elif hasattr(store, "_executor"):
            store._executor = _executor
        server = _make_server(store)

        def _close(server=server):
            server.shutdown()
            server.server_close()

        self.addCleanup(_close)
        return store, server.server_address[1]

    # (a) Exit 0 with stderr warnings, including stderr larger than
    # max_stderr_bytes, is success: done, empty error, answer intact,
    # and stderr is still captured.
    # (b) Non-zero exit preserves stderr in error, and stdout larger
    # than max_stdout_bytes on exit 0 fails closed as output_truncated.
    def test_a_subprocess_stderr_handling_and_truncation_contract(self):
        warning = "warning: benign diagnostic\n"
        result = run_subprocess_adapter(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('adapter-answer'); "
                "sys.stdout.flush(); sys.stderr.write('warning: benign diagnostic\\n')",
            ],
            "",
            timeout_s=10.0,
            on_spawn=None,
        )
        self.assertIs(result["ok"], True)
        self.assertEqual(result["state"], "done")
        self.assertEqual(result["error"], "")
        self.assertIn("adapter-answer", _result_answer(result))
        self.assertIn(warning.strip(), _result_stderr(result))

        big_stderr = "w" * 4096
        oversized = run_subprocess_adapter(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('adapter-answer'); "
                f"sys.stdout.flush(); sys.stderr.write('w' * 4096)",
            ],
            "",
            timeout_s=10.0,
            on_spawn=None,
            max_stderr_bytes=64,
        )
        self.assertIs(oversized["ok"], True)
        self.assertEqual(oversized["state"], "done")
        self.assertEqual(oversized["error"], "")
        self.assertIn("adapter-answer", _result_answer(oversized))
        captured = _result_stderr(oversized)
        self.assertTrue(captured)
        self.assertIn("w", captured)
        self.assertLessEqual(len(oversized["stderr"]), 64)

        failed = run_subprocess_adapter(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('partial'); sys.stdout.flush(); "
                "sys.stderr.write('real failure reason\\n'); sys.stderr.flush(); "
                "raise SystemExit(3)",
            ],
            "",
            timeout_s=10.0,
            on_spawn=None,
        )
        self.assertIs(failed["ok"], False)
        self.assertEqual(failed["state"], "failed")
        self.assertIn("real failure reason", failed["error"])

        truncated = run_subprocess_adapter(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('x' * 4096); sys.stdout.flush()",
            ],
            "",
            timeout_s=10.0,
            on_spawn=None,
            max_stdout_bytes=64,
        )
        self.assertIs(truncated["ok"], False)
        self.assertEqual(truncated["state"], "failed")
        self.assertEqual(truncated["error"], "output_truncated")

    # (c) execute_vendor_lane over a real subprocess script.  Only
    # _sandbox_argv is patched, to an identity wrapper returning
    # (argv, {}), so run_subprocess_adapter executes the real script.
    def test_b_execute_vendor_lane_stderr_and_agy_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = _write_script(
                tmp, "vendor_cli.py", "vendor-answer\n", "warning: benign vendor diagnostic\n", 0
            )
            lane = {
                "client": "codex",
                "model": "test-model",
                "service": "openai",
                "family": "openai",
                "review_tier": "top",
                "binary": str(script),
                "is_local": False,
            }
            with mock.patch.object(
                vendor_adapters,
                "_sandbox_argv",
                lambda argv, *a, **kw: (argv, {}),
            ):
                result = execute_vendor_lane(lane, "hello vendor", timeout_s=15.0)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["state"], "done")
        self.assertEqual(result["error"], "")
        self.assertIn("vendor-answer", _result_answer(result))

        with tempfile.TemporaryDirectory() as tmp:
            script = _write_script(
                tmp, "agy_cli.py", "partial-answer\n", "[agy] print timeout after 5s\n", 0
            )
            lane = {
                "client": "agy",
                "model": "test-model",
                "service": "openai",
                "family": "openai",
                "review_tier": "top",
                "binary": str(script),
                "is_local": False,
            }
            with mock.patch.object(
                vendor_adapters,
                "_sandbox_argv",
                lambda argv, *a, **kw: (argv, {}),
            ):
                result = execute_vendor_lane(lane, "hello agy", timeout_s=15.0)
        self.assertIs(result["ok"], False)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], "agy_print_timeout")

    # (d) Live HTTP server backed by a real RouterStore: persistence,
    # attestation visibility and redaction, auth, 404 handling, and
    # exclude_family routing.
    def test_c_live_server_attestation_privacy_and_exclude_family(self):
        openai_lane = _make_lane("openai", "openai")
        anthropic_lane = _make_lane("anthropic", "anthropic")
        store, port = self._start_server([openai_lane, anthropic_lane])

        status, run = _request(
            port,
            "POST",
            "/v1/calls",
            token="token-a",
            payload={
                "prompt": "SECRET_PROMPT_PAYLOAD_111",
                "idempotency_key": "idem_secret_555",
                "wait_s": 5.0,
                "select": {"family": "openai", "review_tier": "top"},
                "input_tiers": ["external_redacted"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(run["state"], "done")
        self.assertEqual(run["error"], "")
        cid = run["id"]

        with store.lock:
            row = store.db.execute(
                "SELECT state, error FROM runs WHERE id=?", (cid,)
            ).fetchone()
        self.assertEqual(tuple(row), ("done", ""))

        status, _body = _request(
            port, "GET", f"/v1/calls/{cid}", token="token-review"
        )
        self.assertEqual(status, 404)

        status, attestation = _request(
            port, "GET", f"/v1/calls/{cid}/attestation", token="token-review"
        )
        self.assertEqual(status, 200)
        self.assertEqual(attestation["family"], "openai")
        self.assertEqual(attestation["state"], "done")
        self.assertEqual(attestation["review_tier"], "top")
        self.assertEqual(set(attestation.keys()), {"ok", "id", "state", "lane_key", "family", "review_tier", "created_at"})
        for key in _SENSITIVE_KEYS:
            self.assertNotIn(key, attestation)
        attestation_text = json.dumps(attestation)
        for key in _SENSITIVE_KEYS:
            self.assertNotIn(f'"{key}"', attestation_text)
        for _sensitive in ("SECRET_PROMPT_PAYLOAD_111", "SECRET_ANSWER_TOKEN_999", "NOISY_EXECUTOR_WARNING_888", "sess_secret_777", "idem_secret_555", "sovworks-run", "token-a"):
            self.assertNotIn(_sensitive, attestation_text)

        status, _body = _request(port, "GET", f"/v1/calls/{cid}/attestation")
        self.assertEqual(status, 401)

        status, _body = _request(
            port, "GET", "/v1/calls/no-such-call/attestation", token="token-review"
        )
        self.assertEqual(status, 404)

        status, _body = _request(
            port, "GET", f"/v1/calls/{cid}/attestation/extra", token="token-review"
        )
        self.assertEqual(status, 404)

        status, _body = _request(
            port, "GET", f"/v1/calls/{cid}/sub/attestation", token="token-review"
        )
        self.assertEqual(status, 404)

        status, routed = _request(
            port,
            "POST",
            "/v1/calls",
            token="token-a",
            payload={
                "prompt": "route away from openai",
                "wait_s": 5.0,
                "select": {"review_tier": "top"},
                "exclude_family": "openai",
                "input_tiers": ["external_redacted"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(routed["family"], "anthropic")
        self.assertEqual(routed["state"], "done")
        self.assertEqual(routed["error"], "")

        status, fail_run = _request(
            port,
            "POST",
            "/v1/calls",
            token="token-a",
            payload={
                "prompt": "FAILED_SECRET_PROMPT_222",
                "idempotency_key": "idem_fail_666",
                "wait_s": 5.0,
                "select": {"family": "openai", "review_tier": "top"},
                "input_tiers": ["external_redacted"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(fail_run["state"], "failed")
        status, att_fail = _request(
            port, "GET", f"/v1/calls/{fail_run['id']}/attestation", token="token-review"
        )
        self.assertEqual(status, 200)
        self.assertEqual(att_fail["state"], "failed")
        self.assertEqual(set(att_fail.keys()), {"ok", "id", "state", "lane_key", "family", "review_tier", "created_at"})
        att_fail_text = json.dumps(att_fail)
        for _sensitive in ("FAILED_SECRET_PROMPT_222", "FAILED_SECRET_ERROR_444", "sess_fail_333", "idem_fail_666", "SECRET_PROMPT_PAYLOAD_111", "SECRET_ANSWER_TOKEN_999", "NOISY_EXECUTOR_WARNING_888", "sess_secret_777", "idem_secret_555", "sovworks-run", "token-a"):
            self.assertNotIn(_sensitive, att_fail_text)

        _store, port = self._start_server([_make_lane("openai", "openai")])
        status, _body = _request(
            port,
            "POST",
            "/v1/calls",
            token="token-a",
            payload={
                "prompt": "route away from openai",
                "select": {"review_tier": "top"},
                "exclude_family": "openai",
                "input_tiers": ["external_redacted"],
            },
        )
        self.assertEqual(status, 503)


if __name__ == "__main__":
    unittest.main()
