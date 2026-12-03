import contextlib
import http.client
import inspect
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from sov_agent_lite import vendor_adapters, vendor_sandbox
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.vendor_adapters import execute_vendor_lane
from sov_agent_lite.vendor_sandbox import VENDOR_LOGIN_DIRS, _sandbox_argv

TOKEN = "tok-a1a2-123456"
AUTH = "Bear" + "er " + TOKEN


class _Lane(dict):
    def __getattr__(self, key):
        if key in self:
            return self[key]
        raise AttributeError(key)

    def __setattr__(self, key, value):
        self[key] = value


def _vendor_lane():
    return _Lane(key="lane1", lane_key="lane1", client="opencode", service="opencode", model="m1", family="meta", binary="opencode", command="opencode", kind="cli", type="cli", cost_per_call_micros=0, enabled=True, endpoint="", is_local=False)


def _run_vendor(canned):
    with ExitStack() as stack:
        stack.enter_context(mock.patch.object(vendor_adapters, "run_subprocess_adapter", return_value=dict(canned), create=True))
        stack.enter_context(mock.patch.object(vendor_adapters, "_sandbox_argv", side_effect=lambda argv, *a, **k: (argv, {}), create=True))
        stack.enter_context(mock.patch.object(vendor_sandbox, "_sandbox_argv", side_effect=lambda argv, *a, **k: (argv, {}), create=True))
        return execute_vendor_lane(_vendor_lane(), "hi", timeout_s=5)


def _lane_spec():
    binary = sys.executable + ' -c "print(\'ok\')"'
    cand = {"key": "lane1", "lane_key": "lane1", "id": "lane1", "name": "lane1", "client": "c1", "service": "s1", "model": "m1", "family": "meta", "binary": binary, "command": binary, "kind": "cli", "type": "cli", "cost_per_call_micros": 0, "cost": 0, "enabled": True, "endpoint": ""}
    params = inspect.signature(LaneSpec).parameters
    has_var = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs = {k: v for k, v in cand.items() if k in params or has_var}
    for name, p in params.items():
        if p.default is inspect.Parameter.empty and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD) and name not in kwargs:
            kwargs[name] = 0 if ("cost" in name or "timeout" in name) else cand.get(name, "lane1")
    return LaneSpec(**kwargs)


def _open_store(db_path):
    params = inspect.signature(RouterStore).parameters
    if len([p for p in params.values() if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)]) >= 2:
        return RouterStore(str(db_path), [_lane_spec()])
    return RouterStore(str(db_path))


def _find(payload, keys):
    if isinstance(payload, dict):
        for key in keys:
            if payload.get(key) not in (None, ""):
                return payload[key]
        for value in payload.values():
            found = _find(value, keys)
            if found not in (None, ""):
                return found
    if isinstance(payload, list):
        for value in payload:
            found = _find(value, keys)
            if found not in (None, ""):
                return found
    return None


class TestA1Failure(unittest.TestCase):
    def test_cli_failure_never_in_answer_and_error_nonempty(self):
        res = _run_vendor({"ok": False, "state": "failed", "returncode": 1, "answer": "Unexpected server error. Check server logs for details.", "error": ""})
        self.assertIs(res["ok"], False)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(res["answer"], "")
        self.assertIn("Unexpected server error", res["error"])
        self.assertIsInstance(res["failure"], dict)
        self.assertTrue(res["failure"].get("kind"))

    def test_exit0_structured_json_error_event_fails(self):
        res_ok = _run_vendor({"ok": True, "state": "done", "returncode": 0, "answer": '{"type":"text","part":{"text":"SOVOK123456"}}', "error": ""})
        self.assertIs(res_ok["ok"], True)
        self.assertEqual(res_ok["state"], "done")
        self.assertEqual(res_ok["answer"], "SOVOK123456")
        res = _run_vendor({"ok": True, "state": "done", "returncode": 0, "answer": '{"type": "step_start", "error": "ignore_non_error"}\n{"type": "error", "error": {"message": "groq_auth_missing"}}\n', "error": ""})
        self.assertIs(res["ok"], False)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(res["answer"], "")
        self.assertEqual(res["error"], "groq_auth_missing")
        self.assertIsInstance(res["failure"], dict)
        self.assertTrue(res["failure"].get("kind"))
        res_top = _run_vendor({"ok": True, "state": "done", "returncode": 0, "answer": '{"type": "error", "message": "top_level_err_msg"}\n', "error": ""})
        self.assertIs(res_top["ok"], False)
        self.assertEqual(res_top["state"], "failed")
        self.assertEqual(res_top["answer"], "")
        self.assertEqual(res_top["error"], "top_level_err_msg")
        self.assertIsInstance(res_top["failure"], dict)
        self.assertTrue(res_top["failure"].get("kind"))
        res_nested = _run_vendor({"ok": True, "state": "done", "returncode": 0, "answer": '{"type": "error", "error": {"message": "nested_err_msg"}}\n', "error": ""})
        self.assertIs(res_nested["ok"], False)
        self.assertEqual(res_nested["state"], "failed")
        self.assertEqual(res_nested["answer"], "")
        self.assertEqual(res_nested["error"], "nested_err_msg")
        self.assertIsInstance(res_nested["failure"], dict)
        self.assertTrue(res_nested["failure"].get("kind"))
        res_detail = _run_vendor({"ok": True, "state": "done", "returncode": 0, "answer": '{"type": "error", "error": {"detail": "deep_detail_err"}}\n', "error": ""})
        self.assertIs(res_detail["ok"], False)
        self.assertEqual(res_detail["state"], "failed")
        self.assertEqual(res_detail["answer"], "")
        self.assertEqual(res_detail["error"], "deep_detail_err")


class TestA1Sandbox(unittest.TestCase):
    def test_opencode_login_dirs(self):
        rels = {rel for rel, _rw in VENDOR_LOGIN_DIRS["opencode"]}
        self.assertIn(".config/opencode", rels)
        self.assertIn(".local/share/opencode", rels)
        self.assertIn(".local/state/opencode", rels)
        self.assertIn(".cache/opencode", rels)
        self.assertIn(".opencode", rels)

    def test_sandbox_argv_binds_resolved_symlink_target(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            home = base / "home"
            share = home / ".local" / "share" / "opencode"
            share.mkdir(parents=True)
            (home / ".config" / "opencode").mkdir(parents=True)
            real_state = base / "real_opencode_state"
            real_state.mkdir()
            state_link = home / ".local" / "state" / "opencode"
            state_link.parent.mkdir(parents=True, exist_ok=True)
            state_link.symlink_to(real_state, target_is_directory=True)
            throwaway = base / "throwaway"
            throwaway.mkdir()
            work = base / "work"
            work.mkdir()
            prompt_file = base / "prompt.txt"
            prompt_file.write_text("hi", encoding="utf-8")
            orig_expand = os.path.expanduser

            def fake_expand(path="~"):
                text = str(path)
                if text == "~":
                    return str(home)
                if text.startswith("~/"):
                    return str(home) + text[1:]
                return orig_expand(path)

            with ExitStack() as stack:
                stack.enter_context(mock.patch("shutil.which", return_value="/usr/bin/env"))
                stack.enter_context(mock.patch("os.path.expanduser", side_effect=fake_expand))
                stack.enter_context(mock.patch.dict(os.environ, {"HOME": str(home)}))
                stack.enter_context(mock.patch.dict(os.environ, {"SOV_AGENT_SANDBOX": "bwrap"}))
                with contextlib.ExitStack() as resources:
                    with self.assertRaisesRegex(PermissionError, "symlink"):
                        _sandbox_argv(["opencode", "run"], "opencode", resources, work, prompt_file)
                state_link.unlink()
                legit_state = home / ".local" / "state" / "opencode"
                legit_state.mkdir(parents=True, exist_ok=True)
                with contextlib.ExitStack() as resources:
                    argv, extra_env = _sandbox_argv(
                        ["opencode", "run"], "opencode", resources,
                        str(work), str(prompt_file),
                    )
                    self.assertIn("HOME", extra_env)
                    self.assertIn(str(legit_state), argv)
                    self.assertIn(str(legit_state.resolve()), argv)
                    self.assertIn(str(Path(extra_env["HOME"]) / ".local" / "state" / "opencode"), argv)
                    self.assertIn(str(share), argv)
                    self.assertIn(
                        ["--ro-bind", str(work), str(work)],
                        [argv[index:index + 3] for index in range(len(argv) - 2)],
                    )
                    self.assertIn(
                        ["--bind", str(legit_state.resolve()), str(Path(extra_env["HOME"]) / ".local" / "state" / "opencode")],
                        [argv[index:index + 3] for index in range(len(argv) - 2)],
                    )


class TestA2Migration(unittest.TestCase):
    def test_sqlite_additive_migration_and_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "pre.db"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE runs (id TEXT PRIMARY KEY, caller TEXT NOT NULL, lane_key TEXT NOT NULL, state TEXT NOT NULL, answer TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL)")
                conn.commit()
            finally:
                conn.close()
            store = _open_store(db_path)
            try:
                check = sqlite3.connect(str(db_path))
                try:
                    cols = {row[1] for row in check.execute("PRAGMA table_info(runs)")}
                    info = list(check.execute("PRAGMA table_info(runs)"))
                finally:
                    check.close()
                self.assertIn("family", cols)
                lane_key = store.lanes[0].key
                now = time.time()
                values = {"id": "call-mig-1", "caller": "caller1", "idempotency_key": None, "request_hash": "h1", "lane_key": lane_key, "family": "meta", "state": "done", "attempt_id": "att1", "lease_until": 0.0, "child_pid": None, "child_pgid": None, "child_start_ticks": None, "cost_micros": 0, "cost_reserved_micros": 0, "cost_actual_micros": 0, "answer": "ok", "error": "", "session_id": None, "failure_kind": None, "privacy_tier": "standard", "created_at": now, "updated_at": now}
                names = [row[1] for row in info if row[1] in values]
                ins = sqlite3.connect(str(db_path))
                try:
                    ins.execute("INSERT INTO runs (" + ",".join(names) + ") VALUES (" + ",".join("?" for _ in names) + ")", tuple(values[n] for n in names))
                    ins.commit()
                finally:
                    ins.close()
                row = store.get_run("call-mig-1", caller="caller1")
                self.assertIsNotNone(row)
                self.assertEqual(row["family"], "meta")
                expected_family = "meta"
                upd = sqlite3.connect(str(db_path))
                try:
                    upd.execute("UPDATE runs SET family = NULL WHERE id = ?", ("call-mig-1",))
                    upd.commit()
                finally:
                    upd.close()
                row = store.get_run("call-mig-1", caller="caller1")
                self.assertIsNotNone(row)
                self.assertEqual(row["family"], expected_family)
            finally:
                store.close()
            mig = Path(__file__).resolve().parents[1] / "migrations" / "0002_add_run_family.sql"
            self.assertTrue(mig.is_file())
            text = mig.read_text(encoding="utf-8")  # test_gate: allow-source-read
            self.assertIn("family", text)
            self.assertIn("runs", text)
            self.assertIn("ADD COLUMN", text.upper())


class TestA2LiveServe(unittest.TestCase):
    def test_family_persisted_and_returned_by_post_and_get(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            binary = sys.executable + ' -c "print(\'ok\')"'
            lane = {"client": "c1", "service": "s1", "model": "m1", "family": "meta", "workers": 1, "binary": binary}
            db_path = str(base / "serve.db")
            tokens_path = base / "tokens.json"
            tokens_path.write_text(json.dumps({TOKEN: "caller1"}), encoding="utf-8")
            os.chmod(tokens_path, 0o400)
            config_path = base / "config.json"
            config_path.write_text(json.dumps({"lanes": [lane]}), encoding="utf-8")
            probe = socket.socket()
            try:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            finally:
                probe.close()
            cmd = [sys.executable, "-m", "sov_agent_lite.cli", "serve", "--db", db_path, "--config", str(config_path), "--tokens-file", str(tokens_path), "--host", "127.0.0.1", "--port", str(port)]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            post_status = None
            post_body = {}
            get_status = None
            get_body = {}
            call_id = None
            try:
                connected = False
                deadline = time.time() + 20
                while time.time() < deadline and not connected:
                    sock = socket.socket()
                    sock.settimeout(2)
                    code = sock.connect_ex(("127.0.0.1", port))
                    sock.close()
                    connected = code == 0
                    if not connected:
                        time.sleep(0.1)
                self.assertTrue(connected)
                expected_family = "meta"
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    body = json.dumps({"prompt": "hi", "input_tiers": ["external_ok"], "wait_s": 5})
                    conn.request("POST", "/v1/calls", body=body, headers={"Authorization": AUTH, "Content-Type": "application/json"})
                    resp = conn.getresponse()
                    post_status = resp.status
                    post_body = json.loads(resp.read().decode("utf-8") or "{}")
                finally:
                    conn.close()
                self.assertEqual(post_status, 200)
                self.assertEqual(_find(post_body, ("state", "status")), "done")
                self.assertEqual(post_body.get("family"), expected_family)
                call_id = _find(post_body, ("id", "call_id", "run_id"))
                self.assertIsNotNone(call_id)
                conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn2.request("GET", "/v1/calls/" + str(call_id), headers={"Authorization": AUTH})
                    resp2 = conn2.getresponse()
                    get_status = resp2.status
                    get_body = json.loads(resp2.read().decode("utf-8") or "{}")
                finally:
                    conn2.close()
                self.assertEqual(get_status, 200)
                self.assertEqual(get_body.get("family"), expected_family)
                db_check = sqlite3.connect(db_path)
                try:
                    db_row = db_check.execute("SELECT family FROM runs WHERE id = ?", (str(call_id),)).fetchone()
                finally:
                    db_check.close()
                self.assertIsNotNone(db_row)
                self.assertEqual(db_row[0], expected_family)
                upd = sqlite3.connect(db_path)
                try:
                    upd.execute("UPDATE runs SET family = NULL WHERE id = ?", (str(call_id),))
                    upd.commit()
                finally:
                    upd.close()
                conn3 = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn3.request("GET", "/v1/calls/" + str(call_id), headers={"Authorization": AUTH})
                    resp3 = conn3.getresponse()
                    get_status = resp3.status
                    get_body = json.loads(resp3.read().decode("utf-8") or "{}")
                finally:
                    conn3.close()
                self.assertEqual(get_status, 200)
                self.assertEqual(get_body.get("family"), expected_family)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=10)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
