"""Synthetic proofs for HQ 96248184 / Architect 131c6500 & b4012515 using the real production writer."""
from __future__ import annotations

import base64
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from sov_agent_lite.auth_gate import LoginBusyError
from sov_agent_lite.router import LaneSpec, RouterStore

_RENEW_SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "auth" / "sov-claude-oauth-renew"


def _load_renewer():
    loader = importlib.machinery.SourceFileLoader("sov_claude_oauth_renew_mod", str(_RENEW_SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_claude_cred(home: Path, exp_s: float, rexp_s: float | None = None) -> Path:
    p = home / ".claude" / ".credentials.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    oa: dict[str, object] = {"accessToken": "at-syn", "refreshToken": "rt-ok", "expiresAt": int(exp_s * 1000), **({"refreshTokenExpiresAt": int(rexp_s * 1000)} if rexp_s is not None else {})}
    tmp = p.parent / f".credentials.json.tmp.{os.getpid()}"
    tmp.write_text(json.dumps({"claudeAiOauth": oa}), encoding="utf-8")
    os.replace(tmp, p)
    return p


class TestClaudeTrustedWriterGate(unittest.TestCase):
    def test_dispatch_wait_fallback_lock_wait_and_toctou_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home, db, lock_dir = root / "home", root / "ledger.sqlite", root / "locks"
            lock_dir.mkdir()
            now = time.time()
            _write_claude_cred(home, now + 700, now + 86400 * 10)
            (home / ".codex").mkdir(parents=True, exist_ok=True)
            jwt = "a." + base64.urlsafe_b64encode(json.dumps({"exp": int(now + 86400 * 10)}).encode()).decode().rstrip("=") + ".c"
            (home / ".codex" / "auth.json").write_text(json.dumps({"tokens": {"access_token": jwt}}), encoding="utf-8")
            lanes = [LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic"), LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", family="openai")]
            ren, calls = _load_renewer(), []
            self.assertGreaterEqual(ren.REFRESH_MARGIN_S, 3600 + 300)
            store = RouterStore(db, lanes, auth_check_home=home, renew_lock_dir=lock_dir, aliases={"fb": [{"client": "claude", "model": "claude-opus-5-5"}, {"client": "codex", "model": "gpt-6.3-astra"}]}, executor=lambda lane, *a, **kw: (calls.append(lane.client), {"ok": True, "state": "done", "answer": lane.client})[1])
            try:
                self.assertEqual(store.submit_call("caller", "hi", select={"alias": "fb"}, timeout_s=600.0, wait_s=5.0)[1]["answer"], "codex")
                calls.clear()
                with self.assertRaises(LoginBusyError):
                    store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=600.0, queue_wait_s=0.0)
                out: list[tuple[int, dict]] = []
                t = threading.Thread(target=lambda: out.append(store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=600.0, queue_wait_s=2.0, wait_s=5.0)))
                t.start()
                time.sleep(0.15)
                self.assertEqual((ren._active_claude_runs(db), len(calls)), ((0, ""), 0))
                time.sleep(0.1)
                _write_claude_cred(home, time.time() + 28800, time.time() + 86400 * 10)
                t.join(timeout=4.0)
                self.assertEqual((t.is_alive(), out[0][0], out[0][1]["answer"], len(calls)), (False, 200, "claude", 1))
                with open(lock_dir / "claude_oauth_renew.lock", "a+", encoding="utf-8") as fh:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    out_lk: list[tuple[int, dict]] = []
                    t2 = threading.Thread(target=lambda: out_lk.append(store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=60.0, queue_wait_s=2.0, wait_s=5.0)))
                    t2.start()
                    time.sleep(0.25)
                    self.assertTrue(t2.is_alive())
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                t2.join(timeout=4.0)
                self.assertEqual((t2.is_alive(), out_lk[0][0], out_lk[0][1]["answer"]), (False, 200, "claude"))
                orig_choose, tripped = store._choose_lane, [False]
                def race_choose(*a, **kw):
                    lane = orig_choose(*a, **kw)
                    if not tripped[0]:
                        tripped[0] = True
                        _write_claude_cred(home, time.time() + 100, time.time() + 86400 * 10)
                        threading.Timer(0.2, lambda: _write_claude_cred(home, time.time() + 28800, time.time() + 86400 * 10)).start()
                    return lane
                with mock.patch.object(store, "_choose_lane", side_effect=race_choose):
                    self.assertEqual((*store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=600.0, queue_wait_s=2.0, wait_s=5.0)[0:1], tripped[0]), (200, True))
                _write_claude_cred(home, time.time() + 100, time.time() - 60)
                with self.assertRaisesRegex(RuntimeError, "claude_refresh_expired"):
                    store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=60.0, queue_wait_s=2.0)
            finally:
                store.close()

    def test_production_writer_unchanged_expiry_lock_contention_and_sigkill_recovery(self) -> None:
        ren, now = _load_renewer(), 1_800_000_000.0
        meta = {"exists": True, "mtime": now, "expires_s": now + 5400, "refresh_expires_s": now + 86400, "has_refresh": True}
        rc, st, info = ren._evaluate_step(now=now, meta=meta, state={}, force=False, dry_run=False, run_refresh=lambda: (True, "ok", dict(meta)), alert_fn=lambda *a: False, active_runs_fn=lambda: (0, ""), proof_fn=lambda *a: False)
        self.assertEqual((rc, info["action"], st["last_status"], st["next_retry_at"]), (0, "not_renewed_wait_expiry", "waiting_for_expiry_refresh", meta["expires_s"] - 240.0))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cred = _write_claude_cred(root, time.time() + 600, time.time() + 86400)
            lock, state, ledger, mode_f, fake_claude = root / "claude_oauth_renew.lock", root / "state.json", root / "ledger.sqlite", root / "mode", root / "fake_claude"
            fake_claude.write_text(f"#!/usr/bin/python3\nimport json, os, pathlib, time\ncred, mode_f = pathlib.Path({str(cred)!r}), pathlib.Path({str(mode_f)!r})\nif mode_f.read_text() == 'hang':\n    (cred.parent / '.credentials.json.tmp').write_text('{{\"partial')\n    time.sleep(30)\noa = json.loads(cred.read_text())['claudeAiOauth']\noa['expiresAt'] = int((time.time() + 28800) * 1000)\ntmp = cred.parent / '.credentials.json.tmp.ok'\ntmp.write_text(json.dumps({{'claudeAiOauth': oa}}))\nos.replace(tmp, cred)\nprint(json.dumps({{'result': {{'isError': False, 'text': 'OK'}}}}))\n", encoding="utf-8")
            fake_claude.chmod(0o755)
            runner = "import importlib.machinery, importlib.util, pathlib, sys\nloader = importlib.machinery.SourceFileLoader('r', sys.argv[1])\nm = importlib.util.module_from_spec(importlib.util.spec_from_loader('r', loader))\nloader.exec_module(m)\nm.CRED_FILE, m.LOCK_FILE, m.STATE_FILE, m.LEDGER_FILE, m.CLAUDE_BIN = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]), pathlib.Path(sys.argv[5]), sys.argv[6]\nm._active_claude_runs.__defaults__ = (m.LEDGER_FILE,)\nsys.exit(m.main(['--no-alert']))\n"
            cmd = [sys.executable, "-u", "-c", runner, str(_RENEW_SCRIPT), str(cred), str(lock), str(state), str(ledger), str(fake_claude)]
            with sqlite3.connect(ledger) as con:
                con.execute("CREATE TABLE runs (lane_key TEXT, state TEXT)")
            mode_f.write_text("hang", encoding="utf-8")
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p1:
                time.sleep(0.35)
                p2 = subprocess.run(cmd, check=False, capture_output=True, text=True)
                self.assertEqual((p2.returncode, json.loads(p2.stdout.strip())["action"]), (0, "skip_locked"), f"out={p2.stdout!r} err={p2.stderr!r}")
                os.kill(p1.pid, signal.SIGKILL)
                p1.wait(timeout=5)
            self.assertEqual(json.loads(cred.read_text(encoding="utf-8"))["claudeAiOauth"]["accessToken"], "at-syn")
            before_exp = json.loads(cred.read_text(encoding="utf-8"))["claudeAiOauth"]["expiresAt"]
            mode_f.write_text("ok", encoding="utf-8")
            p3 = subprocess.run(cmd, check=False, capture_output=True, text=True)
            self.assertEqual((p3.returncode, json.loads(p3.stdout.strip())["action"]), (0, "renewed"), f"out={p3.stdout!r} err={p3.stderr!r}")
            self.assertGreater(json.loads(cred.read_text(encoding="utf-8"))["claudeAiOauth"]["expiresAt"], before_exp + 20_000_000)


if __name__ == "__main__":
    unittest.main()
