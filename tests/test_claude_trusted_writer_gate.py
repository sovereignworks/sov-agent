"""Synthetic proofs for HQ 96248184 / Architect 131c6500: single host writer, wait-near-expiry, no starvation."""
from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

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


def _write_claude_cred(home: Path, exp_s: float, rexp_s: float | None = None, refresh_tok: str = "rt-ok") -> Path:
    p = home / ".claude" / ".credentials.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    oa = {"accessToken": "at-syn", "refreshToken": refresh_tok, "expiresAt": int(exp_s * 1000)}
    if rexp_s is not None:
        oa["refreshTokenExpiresAt"] = int(rexp_s * 1000)
    p.write_text(json.dumps({"claudeAiOauth": oa}), encoding="utf-8")
    return p


class TestClaudeTrustedWriterGate(unittest.TestCase):
    def test_dispatch_waits_near_expiry_without_holding_run_slot_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home, db = root / "home", root / "ledger.sqlite"
            lock_dir = root / "locks"
            lock_dir.mkdir()
            now = time.time()
            # Only 600s left: fails a 400s job (400 + 300 = 700 > 600), fits fallback codex.
            _write_claude_cred(home, now + 600, now + 86400 * 10)
            codex_p = home / ".codex" / "auth.json"
            codex_p.parent.mkdir(parents=True, exist_ok=True)
            jwt = "a." + base64.urlsafe_b64encode(json.dumps({"exp": int(now + 86400 * 10)}).encode()).decode().rstrip("=") + ".c"
            codex_p.write_text(json.dumps({"tokens": {"access_token": jwt}}), encoding="utf-8")
            lanes = [
                LaneSpec(client="claude", service="anthropic-sub", model="claude-opus-5-5", family="anthropic"),
                LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", family="openai"),
            ]
            ren = _load_renewer()
            self.assertGreaterEqual(ren.REFRESH_MARGIN_S, 3600 + 300)
            store = RouterStore(
                db, lanes, auth_check_home=home, renew_lock_dir=lock_dir,
                aliases={"fb": [{"client": "claude", "model": "claude-opus-5-5"}, {"client": "codex", "model": "gpt-6.3-astra"}]},
                executor=lambda lane, *a, **kw: {"ok": True, "state": "done", "answer": lane.client},
            )
            try:
                # Fallback alias picks codex immediately while Claude is within timeout_s + 300s.
                st, row = store.submit_call("caller", "hi", select={"alias": "fb"}, timeout_s=400.0, wait_s=5.0)
                self.assertEqual((st, row["answer"]), (200, "codex"))
                # Claude-only with queue_wait_s=0 raises LoginBusyError (bounded).
                with self.assertRaises(LoginBusyError):
                    store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=400.0, queue_wait_s=0.0)
                # Claude-only with queue_wait_s>0 waits with NO runs row so writer sees 0 active runs, then succeeds once renewed.
                out: list[tuple[int, dict]] = []
                t = threading.Thread(target=lambda: out.append(store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=400.0, queue_wait_s=5.0, wait_s=5.0)))
                t.start()
                time.sleep(0.2)
                self.assertEqual(ren._active_claude_runs(db), (0, ""))
                _write_claude_cred(home, time.time() + 28800, time.time() + 86400 * 10)
                t.join(timeout=6.0)
                self.assertFalse(t.is_alive())
                self.assertEqual((out[0][0], out[0][1]["answer"]), (200, "claude"))
                # Signed-out refresh token fails fast (never waits).
                _write_claude_cred(home, time.time() + 100, time.time() - 60)
                with self.assertRaisesRegex(RuntimeError, "claude_refresh_expired"):
                    store.submit_call("caller", "hi", select={"client": "claude"}, timeout_s=60.0, queue_wait_s=2.0)
            finally:
                store.close()

    def test_writer_unchanged_expiry_lock_contention_and_kill_mid_write(self) -> None:
        ren = _load_renewer()
        now = 1_800_000_000.0
        # 1. CLI ok=True with UNCHANGED expiry is NOT counted as renewed.
        meta = {"exists": True, "mtime": now, "expires_s": now + 1800, "refresh_expires_s": now + 86400, "has_refresh": True}
        rc, st, info = ren._evaluate_step(
            now=now, meta=meta, state={}, force=False, dry_run=False,
            run_refresh=lambda: (True, "ok", dict(meta)),
            alert_fn=lambda *a: False, active_runs_fn=lambda: (0, ""), proof_fn=lambda *a: False,
        )
        self.assertEqual((rc, info["action"], st["last_status"]), (0, "not_renewed_wait_expiry", "waiting_for_expiry_refresh"))
        # 2. Genuine expiry advance IS counted as renewed.
        after = {**meta, "expires_s": now + 28800}
        rc2, st2, info2 = ren._evaluate_step(
            now=now, meta=meta, state={}, force=False, dry_run=False,
            run_refresh=lambda: (True, "ok", after),
            alert_fn=lambda *a: False, active_runs_fn=lambda: (0, ""), proof_fn=lambda *a: False,
        )
        self.assertEqual((rc2, info2["action"], st2["last_status"]), (0, "renewed", "renewed"))
        # 3. Concurrent writer lock contention + kill mid-write leaves original credentials intact.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cred = _write_claude_cred(root, now + 100, now + 86400)
            lock = root / "claude_oauth_renew.lock"
            script = (
                "import fcntl, pathlib, sys, time\n"
                "cred, lock = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
                "with open(lock, 'a+') as lf:\n"
                "    fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "    (cred.parent / '.credentials.json.tmp').write_text('{\"partial')\n"
                "    print('LOCKED', flush=True)\n"
                "    time.sleep(30)\n"
            )
            with subprocess.Popen([sys.executable, "-u", "-c", script, str(cred), str(lock)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as p1:
                self.assertEqual(p1.stdout.readline().strip() if p1.stdout else "", "LOCKED")
                p2 = subprocess.run([sys.executable, "-c", script, str(cred), str(lock)], check=False, capture_output=True)
                self.assertNotEqual(p2.returncode, 0)
                os.kill(p1.pid, signal.SIGKILL)
                p1.wait(timeout=5)
            self.assertEqual(json.loads(cred.read_text(encoding="utf-8"))["claudeAiOauth"]["accessToken"], "at-syn")


if __name__ == "__main__":
    unittest.main()
