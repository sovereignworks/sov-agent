"""Real-bwrap proofs for writable shared vendor login dirs, concurrent renewal, and kill recovery."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path

from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.vendor_sandbox import _sandbox_argv

_STANDIN_CLAUDE = (
    "import fcntl, json, os, pathlib, sys, time\n"
    "cfg = pathlib.Path(os.environ['HOME']) / '.claude'\n"
    "cred, lock, counter, mode, now = cfg / '.credentials.json', cfg / '.oauth_refresh.lock', pathlib.Path(sys.argv[1]), sys.argv[2], time.time()\n"
    "with open(lock, 'a+', encoding='utf-8') as lf:\n"
    "    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)\n"
    "    data = json.loads(cred.read_text(encoding='utf-8'))\n"
    "    if data['expiresAt'] <= now:\n"
    "        tmp = cfg / f'.credentials.json.tmp.{os.getpid()}'\n"
    "        if mode == 'kill_mid_write':\n"
    "            tmp.write_text('{\"accessToken\":\"PARTIAL', encoding='utf-8')\n"
    "            print('READY_TO_DIE', flush=True)\n"
    "            time.sleep(30)\n"
    "        time.sleep(0.25)\n"
    "        n = int(counter.read_text(encoding='utf-8')) + 1\n"
    "        counter.write_text(str(n), encoding='utf-8')\n"
    "        data = {'accessToken': f'tok-v{n}', 'expiresAt': now + 3600, 'gen': n}\n"
    "        tmp.write_text(json.dumps(data), encoding='utf-8')\n"
    "        os.replace(tmp, cred)\n"
    "    print(json.dumps({'token': data['accessToken'], 'gen': data['gen']}))\n"
)


def _bwrap_available() -> bool:
    return bool(shutil.which("bwrap")) and subprocess.run(["bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"], check=False, capture_output=True).returncode == 0


class TestRwVendorLoginDirs(unittest.TestCase):
    def test_claude_concurrent_renewal_and_kill_recovery_in_bwrap(self) -> None:
        if not _bwrap_available():
            self.skipTest("bwrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home, ws = root / "home", root / "ws"
            claude_dir = fake_home / ".claude"
            (claude_dir / "sessions").mkdir(parents=True)
            (claude_dir / "plugins").mkdir(parents=True)
            ws.mkdir()
            (claude_dir / "sessions" / "host.json").write_text("{}", encoding="utf-8")
            (claude_dir / "settings.json").write_text('{"hooks":{}}\n', encoding="utf-8")
            (claude_dir / ".credentials.json").write_text(json.dumps({"accessToken": "expired-v0", "expiresAt": 0, "gen": 0}), encoding="utf-8")
            (fake_home / ".claude.json").write_text('{"ok":true}\n', encoding="utf-8")
            counter = ws / "refresh_count"
            counter.write_text("0", encoding="utf-8")
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = str(fake_home)
            try:
                with ExitStack() as stack:
                    argv, env = _sandbox_argv([sys.executable, "-u", "-c", _STANDIN_CLAUDE, str(counter), "kill_mid_write"], "claude", stack, str(ws), None, writable_cwd=True)
                    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                        self.assertEqual(proc.stdout.readline().strip() if proc.stdout else "", "READY_TO_DIE")
                        os.kill(proc.pid, signal.SIGKILL)
                        proc.wait(timeout=5)
                self.assertEqual(json.loads((claude_dir / ".credentials.json").read_text(encoding="utf-8"))["accessToken"], "expired-v0")
                self.assertEqual(counter.read_text(encoding="utf-8"), "0")
                results, lock = [], threading.Lock()
                def worker() -> None:
                    with ExitStack() as stack:
                        argv, env = _sandbox_argv([sys.executable, "-c", _STANDIN_CLAUDE, str(counter), "run"], "claude", stack, str(ws), None, writable_cwd=True)
                        res = run_subprocess_adapter(argv, "", timeout_s=15.0, cwd=str(ws), extra_env=env, exact_env=True)
                        with lock:
                            results.append(res)
                t1, t2 = threading.Thread(target=worker), threading.Thread(target=worker)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
                self.assertEqual(len(results), 2)
                for res in results:
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(json.loads(res["answer"].strip()), {"token": "tok-v1", "gen": 1})
                self.assertEqual(counter.read_text(encoding="utf-8"), "1")
                self.assertEqual(json.loads((claude_dir / ".credentials.json").read_text(encoding="utf-8"))["accessToken"], "tok-v1")
                probe = (
                    "import json, os, pathlib\nh, c = pathlib.Path(os.environ['HOME']), pathlib.Path(os.environ['HOME']) / '.claude'\n"
                    "ro_s = ro_cj = False\n"
                    "try: (c / 'settings.json').write_text('bad')\nexcept OSError: ro_s = True\n"
                    "try: (h / '.claude.json').write_text('bad')\nexcept OSError: ro_cj = True\n"
                    "print(json.dumps({'tok': json.loads((c / '.credentials.json').read_text())['accessToken'], 'ro_s': ro_s, 'ro_cj': ro_cj, 'sess_empty': not (c / 'sessions' / 'host.json').exists()}))\n"
                )
                with ExitStack() as stack:
                    argv, env = _sandbox_argv([sys.executable, "-c", probe], "claude", stack, str(ws), None, writable_cwd=False)
                    res = run_subprocess_adapter(argv, "", timeout_s=15.0, cwd=str(ws), extra_env=env, exact_env=True)
                self.assertTrue(res["ok"], res)
                self.assertEqual(json.loads(res["answer"].strip()), {"tok": "tok-v1", "ro_s": True, "ro_cj": True, "sess_empty": True})
            finally:
                os.environ.pop("HOME", None) if old_home is None else os.environ.__setitem__("HOME", old_home)

    def test_all_six_clients_auth_dirs_are_writable_in_bwrap(self) -> None:
        if not _bwrap_available():
            self.skipTest("bwrap unavailable")
        cases = (("claude", ".claude/.credentials.json", False), ("codex", ".codex/auth.json", False), ("grok", ".grok/auth.json", False), ("muse", ".config/muse/auth.json", False), ("agy", ".gemini/antigravity-cli/antigravity-oauth-token", True), ("cursor", "cursor-lane-home/.config/cursor/auth.json", False))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_home, ws = root / "home", root / "ws"
            ws.mkdir()
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = str(fake_home)
            try:
                for client, rel, skip_settings in cases:
                    auth_host = fake_home / rel
                    auth_host.parent.mkdir(parents=True, exist_ok=True)
                    auth_host.write_text('{"v":1}\n', encoding="utf-8")
                    if skip_settings:
                        (auth_host.parent / "settings.json").write_text('{"secret":"hide"}\n', encoding="utf-8")
                    in_home_rel = rel.removeprefix("cursor-lane-home/")
                    script = f"import json, os, pathlib\np = pathlib.Path(os.environ['HOME']) / {in_home_rel!r}\ntmp = p.parent / (p.name + '.tmp'); tmp.write_text('{{\"v\":2}}\\n'); tmp.replace(p)\n(p.parent / 'refresh.lock').write_text('1')\ns = (p.parent / 'settings.json').read_text() if (p.parent / 'settings.json').exists() else ''\nprint(json.dumps({{'s': s}}))\n"
                    with ExitStack() as stack:
                        argv, env = _sandbox_argv([sys.executable, "-c", script], client, stack, str(ws), None, writable_cwd=False, skip_vendor_files=frozenset({"settings.json"}) if skip_settings else frozenset())
                        res = run_subprocess_adapter(argv, "", timeout_s=15.0, cwd=str(ws), extra_env=env, exact_env=True)
                    self.assertTrue(res["ok"], f"{client}: {res}")
                    self.assertEqual(json.loads(auth_host.read_text(encoding="utf-8")), {"v": 2}, client)
                    self.assertTrue((auth_host.parent / "refresh.lock").exists(), client)
                    if skip_settings:
                        self.assertNotIn("secret", json.loads(res["answer"].strip())["s"])
            finally:
                os.environ.pop("HOME", None) if old_home is None else os.environ.__setitem__("HOME", old_home)


if __name__ == "__main__":
    unittest.main()
