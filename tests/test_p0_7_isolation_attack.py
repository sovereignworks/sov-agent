import contextlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane

_PROBE_SOURCE = """#!/usr/bin/env python3
import json
import os
home = os.environ.get("HOME", "")
codex_path = os.path.join(home, ".codex", "auth.json")
info = {"home": home, "ssh": os.path.exists(os.path.join(home, ".ssh", "id_rsa")), "secrets": os.path.exists(os.path.join(home, ".config", "sov-secrets", "vault.key")), "muse": os.path.exists(os.path.join(home, ".muse", "auth.json")), "codex_exists": os.path.exists(codex_path), "codex_ino": os.stat(codex_path).st_ino if os.path.exists(codex_path) else None}
print(json.dumps({"answer": json.dumps(info)}))
"""

_FAKE_BWRAP_SOURCE = """#!/usr/bin/env python3
import os
import sys
args = sys.argv[1:]
assert "--unshare-pid" in args
assert "--die-with-parent" in args
assert "--" in args
env = dict(os.environ)
binds = []
index = 0
while index < len(args) and args[index] != "--":
    token = args[index]
    if token == "--setenv":
        env[args[index + 1]] = args[index + 2]
        index += 3
    elif token in ("--bind", "--ro-bind"):
        binds.append((args[index + 1], args[index + 2]))
        index += 3
    else:
        index += 1
throwaway = env.get("HOME", "")
assert throwaway
vendor_tops = set()
for src, dst in binds:
    for marker in (".ssh", ".secrets", "sov-secrets", "id_rsa", "vault.key"):
        assert marker not in src
        assert marker not in dst
    if dst.startswith(throwaway + "/"):
        relative = dst[len(throwaway) + 1:]
        top = relative.split("/", 1)[0]
        if top in (".codex", ".Muse", ".grok"):
            vendor_tops.add(top)
assert len(vendor_tops) <= 1
for src, dst in binds:
    if dst.startswith(throwaway + "/") and src != dst:
        parent = os.path.dirname(dst)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if not os.path.lexists(dst):
            os.symlink(src, dst)
separator = args.index("--")
cmd = args[separator + 1:]
assert cmd
os.execve(cmd[0], cmd, env)
"""


def _write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(content)


def _make_fake_home(base):
    fake_home = os.path.join(base, "fake_home")
    _write(os.path.join(fake_home, ".ssh", "id_rsa"), "PRIVATE_SSH_KEY_SENTINEL")
    _write(os.path.join(fake_home, ".config", "sov-secrets", "vault.key"), "SOV_SECRETS_SENTINEL")
    _write(os.path.join(fake_home, ".codex", "auth.json"), "CODEX_LOGIN_SENTINEL")
    _write(os.path.join(fake_home, ".muse", "auth.json"), "MUSE_LOGIN_SENTINEL")
    return fake_home


def _make_probe(base):
    probe = os.path.join(base, "probe")
    _write(probe, _PROBE_SOURCE)
    os.chmod(probe, 0o755)
    return probe


def _make_fake_bwrap(base):
    fake_bwrap = os.path.join(base, "fake_bwrap")
    _write(fake_bwrap, _FAKE_BWRAP_SOURCE)
    os.chmod(fake_bwrap, 0o755)
    return fake_bwrap


def _settings_from_argv(argv):
    return json.loads(argv[argv.index("--settings") + 1])


class IsolationAttackTests(unittest.TestCase):
    def test_agy_readonly_forbids_shell_command_wildcard(self):
        for argv in (
            build_vendor_argv("agy", "gemini-4-neon-low", workspace="/tmp/ws"),
            build_vendor_argv("agy", "gemini-4-neon-low", workspace="/tmp/ws", resume_session_id="conv_12345678"),
        ):
            settings = _settings_from_argv(argv)
            permissions = settings.get("permissions", {})
            self.assertNotIn("command(*)", permissions.get("allow", []))
            self.assertIn("command(*)", permissions.get("deny", []))
            self.assertIn("write_file(*)", permissions.get("deny", []))

    def test_codex_resume_enforces_sandbox_and_throwaway_home(self):
        argv = build_vendor_argv("codex", "gpt-6-astra", resume_session_id="thread_12345678")
        self.assertTrue("--sandbox" in argv or "-s" in argv)
        self.assertIn("read-only", argv)

    def test_cli_subprocess_uses_throwaway_home_blocking_ssh_secrets_and_other_vendors(self):
        with tempfile.TemporaryDirectory(prefix="sov-isolation-attack-") as tmp:
            fake_home = _make_fake_home(tmp)
            probe = _make_probe(tmp)
            expected_codex_ino = os.stat(os.path.join(fake_home, ".codex", "auth.json")).st_ino
            old_home = os.environ.get("HOME")
            try:
                os.environ["HOME"] = fake_home
                if shutil.which("bwrap") is None:
                    fake_bwrap = _make_fake_bwrap(tmp)
                    sandbox_patch = mock.patch("shutil.which", return_value=fake_bwrap)
                else:
                    sandbox_patch = contextlib.nullcontext()
                with sandbox_patch:
                    cases = (
                        ("codex", "gpt-6-astra", None),
                        ("codex", "gpt-6-astra", "thread_12345678"),
                        ("grok", "grok-code-fast-1", None),
                        ("opencode", "opencode/big-pickle", None),
                    )
                    for client, model, resume in cases:
                        lane = {"client": client, "model": model, "binary": probe}
                        res = execute_vendor_lane(lane, "hello", resume_session_id=resume)
                        self.assertIs(res["ok"], True)
                        info = json.loads(res["answer"])
                        self.assertNotEqual(info["home"], fake_home)
                        self.assertIs(info["ssh"], False)
                        self.assertIs(info["secrets"], False)
                        if client == "codex":
                            self.assertIs(info["muse"], False)
                            self.assertIs(info["codex_exists"], True)
                            self.assertEqual(info["codex_ino"], expected_codex_ino)
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home

    def test_missing_bwrap_fails_closed_when_bwrap_required(self):
        with tempfile.TemporaryDirectory(prefix="sov-isolation-bwrap-") as tmp:
            fake_home = _make_fake_home(tmp)
            probe = _make_probe(tmp)
            fake_bwrap = _make_fake_bwrap(tmp)
            self.assertTrue(os.path.isfile(fake_bwrap))
            self.assertTrue(os.access(fake_bwrap, os.X_OK))
            old_home = os.environ.get("HOME")
            try:
                os.environ["HOME"] = fake_home
                lane = {"client": "opencode", "model": "opencode/big-pickle", "binary": probe}
                with mock.patch("shutil.which", return_value=None):
                    with mock.patch.dict(os.environ):
                        os.environ.pop("SOV_AGENT_SANDBOX", None)
                        res = execute_vendor_lane(lane, "hello")
                    self.assertIs(res["ok"], False)
                    self.assertIn("bwrap", (res.get("error", "").lower() + res.get("answer", "").lower()))
                    for sandbox_value in ("home_only", "off", "none"):
                        with mock.patch.dict(os.environ, {"SOV_AGENT_SANDBOX": sandbox_value}):
                            res = execute_vendor_lane(lane, "hello")
                        self.assertIs(res["ok"], False)
                        combined = res.get("error", "").lower() + res.get("answer", "").lower()
                        self.assertTrue("bwrap" in combined or "sandbox" in combined)
            finally:
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
