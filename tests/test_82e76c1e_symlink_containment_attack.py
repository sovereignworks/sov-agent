"""Attack tests for story 82e76c1e: symlink containment in vendor_sandbox.

Red on origin/main (binds the unresolved symlink path / emits no warning),
green with the containment change (binds only the resolved in-HOME target,
skips dangling/escaping links with a path-free warning).
"""

import contextlib
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from sov_agent_lite.vendor_sandbox import _sandbox_argv

LOGGER_NAME = "sov_agent_lite.vendor_sandbox"


def _login_binds(wrapped, throwaway_home):
    prefix = str(throwaway_home) + "/"
    binds = []
    for i in range(len(wrapped) - 2):
        if wrapped[i] in ("--bind", "--ro-bind") and str(wrapped[i + 2]).startswith(prefix):
            binds.append((wrapped[i], wrapped[i + 1], wrapped[i + 2]))
    return binds


class SymlinkContainmentAttackTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sov-82e76c1e-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.fake_home = self.root / "home"
        self.fake_home.mkdir(mode=0o700)
        self.fake_bin = self.root / "bin"
        self.fake_bin.mkdir(mode=0o700)
        bwrap = self.fake_bin / "bwrap"
        bwrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bwrap.chmod(0o755)
        self.run_cwd = self.root / "work"
        self.run_cwd.mkdir(mode=0o700)

    def _run_sandbox(self, stack, argv, client):
        patched_path = str(self.fake_bin) + os.pathsep + os.environ.get("PATH", "")
        stack.enter_context(
            unittest.mock.patch.dict(
                os.environ,
                {"HOME": str(self.fake_home), "PATH": patched_path},
            )
        )
        os.environ.pop("SOV_AGENT_SANDBOX", None)
        return _sandbox_argv(argv, client, stack, str(self.run_cwd), None)

    def test_symlink_pointing_outside_home_is_not_bound(self):
        outside_dir = self.root / "outside-etc"
        outside_dir.mkdir(mode=0o700)
        (self.fake_home / ".codex").symlink_to(outside_dir, target_is_directory=True)

        with contextlib.ExitStack() as stack:
            with self.assertLogs(LOGGER_NAME, level="WARNING") as captured:
                wrapped, extra_env = self._run_sandbox(stack, ["codex", "exec"], "codex")

            throwaway_home = Path(extra_env["HOME"])
            self.assertEqual(_login_binds(wrapped, throwaway_home), [])
            self.assertNotIn(str(outside_dir.resolve()), wrapped)
            self.assertNotIn(str(self.fake_home / ".codex"), wrapped)
            self.assertNotIn(str(Path(extra_env["HOME"]) / ".codex"), wrapped)

            log_text = "\n".join(captured.output)
            self.assertIn("sandbox_login_bind_skipped", log_text)
            self.assertIn("symlink_escapes_home", log_text)
            self.assertIn(".codex", log_text)
            self.assertNotIn(str(outside_dir), log_text)
            self.assertNotIn(str(outside_dir.resolve()), log_text)
            self.assertNotIn(str(self.fake_home), log_text)

        (self.fake_home / ".codex").unlink()
        real_target = self.fake_home / "real-codex-store"
        real_target.mkdir(mode=0o700)
        (self.fake_home / ".codex").symlink_to(real_target, target_is_directory=True)

        with contextlib.ExitStack() as stack:
            wrapped, extra_env = self._run_sandbox(stack, ["codex", "exec"], "codex")

            throwaway_home = Path(extra_env["HOME"])
            expected_binds = [
                (
                    "--bind",
                    str(real_target.resolve()),
                    str(Path(extra_env["HOME"]) / ".codex"),
                )
            ]
            self.assertEqual(_login_binds(wrapped, throwaway_home), expected_binds)
            expected = [
                "--bind",
                str(real_target.resolve()),
                str(Path(extra_env["HOME"]) / ".codex"),
            ]
            contiguous_slices = [wrapped[i : i + 3] for i in range(len(wrapped) - 2)]
            self.assertIn(expected, contiguous_slices)

        (self.fake_home / ".codex").unlink()
        self.assertFalse((self.fake_home / ".codex").exists())
        self.assertFalse((self.fake_home / ".codex").is_symlink())

        with contextlib.ExitStack() as stack:
            with self.assertNoLogs(LOGGER_NAME, level="WARNING"):
                wrapped, extra_env = self._run_sandbox(stack, ["codex", "exec"], "codex")
                throwaway_home = Path(extra_env["HOME"])
                self.assertEqual(_login_binds(wrapped, throwaway_home), [])
                self.assertNotIn(str(Path(extra_env["HOME"]) / ".codex"), wrapped)

    def test_dangling_symlink_is_not_bound(self):
        (self.fake_home / ".codex").symlink_to(
            self.fake_home / "does-not-exist", target_is_directory=True
        )

        with contextlib.ExitStack() as stack:
            with self.assertLogs(LOGGER_NAME, level="WARNING") as captured:
                wrapped, extra_env = self._run_sandbox(stack, ["codex", "exec"], "codex")

            throwaway_home = Path(extra_env["HOME"])
            self.assertEqual(_login_binds(wrapped, throwaway_home), [])
            self.assertNotIn(str(self.fake_home / ".codex"), wrapped)
            self.assertNotIn(str(self.fake_home / "does-not-exist"), wrapped)
            self.assertNotIn(str(Path(extra_env["HOME"]) / ".codex"), wrapped)

            log_text = "\n".join(captured.output)
            self.assertIn("sandbox_login_bind_skipped", log_text)
            self.assertIn("dangling_symlink", log_text)
            self.assertIn(".codex", log_text)
            self.assertNotIn(str(self.fake_home / "does-not-exist"), log_text)
            self.assertNotIn(str((self.fake_home / "does-not-exist").resolve()), log_text)
            self.assertNotIn(str(self.fake_home), log_text)

    def test_intermediate_parent_symlink_escaping_home_is_not_bound(self):
        outside_cfg = self.root / "outside-cfg"
        (outside_cfg / "opencode").mkdir(parents=True, mode=0o700)
        (self.fake_home / ".config").symlink_to(outside_cfg, target_is_directory=True)

        with contextlib.ExitStack() as stack:
            with self.assertLogs(LOGGER_NAME, level="WARNING") as captured:
                wrapped, extra_env = self._run_sandbox(stack, ["opencode"], "opencode")

            throwaway_home = Path(extra_env["HOME"])
            self.assertEqual(_login_binds(wrapped, throwaway_home), [])
            self.assertNotIn(str((outside_cfg / "opencode").resolve()), wrapped)
            self.assertNotIn(str(Path(extra_env["HOME"]) / ".config" / "opencode"), wrapped)

            log_text = "\n".join(captured.output)
            self.assertIn("sandbox_login_bind_skipped", log_text)
            self.assertIn("symlink_escapes_home", log_text)
            self.assertNotIn(str(outside_cfg), log_text)
            self.assertNotIn(str(outside_cfg.resolve()), log_text)
            self.assertNotIn(str(outside_cfg / "opencode"), log_text)
            self.assertNotIn(str((outside_cfg / "opencode").resolve()), log_text)
            self.assertNotIn(str(self.fake_home), log_text)

    def test_sibling_prefix_symlink_escaping_home_is_not_bound(self):
        fake_home = self.root / "home"
        self.assertEqual(fake_home, self.fake_home)
        sibling = self.root / "home-evil" / "secret"
        sibling.mkdir(parents=True, mode=0o700)
        (fake_home / ".codex").symlink_to(sibling, target_is_directory=True)

        with contextlib.ExitStack() as stack:
            with self.assertLogs(LOGGER_NAME, level="WARNING") as captured:
                wrapped, extra_env = self._run_sandbox(stack, ["codex", "exec"], "codex")

            throwaway_home = Path(extra_env["HOME"])
            self.assertEqual(_login_binds(wrapped, throwaway_home), [])
            self.assertNotIn(str(sibling), wrapped)
            self.assertNotIn(str(sibling.resolve()), wrapped)
            self.assertNotIn(str(fake_home / ".codex"), wrapped)
            self.assertNotIn(str(Path(extra_env["HOME"]) / ".codex"), wrapped)

            log_text = "\n".join(captured.output)
            self.assertIn("sandbox_login_bind_skipped", log_text)
            self.assertIn("symlink_escapes_home", log_text)
            self.assertIn(".codex", log_text)
            self.assertNotIn(str(sibling), log_text)
            self.assertNotIn(str(sibling.resolve()), log_text)
            self.assertNotIn(str(fake_home), log_text)


if __name__ == "__main__":
    unittest.main()
