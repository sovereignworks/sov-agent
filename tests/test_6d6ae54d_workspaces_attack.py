import stat
import tempfile
import unittest
from pathlib import Path

from sov_agent_lite.workspaces import AuthorWorkspace
from sov_agent_lite.workspaces import create_author_workspace
from sov_agent_lite.workspaces import resolve_deadline_s


class WorkspacesAttackTests(unittest.TestCase):
    def _base_root(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def test_unauthorized_caller_refused_extended_deadline(self):
        self.assertEqual(resolve_deadline_s(600.0), 600.0)
        with self.assertRaises(PermissionError):
            resolve_deadline_s(601.0)
        with self.assertRaises(PermissionError):
            resolve_deadline_s(1200.0, caller_policy={})
        with self.assertRaises(PermissionError):
            resolve_deadline_s(1200.0, caller_policy={"allow_extended_deadline": False})

    def test_authorized_caller_allowed_up_to_policy_cap(self):
        policy = {"allow_extended_deadline": True}
        self.assertEqual(resolve_deadline_s(1200.0, caller_policy=policy), 1200.0)
        self.assertEqual(resolve_deadline_s(3600.0, caller_policy=policy), 3600.0)
        capped = {"allow_extended_deadline": True, "max_deadline_s": 900.0}
        self.assertEqual(resolve_deadline_s(900.0, caller_policy=capped), 900.0)
        with self.assertRaises(ValueError):
            resolve_deadline_s(901.0, caller_policy=capped)

    def test_authorized_caller_refused_above_absolute_cap(self):
        policy = {"allow_extended_deadline": True}
        with self.assertRaises(ValueError):
            resolve_deadline_s(3601.0, caller_policy=policy)
        with self.assertRaises(ValueError):
            resolve_deadline_s(7200.0, caller_policy=policy)
        greedy = {"allow_extended_deadline": True, "max_deadline_s": 7200.0}
        with self.assertRaises(ValueError):
            resolve_deadline_s(1200.0, caller_policy=greedy)

    def test_invalid_deadline_values_refused(self):
        for bad in (0.0, -1.0, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                resolve_deadline_s(bad, caller_policy={"allow_extended_deadline": True})

    def test_unauthorized_writable_workspace_refused(self):
        base_root = self._base_root()
        with self.assertRaises(PermissionError):
            create_author_workspace(base_root, "call-1234", writable=True)
        with self.assertRaises(PermissionError):
            create_author_workspace(base_root, "call-1234", caller_policy={}, writable=True)
        allowed = create_author_workspace(
            base_root, "call-1234", caller_policy={"allow_writable_workspace": True}, writable=True
        )
        self.assertIsInstance(allowed, AuthorWorkspace)

    def test_path_traversal_call_id_refused(self):
        base_root = self._base_root()
        with self.assertRaises(ValueError):
            create_author_workspace(base_root, "../escape")
        with self.assertRaises(ValueError):
            create_author_workspace(base_root, "a/b")
        with self.assertRaises(ValueError):
            create_author_workspace(base_root, "..")
        self.assertFalse((base_root.parent / "escape").exists())

    def test_symlink_base_root_refused(self):
        root = self._base_root()
        real = root / "real"
        real.mkdir()
        link = root / "link"
        link.symlink_to(real, target_is_directory=True)
        workspace = create_author_workspace(link, "call-1234")
        with self.assertRaises((OSError, ValueError)):
            workspace.__enter__()
        self.assertFalse((real / "call-1234").exists())

    def test_valid_workspace_created_and_cleaned_up(self):
        base_root = self._base_root()
        with create_author_workspace(base_root, "call-1234") as path:
            self.assertTrue(path.is_dir())
            self.assertEqual(path.parent, base_root.resolve())
            self.assertTrue(path.resolve().is_relative_to(base_root.resolve()))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            created = path
        self.assertFalse(created.exists())

    def test_workspace_cleaned_up_on_exception(self):
        base_root = self._base_root()
        created = None
        with self.assertRaises(RuntimeError):
            with create_author_workspace(base_root, "call-5678") as path:
                created = path
                self.assertTrue(path.is_dir())
                raise RuntimeError("boom")
        self.assertIsNotNone(created)
        self.assertFalse(created.exists())


if __name__ == "__main__":
    unittest.main()
