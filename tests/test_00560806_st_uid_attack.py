"""Attack tests for owner-uid enforcement in secrets_loader."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sov_agent_lite.secrets_loader import load_secret_file

CANARY = "canary-secret-00560806-do-not-leak"


class TestStUidAttack(unittest.TestCase):
    def _write_secret(self, root):
        path = Path(root) / "secret.txt"
        path.write_text(CANARY + "\n", encoding="utf-8")
        path.chmod(0o400)
        return path

    def test_non_owner_uid_refused_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_secret(tmp)
            real_uid = os.stat(path).st_uid
            with mock.patch("os.geteuid", return_value=real_uid + 1):
                with self.assertRaises(PermissionError) as ctx:
                    load_secret_file(
                        "SOV_TEST_UID_SECRET", file_path=str(path)
                    )
            message = str(ctx.exception)
            self.assertIn("uid", message.lower())
            self.assertTrue("owner" in message.lower())
            self.assertNotIn(CANARY, message)
            loaded = load_secret_file(
                "SOV_TEST_UID_SECRET", file_path=str(path)
            )
            self.assertEqual(loaded, CANARY)

    def test_toctou_fstat_uid_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_secret(tmp)
            real_fstat = os.fstat

            def fake_fstat(fd):
                result = real_fstat(fd)
                return os.stat_result(
                    (
                        result.st_mode,
                        result.st_ino,
                        result.st_dev,
                        result.st_nlink,
                        os.geteuid() + 1,
                        result.st_gid,
                        result.st_size,
                        result.st_atime,
                        result.st_mtime,
                        result.st_ctime,
                    )
                )

            with mock.patch("os.fstat", side_effect=fake_fstat):
                with self.assertRaises(PermissionError) as ctx:
                    load_secret_file(
                        "SOV_TEST_UID_SECRET", file_path=str(path)
                    )
            message = str(ctx.exception)
            self.assertIn("uid", message.lower())
            self.assertNotIn(CANARY, message)


if __name__ == "__main__":
    unittest.main()
