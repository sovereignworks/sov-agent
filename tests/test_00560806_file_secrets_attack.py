import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PG_DSN = "postgresql://user:secret@127.0.0.1:5432/db"
TOKEN_BODY = json.dumps({"tok-1234567890123456": "console"})
CLEAN_ENV_KEYS = (
    "SOV_AGENT_DSN",
    "SOV_AGENT_TOKENS_FILE",
    "SOV_AGENT_TEST_DSN",
    "CREDENTIALS_DIRECTORY",
)


class FileSecretsAttackTests(unittest.TestCase):
    def _run_cli(self, args, env_extra=None):
        env = os.environ.copy()
        for key in CLEAN_ENV_KEYS:
            env.pop(key, None)
        if env_extra is not None:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-W", "error", "-m", "sov_agent_lite.cli", *args],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )

    def _write_mode(self, path, content, mode):
        path.write_text(content, encoding="utf-8")
        os.chmod(path, mode)

    def test_env_var_and_cli_dsn_secrets_refused_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            doctor_pg = self._run_cli(["doctor", "--db", PG_DSN])
            self.assertNotEqual(doctor_pg.returncode, 0)
            self.assertTrue(
                "pg_dsn_cli_flag_forbidden" in doctor_pg.stderr.lower()
                or "dsn-file" in doctor_pg.stderr.lower()
            )
            self.assertNotIn("secret", doctor_pg.stderr)
            migrate_pg = self._run_cli(["migrate", "--dsn", PG_DSN])
            self.assertNotEqual(migrate_pg.returncode, 0)
            self.assertTrue(
                "dsn_cli_flag_forbidden" in migrate_pg.stderr.lower()
                or "dsn-file" in migrate_pg.stderr.lower()
            )
            self.assertNotIn("secret", migrate_pg.stderr)
            local_db = tmp / "local.db"
            env_doctor = self._run_cli(
                ["doctor", "--db", str(local_db)],
                env_extra={"SOV_AGENT_DSN": PG_DSN},
            )
            self.assertNotEqual(env_doctor.returncode, 0)
            self.assertIn("environment", env_doctor.stderr.lower())
            self.assertNotIn("secret", env_doctor.stderr)

    def test_insecure_mode_and_symlink_secret_files_refused(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            local_db = tmp / "local.db"
            config_path = tmp / "cfg.json"
            self._write_mode(config_path, "{}", 0o600)
            world_readable = tmp / "tokens_644.json"
            self._write_mode(world_readable, TOKEN_BODY, 0o644)
            group_readable = tmp / "tokens_640.json"
            self._write_mode(group_readable, TOKEN_BODY, 0o640)
            symlink_target = tmp / "tokens_target.json"
            self._write_mode(symlink_target, TOKEN_BODY, 0o400)
            symlink_path = tmp / "tokens_link.json"
            os.symlink(symlink_target, symlink_path)
            candidates = (world_readable, group_readable, symlink_path)
            for candidate in candidates:
                with self.subTest(candidate=candidate.name):
                    result = self._run_cli(
                        [
                            "serve",
                            "--db",
                            str(local_db),
                            "--config",
                            str(config_path),
                            "--tokens-file",
                            str(candidate),
                            "--port",
                            "0",
                        ]
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(
                        "insecure mode" in result.stderr.lower()
                        or "symlink" in result.stderr.lower()
                        or "permission" in result.stderr.lower()
                    )

    def test_0400_dsn_file_and_systemd_credentials_directory_succeed(self):
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            from_flag_db = tmp / "from_flag.db"
            dsn_file = tmp / "dsn_file.txt"
            self._write_mode(dsn_file, str(from_flag_db), 0o400)
            flag_result = self._run_cli(["doctor", "--dsn-file", str(dsn_file)])
            self.assertEqual(flag_result.returncode, 0, flag_result.stderr)
            self.assertIn("ok", flag_result.stdout.lower())
            cred_dir = tmp / "creds"
            cred_dir.mkdir()
            os.chmod(cred_dir, 0o700)
            from_cred_db = tmp / "from_cred.db"
            cred_file = cred_dir / "sov_agent_dsn"
            self._write_mode(cred_file, str(from_cred_db), 0o400)
            cred_result = self._run_cli(
                ["doctor"],
                env_extra={"CREDENTIALS_DIRECTORY": str(cred_dir)},
            )
            self.assertEqual(cred_result.returncode, 0, cred_result.stderr)
            self.assertIn("ok", cred_result.stdout.lower())


if __name__ == "__main__":
    unittest.main()
