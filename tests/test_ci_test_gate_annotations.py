import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import sov_agent_lite

REPO_ROOT = Path(sov_agent_lite.__path__[0]).parent.resolve()
SCRIPT = REPO_ROOT / "scripts" / "ci_emit_failure_annotations.py"

ANNOT_PREFIX = ":" + ":" + "error "
TOKEN_ENV_NAME = "LIVE_" + "TOKEN"
SECRET_ENV_NAME = "TG_" + "SECRET_" + "KEY"


class TestCiTestGateAnnotations(unittest.TestCase):
    def _run_script(self, args, env):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
        )

    def _clean_env(self):
        env = dict(os.environ)
        env.pop("BASE_SHA", None)
        env.pop("GITHUB_EVENT_PATH", None)
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        return env

    def test_annotates_text_test_gate_log_skips_baseline_and_scrubs_secrets(self):
        canary = "opaque_canary_" + "tg_" + "731"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate_log = tmp_path / "test_gate.log"
            unittest_log = tmp_path / "unittest.log"
            gate_log.write_text(
                "tests/test_alpha.py:42: swallowed_exception: "
                "Exception handler hides failure (leak=" + canary + ").\n"
                "tests/test_beta.py:19: tautological_or_dead_branch: "
                "Constant branch.\n"
                "baseline_summary: 3 pre-existing finding(s) outside "
                "added lines (non-blocking)\n"
                "baseline (non-blocking): tests/test_alpha.py:10: "
                "swallowed_exception: Pre-existing handler.\n",
                encoding="utf-8",
            )
            unittest_log.write_text("OK\n", encoding="utf-8")
            env = self._clean_env()
            env[SECRET_ENV_NAME] = canary
            result = self._run_script(
                [
                    "--unittest-log",
                    str(unittest_log),
                    "--test-gate-log",
                    str(gate_log),
                ],
                env,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0][: len(ANNOT_PREFIX)], ANNOT_PREFIX)
        self.assertEqual(lines[1][: len(ANNOT_PREFIX)], ANNOT_PREFIX)
        self.assertIn("file=tests/test_alpha.py,line=42,title=test_gate%3A swallowed_exception", lines[0])
        self.assertIn("FAIL: test_gate", lines[0])
        self.assertIn("[REDACTED]", lines[0])
        self.assertNotIn(canary, result.stdout)
        self.assertNotIn(canary, result.stderr)
        self.assertIn("file=tests/test_beta.py,line=19,title=test_gate%3A tautological_or_dead_branch", lines[1])
        self.assertNotIn("Pre-existing handler", result.stdout)
        self.assertNotIn("baseline", result.stdout)

    def test_annotates_json_test_gate_log_and_caps_at_ten(self):
        findings = [
            {
                "file": "tests/test_cap_%d.py" % index,
                "line": 10 + index,
                "rule": "swallowed_exception",
                "message": "Blocking finding %d" % index,
            }
            for index in range(12)
        ]
        payload = {
            "ok": False,
            "files_scanned": 1,
            "findings": findings,
            "baseline_findings": [
                {
                    "file": "tests/test_old.py",
                    "line": 5,
                    "rule": "swallowed_exception",
                    "message": "old baseline",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate_log = tmp_path / "test_gate.json"
            unittest_log = tmp_path / "unittest.log"
            gate_log.write_text(json.dumps(payload), encoding="utf-8")
            unittest_log.write_text("OK\n", encoding="utf-8")
            env = self._clean_env()
            result = self._run_script(
                [
                    "--unittest-log",
                    str(unittest_log),
                    "--test-gate-log",
                    str(gate_log),
                ],
                env,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 10)
        for line in lines:
            self.assertEqual(line[: len(ANNOT_PREFIX)], ANNOT_PREFIX)
            self.assertIn("title=test_gate%3A swallowed_exception", line)
        for idx in range(10):
            self.assertIn(f"file=tests/test_cap_{idx}.py,line={10 + idx},title=", lines[idx])
        self.assertNotIn("tests/test_cap_10.py", result.stdout)
        self.assertNotIn("tests/test_cap_11.py", result.stdout)
        self.assertNotIn("old baseline", result.stdout)
        self.assertNotIn("tests/test_old.py", result.stdout)

        small_payload = {
            "ok": False,
            "files_scanned": 1,
            "findings": [
                {
                    "file": "tests/test_gate_00.py",
                    "line": 10,
                    "rule": "swallowed_exception",
                    "message": "Blocking finding 0",
                },
                {
                    "file": "tests/test_gate_01.py",
                    "line": 11,
                    "rule": "swallowed_exception",
                    "message": "Blocking finding 1",
                },
            ],
            "baseline_findings": [
                {
                    "file": "tests/test_old.py",
                    "line": 5,
                    "rule": "swallowed_exception",
                    "message": "old baseline",
                },
                {
                    "file": "tests/test_old2.py",
                    "line": 6,
                    "rule": "swallowed_exception",
                    "message": "old baseline",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gate_log = tmp_path / "test_gate.json"
            unittest_log = tmp_path / "unittest.log"
            gate_log.write_text(json.dumps(small_payload), encoding="utf-8")
            unittest_log.write_text("OK\n", encoding="utf-8")
            env = self._clean_env()
            result = self._run_script(
                [
                    "--unittest-log",
                    str(unittest_log),
                    "--test-gate-log",
                    str(gate_log),
                ],
                env,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertEqual(line[: len(ANNOT_PREFIX)], ANNOT_PREFIX)
            self.assertIn("title=test_gate%3A swallowed_exception", line)
        self.assertIn("file=tests/test_gate_00.py,line=10,title=", lines[0])
        self.assertIn("file=tests/test_gate_01.py,line=11,title=", lines[1])
        self.assertNotIn("old baseline", result.stdout)
        self.assertNotIn("tests/test_old.py", result.stdout)
        self.assertNotIn("tests/test_old2.py", result.stdout)

    def test_live_base_sha_fallback_scans_changed_test_files_and_handles_missing_sov_qa(self):
        canary = "opaque_canary_" + "live_" + "4815"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            tests_dir = repo / "tests"
            docs_dir = repo / "docs"
            tests_dir.mkdir(parents=True)
            docs_dir.mkdir(parents=True)
            (tests_dir / "test_existing.py").write_text(
                "STATUS = 'clean'\n", encoding="utf-8"
            )
            (tests_dir / "test_unchanged.py").write_text(
                "STATUS = 'unchanged'\n", encoding="utf-8"
            )
            (docs_dir / "readme.txt").write_text(
                "readme v1\n", encoding="utf-8"
            )
            git_env = self._clean_env()
            git_env["GIT_AUTHOR_NAME"] = "Gate Test"
            git_env["GIT_AUTHOR_EMAIL"] = "gate-test@example.com"
            git_env["GIT_COMMITTER_NAME"] = "Gate Test"
            git_env["GIT_COMMITTER_EMAIL"] = "gate-test@example.com"

            def _git(args):
                completed = subprocess.run(
                    ["git", *args],
                    capture_output=True,
                    text=True,
                    cwd=str(repo),
                    env=git_env,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                return completed

            _git(["init"])
            _git(["config", "user.name", "Gate Test"])
            _git(["config", "user.email", "gate-test@example.com"])
            _git(["add", "tests/test_existing.py", "tests/test_unchanged.py", "docs/readme.txt"])
            _git(["commit", "-m", "base"])
            base_sha = _git(["rev-parse", "HEAD"]).stdout.strip()
            self.assertEqual(len(base_sha), 40)
            (tests_dir / "test_existing.py").write_text(
                "STATUS = 'changed'\nEXTRA = 'added'\n", encoding="utf-8"
            )
            (docs_dir / "readme.txt").write_text(
                "readme v2\n", encoding="utf-8"
            )
            _git(["add", "tests/test_existing.py", "docs/readme.txt"])
            _git(["commit", "-m", "pr change"])

            ok_log = tmp_path / "unittest.log"
            ok_log.write_text("OK\n", encoding="utf-8")
            missing_json = tmp_path / "missing_red_green.json"
            calls_log = tmp_path / "calls_log"

            stub_root = tmp_path / "stub_root"
            stub_pkg = stub_root / "sov_qa"
            stub_pkg.mkdir(parents=True)
            (stub_pkg / "__init__.py").write_text("", encoding="utf-8")
            stub_lines = [
                "import json",
                "from pathlib import Path",
                "CALLS_LOG = " + repr(str(calls_log)),
                "EXPECTED_BASE = " + repr(base_sha),
                "CANARY = " + repr(canary),
                "def scan_tests(target, *, base_ref=None, repo=None):",
                "    _entry = [str(Path(str(target)).resolve()), base_ref, str(Path(str(repo)).resolve()) if repo is not None else None]",
                "    with open(CALLS_LOG, 'a', encoding='utf-8') as _fh:",
                "        _fh.write(json.dumps(_entry) + '\\n')",
                "    name = Path(str(target)).name",
                "    if name == 'test_existing.py' and base_ref == EXPECTED_BASE and repo is not None:",
                "        return {'ok': False, 'findings': [{'file': str(target), 'line': 12, 'rule': 'swallowed_exception', 'message': 'Added handler leaks ' + CANARY}]}",
                "    return {'ok': True, 'findings': []}",
                "",
            ]
            (stub_pkg / "test_gate.py").write_text(
                "\n".join(stub_lines), encoding="utf-8"
            )

            script_args = [
                "--unittest-log",
                str(ok_log),
                "--red-green-json",
                str(missing_json),
                "--repo-root",
                str(repo),
                "--base-sha",
                base_sha,
            ]

            env_live = self._clean_env()
            existing_pythonpath = env_live.get("PYTHONPATH")
            if existing_pythonpath:
                env_live["PYTHONPATH"] = (
                    str(stub_root) + os.pathsep + existing_pythonpath
                )
            else:
                env_live["PYTHONPATH"] = str(stub_root)
            env_live[TOKEN_ENV_NAME] = canary
            live_result = self._run_script(script_args, env_live)
            self.assertEqual(live_result.returncode, 0)
            self.assertEqual(live_result.stderr, "")
            live_lines = live_result.stdout.splitlines()
            self.assertEqual(len(live_lines), 1)
            self.assertEqual(
                live_lines[0][: len(ANNOT_PREFIX)], ANNOT_PREFIX
            )
            self.assertIn("file=tests/test_existing.py,line=12,title=test_gate%3A swallowed_exception", live_lines[0])
            self.assertIn("[REDACTED]", live_lines[0])
            self.assertNotIn(canary, live_result.stdout)
            self.assertNotIn(canary, live_result.stderr)
            recorded_calls = [
                json.loads(line)
                for line in calls_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(recorded_calls, [[str((repo / "tests" / "test_existing.py").resolve()), base_sha, str(repo.resolve())]])

            calls_log.write_text("", encoding="utf-8")
            event_path = tmp_path / "github_event.json"
            event_path.write_text(
                json.dumps({"pull_request": {"base": {"sha": base_sha}}}),
                encoding="utf-8",
            )
            event_script_args = [
                "--unittest-log",
                str(ok_log),
                "--red-green-json",
                str(missing_json),
                "--repo-root",
                str(repo),
            ]
            env_event = self._clean_env()
            existing_event_pythonpath = env_event.get("PYTHONPATH")
            if existing_event_pythonpath:
                env_event["PYTHONPATH"] = (
                    str(stub_root) + os.pathsep + existing_event_pythonpath
                )
            else:
                env_event["PYTHONPATH"] = str(stub_root)
            env_event[TOKEN_ENV_NAME] = canary
            env_event["GITHUB_EVENT_PATH"] = str(event_path)
            event_result = self._run_script(event_script_args, env_event)
            self.assertEqual(event_result.returncode, 0)
            self.assertEqual(event_result.stderr, "")
            event_lines = event_result.stdout.splitlines()
            self.assertEqual(len(event_lines), 1)
            self.assertEqual(
                event_lines[0][: len(ANNOT_PREFIX)], ANNOT_PREFIX
            )
            self.assertIn("file=tests/test_existing.py,line=12,title=test_gate%3A swallowed_exception", event_lines[0])
            self.assertIn("[REDACTED]", event_lines[0])
            self.assertNotIn(canary, event_result.stdout)
            self.assertNotIn(canary, event_result.stderr)
            event_calls = [
                json.loads(line)
                for line in calls_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(event_calls, [[str((repo / "tests" / "test_existing.py").resolve()), base_sha, str(repo.resolve())]])

            broken_root = tmp_path / "broken_root"
            broken_pkg = broken_root / "sov_qa"
            broken_pkg.mkdir(parents=True)
            (broken_pkg / "__init__.py").write_text(
                "raise ImportError('not installed')\n", encoding="utf-8"
            )
            env_broken = self._clean_env()
            existing_broken_path = env_broken.get("PYTHONPATH")
            if existing_broken_path:
                env_broken["PYTHONPATH"] = (
                    str(broken_root) + os.pathsep + existing_broken_path
                )
            else:
                env_broken["PYTHONPATH"] = str(broken_root)
            env_broken[TOKEN_ENV_NAME] = canary
            broken_result = self._run_script(script_args, env_broken)
            self.assertEqual(broken_result.returncode, 0)
            self.assertEqual(broken_result.stdout, "")
            self.assertEqual(broken_result.stderr, "")


if __name__ == "__main__":
    unittest.main()
