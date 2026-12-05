import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import sov_agent_lite


REPO_ROOT = Path(sov_agent_lite.__path__[0]).parent.resolve()
SCRIPT = REPO_ROOT / "scripts" / "ci_emit_failure_annotations.py"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"


class TestCiFailureAnnotations(unittest.TestCase):
    def _run_script(self, args, env=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT)] + list(args),
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
        )

    def test_emits_one_annotation_per_failing_test_with_file_line_and_bounded_traceback(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/ci_emit_failure_annotations.py missing")
        filler = ("filler " + ("x" * 80) + "\n") * 40
        self.assertGreater(len(filler), 2000)
        log_text = (
            ("=" * 70) + "\n"
            "FAIL: test_one (tests.test_alpha.Tests.test_one)\n"
            + ("-" * 70) + "\n"
            "Traceback (most recent call last):\n"
            f'  File "{REPO_ROOT}/tests/test_alpha.py", line 18, in test_one\n'
            "    self.assertEqual(200, 401)\n"
            "AssertionError: 200 != 401\n"
            "\n"
            + ("=" * 70) + "\n"
            "ERROR: test_capacity_reports_explicit_only_for_each_lane "
            "(tests.test_explicit_only_lanes.Tests."
            "test_capacity_reports_explicit_only_for_each_lane)\n"
            + ("-" * 70) + "\n"
            "Traceback (most recent call last):\n"
            + filler
            + f'  File "{REPO_ROOT}/sov_agent_lite/router.py", line 99, in handle\n'
            "    payload.get('lane')\n"
            "AttributeError: 'str' object has no attribute 'get'\n"
            "\n"
            + ("-" * 70) + "\n"
            "Ran 2 tests in 0.1s\n"
            "\n"
            "FAILED (failures=1, errors=1)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "unittest_full.log"
            log_path.write_text(log_text, encoding="utf-8")
            result = self._run_script(
                [
                    "--unittest-log", str(log_path),
                    "--repo-root", str(REPO_ROOT),
                ]
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 2, result.stdout)
        for line in lines:
            self.assertTrue(line.startswith("::error "), line)
            self.assertNotIn("\n", line)
            self.assertNotIn("\r", line)
        line1 = lines[0]
        self.assertIn("file=tests/test_alpha.py", line1)
        self.assertIn("line=18", line1)
        self.assertIn("test_one", line1)
        self.assertIn(
            "    self.assertEqual(200, 401)%0AAssertionError: 200 != 401",
            line1,
        )
        self.assertIn("FAIL: test_one", line1)
        line2 = lines[1]
        self.assertIn("file=sov_agent_lite/router.py", line2)
        self.assertIn("line=99", line2)
        self.assertIn(
            "test_capacity_reports_explicit_only_for_each_lane", line2
        )
        self.assertIn(
            "    payload.get('lane')%0AAttributeError: 'str' object has no attribute 'get'",
            line2,
        )
        self.assertIn(
            "ERROR: test_capacity_reports_explicit_only_for_each_lane",
            line2,
        )
        self.assertLessEqual(len(line2), 1000, line2)

    def test_annotation_scrubs_regex_and_env_secrets_and_escapes_workflow_chars(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/ci_emit_failure_annotations.py missing")
        fake_tok = "tok-" + "secretvalue98765"
        fake_bearer_token = "abc123def456ghi789"
        fake_bearer = "Bearer " + fake_bearer_token
        fake_dsn = (
            "postgresql://postgres:" + "pgpass_secret_42"
            + "@127.0.0.1:5432/sov_agent_test"
        )
        opaque_canary = "canary_opaque_val_9481"
        short_key = "k9x"
        url_password = "pw7x"
        database_url = (
            "postgresql://dbuser:" + "pw7x" + "@db.example.invalid:5432/app"
        )
        keyword_password = "kw_pw_91"
        keyword_dsn = "host=db user=u password=" + "kw_pw_91"
        redis_token = "rtok77"
        redis_url = "redis://" + "rtok77" + "@cache.example.invalid:6379/0"
        query_token = "qtok88"
        callback_url = "https://example.invalid/hook?token=" + "qtok88"
        db_pass = "p5z"
        log_text = (
            ("=" * 70) + "\n"
            "FAIL: test_secret_leak (tests.test_secrets.Tests.test_secret_leak)\n"
            + ("-" * 70) + "\n"
            "Traceback (most recent call last):\n"
            f'  File "{REPO_ROOT}/tests/test_secrets.py", line 42, in test_secret_leak\n'
            f"    auth={fake_bearer} dsn={fake_dsn} token={fake_tok} "
            f"opaque={opaque_canary} short={short_key} "
            f"bare_url_pw={url_password} database_url={database_url} "
            f"kw={keyword_password} kwdsn={keyword_dsn} "
            f"redis={redis_url} redis_tok={redis_token} "
            f"callback={callback_url} qtok={query_token} dbpass={db_pass}\n"
            "    progress=100%: a,b:c %, tail: x,y\n"
            f"AssertionError: kw={keyword_password} redis={redis_token} "
            f"qtok={query_token} dbpass={db_pass} "
            f"secret check failed opaque={opaque_canary} "
            f"short={short_key} urlpw={url_password} 100%, a:b, c\n"
            "\n"
            + ("-" * 70) + "\n"
            "Ran 1 test in 0.1s\n"
            "\n"
            "FAILED (failures=1)\n"
        )
        env = dict(os.environ)
        env["CUSTOM_API_TOKEN"] = fake_tok
        env["SOV_AGENT_TEST_DSN"] = fake_dsn
        env["ENCRYPTION_KEY"] = "canary_opaque_val_9481"
        env["APIKEY"] = "k9x"
        env["TEST_DB_URL"] = database_url
        env["DATABASE_URL"] = keyword_dsn
        env["DB_CONN_URL"] = keyword_dsn
        env["REDIS_URL"] = redis_url
        env["CALLBACK_URL"] = callback_url
        env["DB_PASS"] = db_pass
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "unittest_secrets.log"
            log_path.write_text(log_text, encoding="utf-8")
            result = self._run_script(
                [
                    "--unittest-log", str(log_path),
                    "--repo-root", str(REPO_ROOT),
                ],
                env=env,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(result.stdout.splitlines()), 1, result.stdout)
        lines = result.stdout.splitlines()
        self.assertTrue(lines[0].startswith("::error "), lines[0])
        secrets = [
            fake_bearer_token,
            fake_bearer,
            "pgpass_secret_42",
            fake_dsn,
            fake_tok,
            opaque_canary,
            short_key,
            url_password,
            database_url,
            keyword_password,
            keyword_dsn,
            redis_token,
            redis_url,
            query_token,
            callback_url,
            db_pass,
        ]
        for secret in secrets:
            self.assertNotIn(secret, result.stdout)
            self.assertNotIn(secret, result.stderr)
        self.assertNotIn("CUSTOM_API_TOKEN=", result.stdout)
        self.assertNotIn("CUSTOM_API_TOKEN=", result.stderr)
        self.assertIn("[REDACTED]", result.stdout)
        self.assertIn("%0A", result.stdout)
        self.assertIn("%25", result.stdout)

    def test_caps_annotations_at_ten_and_emits_red_green_gate_failure_and_handles_missing_logs(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/ci_emit_failure_annotations.py missing")
        blocks = []
        for index in range(15):
            blocks.append(
                ("=" * 70) + "\n"
                f"FAIL: test_case_{index} (tests.test_bulk.Tests.test_case_{index})\n"
                + ("-" * 70) + "\n"
                "Traceback (most recent call last):\n"
                f'  File "{REPO_ROOT}/tests/test_bulk.py", line {10 + index}, in test_case_{index}\n'
                f"    self.fail('boom {index}')\n"
                f"AssertionError: boom {index}\n"
            )
        bulk_log = "\n".join(blocks) + "\nRan 15 tests in 0.1s\n\nFAILED (failures=15)\n"
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "unittest_bulk.log"
            log_path.write_text(bulk_log, encoding="utf-8")
            result = self._run_script(
                [
                    "--unittest-log", str(log_path),
                    "--repo-root", str(REPO_ROOT),
                ]
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 10, result.stdout)
        for line in lines:
            self.assertTrue(line.startswith("::error "), line)

        payload = {
            "ok": False,
            "stage": "base_test_not_red",
            "passed_on_base": ["tests/test_sample.py::T.test_x"],
            "reason": "One or more new tests passed on unfixed base_ref.",
        }
        with tempfile.TemporaryDirectory() as tmp:
            clean_log = Path(tmp) / "unittest_clean.log"
            clean_log.write_text(
                "Ran 1 test in 0.01s\n\nOK\n", encoding="utf-8"
            )
            json_path = Path(tmp) / "red_green.json"
            json_path.write_text(json.dumps(payload), encoding="utf-8")
            result = self._run_script(
                [
                    "--unittest-log", str(clean_log),
                    "--red-green-json", str(json_path),
                    "--repo-root", str(REPO_ROOT),
                ]
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1, result.stdout)
        self.assertTrue(lines[0].startswith("::error "), lines[0])
        self.assertIn("red_green_gate", lines[0])
        self.assertIn("base_test_not_red", lines[0])
        self.assertIn("tests/test_sample.py::T.test_x", lines[0])

        with tempfile.TemporaryDirectory() as tmp:
            missing_log = Path(tmp) / "missing_unittest.log"
            missing_json = Path(tmp) / "missing_red_green.json"
            result = self._run_script(
                [
                    "--unittest-log", str(missing_log),
                    "--red-green-json", str(missing_json),
                    "--repo-root", str(REPO_ROOT),
                ]
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_ci_workflow_adds_failure_annotation_step_without_changing_triggers_permissions_or_job(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/ci_emit_failure_annotations.py missing")
        self.assertTrue(CI_YML.is_file(), ".github/workflows/ci.yml missing")
        text = CI_YML.read_text(encoding="utf-8")
        lines = text.splitlines()

        self.assertIn("jobs:", lines)
        jobs_index = lines.index("jobs:")
        header = [line for line in lines[:jobs_index] if line.strip()]
        self.assertEqual(
            header,
            [
                "name: ci",
                "on:",
                "  pull_request:",
                "  push:",
                "    branches: [main]",
                "permissions:",
                "  contents: read",
            ],
        )

        job_names = []
        job_lines = []
        unexpected_job_lines = []
        for line in lines[jobs_index + 1:]:
            if not line.strip():
                continue
            if line.lstrip().startswith("#"):
                continue
            match = re.match(r"^  ([^\s:#][^:]*):", line)
            if match:
                job_names.append(match.group(1).strip())
                job_lines.append(line)
            elif not line.startswith("   "):
                unexpected_job_lines.append(line)
        self.assertEqual(unexpected_job_lines, [])
        self.assertEqual(job_names, ["test-pg17"])
        self.assertEqual(job_lines, ["  test-pg17:"])

        self.assertIn("    steps:", lines)
        steps_index = lines.index("    steps:")
        self.assertGreater(steps_index, jobs_index)
        step_starts = [
            index
            for index in range(steps_index + 1, len(lines))
            if lines[index].startswith("      - ")
        ]
        self.assertTrue(step_starts, "no steps found under test-pg17")
        steps = []
        for position, start in enumerate(step_starts):
            end = (
                step_starts[position + 1]
                if position + 1 < len(step_starts)
                else len(lines)
            )
            block = lines[start:end]
            while block and not block[-1].strip():
                block = block[:-1]
            steps.append(block)

        active_run_lines = []
        unittest_step = None
        red_green_step = None
        for block in steps:
            in_run_block = False
            run_indent = None
            heredoc_delim = None
            heredoc_strip_tabs = False
            block_run_lines = []
            for line in block:
                if line.startswith("        run:"):
                    in_run_block = True
                    run_indent = None
                    heredoc_delim = None
                    heredoc_strip_tabs = False
                    remainder = line[len("        run:"):].strip()
                    if remainder and remainder not in ("|", "|-", "|+", ">", ">-", ">+") and not remainder.startswith("#"):
                        active_run_lines.append(remainder)
                        block_run_lines.append(remainder)
                        hd = re.search(r"<<(-)?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", remainder)
                        if hd:
                            heredoc_strip_tabs = bool(hd.group(1))
                            heredoc_delim = hd.group(2)
                    continue
                if in_run_block:
                    if not line.strip():
                        continue
                    if run_indent is None:
                        run_indent = len(line) - len(line.lstrip(" "))
                    if len(line) - len(line.lstrip(" ")) < run_indent:
                        in_run_block = False
                        run_indent = None
                        heredoc_delim = None
                        heredoc_strip_tabs = False
                        continue
                    shell_line = line[run_indent:]
                    if heredoc_delim is not None:
                        candidate = shell_line.lstrip("\t") if heredoc_strip_tabs else shell_line
                        if candidate == heredoc_delim:
                            heredoc_delim = None
                            heredoc_strip_tabs = False
                        continue
                    if shell_line.lstrip().startswith("#"):
                        continue
                    stripped = shell_line.strip()
                    active_run_lines.append(stripped)
                    block_run_lines.append(stripped)
                    hd = re.search(r"<<(-)?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", shell_line)
                    if hd:
                        heredoc_strip_tabs = bool(hd.group(1))
                        heredoc_delim = hd.group(2)
            if "python3 -W error -m unittest discover -s tests -v 2>&1 | tee /tmp/unittest_full.log" in block_run_lines:
                unittest_step, unittest_run_lines = block, list(block_run_lines)
            if 'python3 -W error -m sov_qa.red_green_gate --repo . --base "$BASE_SHA" --json --test-cmd python3 -W error -m unittest discover -s tests -v | tee /tmp/red_green.json' in block_run_lines:
                red_green_step, red_green_run_lines = block, list(block_run_lines)

        self.assertIn(
            "python3 -W error -m unittest discover -s tests -v 2>&1 | tee /tmp/unittest_full.log",
            active_run_lines,
        )
        self.assertIn(
            'python3 -W error -m sov_qa.red_green_gate --repo . --base "$BASE_SHA" --json --test-cmd python3 -W error -m unittest discover -s tests -v | tee /tmp/red_green.json',
            active_run_lines,
        )
        self.assertIsNotNone(unittest_step)
        self.assertFalse(
            any(line.startswith(("        if:", "      - if:")) for line in unittest_step),
            unittest_step,
        )
        self.assertIsNotNone(red_green_step)
        self.assertIn(
            "        if: github.event_name == 'pull_request'",
            red_green_step,
        )
        self.assertEqual(
            steps[-1],
            [
                "      - name: Emit failure annotations",
                "        if: failure()",
                "        run: python3 scripts/ci_emit_failure_annotations.py --unittest-log /tmp/unittest_full.log --red-green-json /tmp/red_green.json",
            ],
        )
        unittest_cmd = "python3 -W error -m unittest discover -s tests -v 2>&1 | tee /tmp/unittest_full.log"
        red_green_cmd = 'python3 -W error -m sov_qa.red_green_gate --repo . --base "$BASE_SHA" --json --test-cmd python3 -W error -m unittest discover -s tests -v | tee /tmp/red_green.json'
        for run_lines, cmd in (
            (unittest_run_lines, unittest_cmd),
            (red_green_run_lines, red_green_cmd),
        ):
            cmd_idx = run_lines.index(cmd)
            self.assertFalse(
                any(line.endswith("\\") for line in run_lines[:cmd_idx]),
                run_lines,
            )
            self.assertGreater(cmd_idx, 0, run_lines)
            self.assertEqual(run_lines[cmd_idx - 1], "set -o pipefail", run_lines)


if __name__ == "__main__":
    unittest.main()
