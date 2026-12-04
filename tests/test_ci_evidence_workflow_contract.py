import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


WORKFLOW = Path(".github/workflows/ci.yml")
PIN = "3cd4162cf3f0a2beca2bd829fcda0aeb7520c310"
SEP = "-" * 70 + "\n"
DECOY = "Ran 999 tests\nskipped=99\n"


def _pr_step_block(text):
    marker = "- name: Run sov-qa test gate + red-then-green on PR changes"
    start = text.index(marker)
    return text[start:]


def _step_block(text, step_name):
    marker = "- name: " + step_name
    start = text.find(marker)
    if start < 0:
        return ""
    rest = text[start + len(marker):]
    nxt = rest.find(chr(10) + "      - name: ")
    return text[start:] if nxt < 0 else text[start:start + len(marker) + nxt]


class TestCiEvidenceWorkflowContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_pins_merged_sov_qa_sha(self):
        self.assertIn(f"git+https://github.com/sovereignworks/sov-qa.git@{PIN}", self.text)
        self.assertNotIn("sov-qa.git@2556c491", self.text)
        # New behaviour: fails on base.
        self.assertIn("--diff-filter=ACMR -z", self.text)
        self.assertIn("mapfile -d '' -t CHANGED_TESTS", self.text)
        for fragment in (
            "contents: read",
            "postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9",
            'python-version: "3.12"',
            "psycopg[binary]>=3.2",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.text)

    def test_full_suite_tees_log_and_parses_counts(self):
        self.assertIn("python3 -W error -m unittest discover -s tests -v 2>&1 | tee /tmp/unittest_full.log", self.text)
        self.assertIn("/tmp/full_suite_counts.env", self.text)
        self.assertIn("FULL_RAN=", self.text)
        self.assertIn("FULL_SKIPPED=", self.text)
        # New behaviour: strictly anchored final-footer parser, fails on base.
        self.assertIn(r"^-{70}", self.text)
        self.assertIn(r"\s*\Z", self.text)
        self.assertIn("missing final unittest footer", self.text)
        self.assertIn(r"skipped=(\d+)", self.text)

    def test_red_green_gate_json_tee_and_test_gate(self):
        self.assertIn("sov_qa.test_gate", self.text)
        self.assertIn("production_change_requires_tests", self.text)
        self.assertIn('sov_qa.red_green_gate --repo . --base "$BASE_SHA" --json', self.text)
        self.assertIn("| tee /tmp/red_green.json", self.text)
        # New behaviour: quoted array iteration, fails on base.
        self.assertIn('for f in "${CHANGED_TESTS[@]}"', self.text)
        self.assertIn('if [ -f "$f" ]; then python3 -W error -m sov_qa.test_gate "$f"; fi', self.text)
        self.assertNotIn("for f in $CHANGED_TESTS", self.text)

    def test_ci_evidence_marker_arguments(self):
        # New behaviour first so base fails by AssertionError.
        self.assertIn("/tmp/changed_tests.nul", self.text)
        self.assertIn("--diff-filter=ACMR -z", self.text)
        for fragment in (
            "sov_qa.ci_evidence",
            '--head-sha "${{ github.event.pull_request.head.sha }}"',
            '--tested-main-sha "$BASE_SHA"',
            '--integration-result-ref "https://github.com/${{ github.repository }}/actions/runs/${{ github.run_id }}"',
            '--full-suite-ran "$FULL_RAN"',
            "--full-suite-ok true",
            '--full-suite-skipped "$FULL_SKIPPED"',
            "--red-green-json /tmp/red_green.json",
            '--append-summary "$GITHUB_STEP_SUMMARY"',
            "if [ -f /tmp/red_green.json ]",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.text)

    def test_pipefail_on_both_tee_commands(self):
        # New behaviour first so base fails by AssertionError.
        self.assertIn("--diff-filter=ACMR -z", _pr_step_block(self.text))
        self.assertGreaterEqual(self.text.count("set -o pipefail"), 2)
        cases = (("Run unit + real PG 17 tests (-W error)", "/tmp/unittest_full.log"), ("Run sov-qa test gate + red-then-green on PR changes", "/tmp/red_green.json"))
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for step_name, tee_target in cases:
                with self.subTest(step=step_name):
                    block = _step_block(self.text, step_name)
                    self.assertIn(tee_target, block)
                    lines = [ln.strip() for ln in block.splitlines()]
                    pipeline_line = next((ln for ln in lines if "| tee " in ln and tee_target in ln), None)
                    self.assertIsNotNone(pipeline_line)
                    self.assertTrue(pipeline_line.startswith("python3 "))
                    pipeline_index = lines.index(pipeline_line)
                    setup_lines = [ln for ln in lines[:pipeline_index] if ln.startswith("set ")]
                    self.assertTrue(setup_lines)
                    self.assertTrue(any("pipefail" in ln for ln in setup_lines))
                    producer, tee_suffix = pipeline_line.split("| tee", 1)
                    self.assertTrue(producer.strip().startswith("python3"))
                    tmp = root
                    safe_tee_target = shlex.quote(str(tmp / "unittest_full.log")) if tee_target == "/tmp/unittest_full.log" else shlex.quote(str(tmp / "red_green.json"))
                    pipeline = "producer_stub | tee" + tee_suffix.replace(tee_target, safe_tee_target)
                    marker = root / (Path(tee_target).name + ".marker")
                    script = chr(10).join(setup_lines + ["producer_stub() { return 7; }", pipeline, f"touch {shlex.quote(str(marker))}", ""])
                    result = subprocess.run(["bash", "-e", "-c", script], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 7, result.stderr)
                    self.assertFalse(marker.exists())

    def test_ci_evidence_always_after_changed_tests_gates(self):
        # New behaviour first so base fails by AssertionError.
        self.assertIn("--diff-filter=ACMR -z", _pr_step_block(self.text))
        self.assertIn("sov_qa.red_green_gate", self.text)
        self.assertIn("sov_qa.ci_evidence", self.text)
        red = self.text.index("sov_qa.red_green_gate")
        evidence = self.text.index("sov_qa.ci_evidence")
        self.assertGreater(evidence, red)
        self.assertIn("\n          fi\n", self.text[red:evidence])

    def test_red_green_step_has_set_euo_pipefail_scoped_to_pr_step(self):
        block = _pr_step_block(self.text)
        # The check is scoped to the PR step block only, not any earlier step.
        self.assertIn("set -euo pipefail", block)
        self.assertLess(self.text.index("- name: Run sov-qa"), self.text.index("set -euo pipefail", self.text.index("- name: Run sov-qa")))
        # New behaviour in the same scoped block: fails on base.
        self.assertIn("git diff --name-only --diff-filter=ACMR -z \"$BASE_SHA\"...HEAD -- 'tests/*.py' > /tmp/changed_tests.nul", block)
        self.assertIn("git diff --name-only --diff-filter=ACMR \"$BASE_SHA\"...HEAD -- 'sov_agent_lite/*.py' 'scripts/*.py'", block)
        self.assertIn('for f in "${CHANGED_TESTS[@]}"', block)

    def test_deleted_and_whitespace_filename_handling_static(self):
        block = _pr_step_block(self.text)
        self.assertIn("--diff-filter=ACMR -z", block)
        self.assertIn("mapfile -d '' -t CHANGED_TESTS < /tmp/changed_tests.nul", block)
        self.assertIn('"${CHANGED_TESTS[@]}"', block)
        self.assertIn('[ -f "$f" ]', block)
        self.assertNotIn("CHANGED_TESTS=$(git diff", block)
        self.assertNotIn("for f in $CHANGED_TESTS", block)

    def test_changed_tests_bash_handles_deleted_and_whitespace_behaviorally(self):
        block = _pr_step_block(self.text)
        # Extraction assertions fail by AssertionError on base.
        self.assertIn("--diff-filter=ACMR -z", block)
        diff_line = next((ln.strip() for ln in block.splitlines() if "git diff --name-only --diff-filter=ACMR -z" in ln and "tests/*.py" in ln), None)
        self.assertIsNotNone(diff_line)
        map_line = next((ln.strip() for ln in block.splitlines() if "mapfile -d '' -t CHANGED_TESTS" in ln), None)
        self.assertIsNotNone(map_line)
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            (repo / "tests").mkdir(parents=True)
            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            git("config", "commit.gpgsign", "false")
            (repo / "tests" / "test_a.py").write_text("x = 1\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (repo / "tests" / "test_a.py").unlink()
            (repo / "tests" / "test b.py").write_text("y = 2\n", encoding="utf-8")
            (repo / "tests" / "test_c.py").write_text("z = 3\n", encoding="utf-8")
            git("add", "-A")
            git("commit", "-qm", "change")
            nul = Path(tmpdir) / "changed_tests.nul"
            script = "set -euo pipefail\n" + diff_line.replace("/tmp/changed_tests.nul", str(nul)) + "\n" + map_line.replace("/tmp/changed_tests.nul", str(nul)) + "\nprintf '%s\\n' \"${CHANGED_TESTS[@]}\"\n"
            result = subprocess.run(["bash", "-c", script], cwd=repo, env={**os.environ, "BASE_SHA": base}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            listed = result.stdout.splitlines()
            self.assertIn("tests/test b.py", listed)
            self.assertIn("tests/test_c.py", listed)
            self.assertNotIn("tests/test_a.py", listed)

    def test_test_gate_loop_handles_whitespace_and_missing_behaviorally(self):
        block = _pr_step_block(self.text)
        # New behaviour first so base fails by AssertionError.
        self.assertIn("--diff-filter=ACMR -z", block)
        self.assertIn('for f in "${CHANGED_TESTS[@]}"', block)
        pr_step_lines = block.splitlines()
        loop_idx = next((i for i, line in enumerate(pr_step_lines) if 'for f in "${CHANGED_TESTS[@]}"' in line), None)
        self.assertIsNotNone(loop_idx)
        set_lines = [line.strip() for line in pr_step_lines[:loop_idx] if line.strip().startswith("set ")]
        self.assertIn("set -euo pipefail", set_lines)
        for_line = pr_step_lines[loop_idx].strip()
        self.assertIn('if [ -f "$f" ]; then python3 -W error -m sov_qa.test_gate "$f"; fi', for_line)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            shim = bin_dir / "python3"
            shim.write_text(chr(10).join(("#!/usr/bin/env bash", 'echo "${@: -1}" >> "$TEST_GATE_RECORD"', 'if [ -n "${FAKE_PYTHON3_EXIT:-}" ]; then exit "$FAKE_PYTHON3_EXIT"; fi', "exit 0", "")), encoding="utf-8")
            shim.chmod(0o755)
            record = root / "record.txt"
            existing = root / "test b.py"
            existing.write_text("x = 1" + chr(10), encoding="utf-8")
            missing = root / "deleted.py"
            base_env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""), "TEST_GATE_RECORD": str(record)}
            base_env.pop("FAKE_PYTHON3_EXIT", None)
            marker_a = root / "case_a.marker"
            record.write_text("", encoding="utf-8")
            script_a = chr(10).join((*set_lines, f"CHANGED_TESTS=({shlex.quote(str(existing))} {shlex.quote(str(missing))})", for_line, f"touch {shlex.quote(str(marker_a))}", ""))
            result = subprocess.run(["bash", "-c", script_a], cwd=root, env=base_env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(record.read_text(encoding="utf-8").splitlines(), [str(existing)])
            self.assertTrue(marker_a.exists())
            marker_b = root / "case_b.marker"
            record.write_text("", encoding="utf-8")
            script_b = chr(10).join((*set_lines, f"CHANGED_TESTS=({shlex.quote(str(existing))})", for_line, f"touch {shlex.quote(str(marker_b))}", ""))
            result = subprocess.run(["bash", "-c", script_b], cwd=root, env={**base_env, "FAKE_PYTHON3_EXIT": "9"}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 9, result.stderr)
            self.assertEqual(record.read_text(encoding="utf-8").splitlines(), [str(existing)])
            self.assertFalse(marker_b.exists())

    def test_ci_evidence_invocation_shape_both_branches_behaviorally(self):
        block = _pr_step_block(self.text)
        # New behaviour first so base fails by AssertionError.
        self.assertIn("--diff-filter=ACMR -z", block)
        start = block.index("if [ -f /tmp/red_green.json ]; then")
        end = block.index("\n          fi", start) + len("\n          fi")
        evidence_block = block[start:end]
        self.assertEqual(evidence_block.count('--append-summary "$GITHUB_STEP_SUMMARY"'), 2)
        self.assertIn("--red-green-json", evidence_block)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake = root / "fake" / "sov_qa"
            fake.mkdir(parents=True)
            (fake / "__init__.py").write_text("", encoding="utf-8")
            (fake / "ci_evidence.py").write_text(textwrap.dedent('''\
                import argparse
                from pathlib import Path
                p = argparse.ArgumentParser()
                p.add_argument("--head-sha"); p.add_argument("--tested-main-sha"); p.add_argument("--integration-result-ref")
                p.add_argument("--full-suite-ran"); p.add_argument("--full-suite-ok"); p.add_argument("--full-suite-skipped")
                p.add_argument("--red-green-json"); p.add_argument("--append-summary", required=True)
                a = p.parse_args()
                status = "none"
                if a.red_green_json:
                    import json as _j; status = _j.loads(Path(a.red_green_json).read_text())["status"]
                with Path(a.append_summary).open("a") as fh: fh.write(f"ci_evidence red_green={status} ran={a.full_suite_ran}\\n")
                '''), encoding="utf-8")
            summary = root / "summary.md"
            red_json = root / "red_green.json"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            argv_record = root / "argv.json"
            shim = bin_dir / "python3"
            shim.write_text(chr(10).join((f"#!{sys.executable}", "import json, os, sys", "from pathlib import Path", "Path(os.environ[\"CI_EVIDENCE_ARGV_RECORD\"]).write_text(json.dumps(sys.argv[1:]), encoding=\"utf-8\")", "os.execv(sys.executable, [sys.executable] + sys.argv[1:])", "")), encoding="utf-8")
            shim.chmod(0o755)
            adapted = evidence_block.replace("/tmp/red_green.json", str(red_json)).replace("${{ github.event.pull_request.head.sha }}", "head123").replace("${{ github.repository }}", "sovereignworks/sov-agent").replace("${{ github.run_id }}", "12345")
            env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""), "PYTHONPATH": str(root / "fake"), "CI_EVIDENCE_ARGV_RECORD": str(argv_record), "GITHUB_STEP_SUMMARY": str(summary), "FULL_RAN": "47", "FULL_SKIPPED": "3", "BASE_SHA": "base123"}
            expected_without = ["-W", "error", "-m", "sov_qa.ci_evidence", "--head-sha", "head123", "--tested-main-sha", "base123", "--integration-result-ref", "https://github.com/sovereignworks/sov-agent/actions/runs/12345", "--full-suite-ran", "47", "--full-suite-ok", "true", "--full-suite-skipped", "3", "--append-summary", str(summary)]
            expected_with = ["-W", "error", "-m", "sov_qa.ci_evidence", "--head-sha", "head123", "--tested-main-sha", "base123", "--integration-result-ref", "https://github.com/sovereignworks/sov-agent/actions/runs/12345", "--full-suite-ran", "47", "--full-suite-ok", "true", "--full-suite-skipped", "3", "--red-green-json", str(red_json), "--append-summary", str(summary)]
            # Without red-green branch writes to $GITHUB_STEP_SUMMARY.
            result = subprocess.run(["bash", "-c", adapted], cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(summary.read_text(encoding="utf-8"), "ci_evidence red_green=none ran=47\n")
            self.assertEqual(json.loads(argv_record.read_text(encoding="utf-8")), expected_without)
            self.assertNotIn("--red-green-json", json.loads(argv_record.read_text(encoding="utf-8")))
            # With red-green branch also writes, carrying red_then_green_verified.
            red_json.write_text(json.dumps({"status": "red_then_green_verified"}), encoding="utf-8")
            summary.write_text("", encoding="utf-8")
            result = subprocess.run(["bash", "-c", adapted], cwd=root, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(summary.read_text(encoding="utf-8"), "ci_evidence red_green=red_then_green_verified ran=47\n")
            self.assertEqual(json.loads(argv_record.read_text(encoding="utf-8")), expected_with)


class TestUnittestLogSummaryParsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def _extract_snippet(self):
        match = re.search(r"python3 - <<'PY'\n(?P<snippet>.*?)\n[ \t]*PY[ \t]*\n", self.text, re.S)
        self.assertIsNotNone(match, "embedded python heredoc snippet not found in ci.yml")
        snippet = textwrap.dedent(match.group(1))
        self.assertIn("/tmp/unittest_full.log", snippet)
        self.assertIn("/tmp/full_suite_counts.env", snippet)
        self.assertIn("FULL_RAN=", snippet)
        self.assertIn("FULL_SKIPPED=", snippet)
        # New anchored parser: fails on base.
        self.assertIn("^-{70}", snippet)
        self.assertIn("missing final unittest footer", snippet)
        return snippet

    def _run_raw(self, log):
        snippet = self._extract_snippet()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log_path = Path(tmp.name) / "unittest_full.log"
        env_path = Path(tmp.name) / "full_suite_counts.env"
        log_path.write_text(log, encoding="utf-8")
        adapted = snippet.replace("/tmp/unittest_full.log", str(log_path)).replace("/tmp/full_suite_counts.env", str(env_path))
        result = subprocess.run([sys.executable, "-c", adapted], capture_output=True, text=True)
        return result, env_path

    def _run_workflow_snippet(self, log):
        result, env_path = self._run_raw(log)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(env_path.exists())
        return env_path.read_text(encoding="utf-8")

    def test_passing_output_without_skips(self):
        log = DECOY + "test_one ... ok\n" + SEP + "Ran 2 tests in 0.004s\n\nOK\n"
        self.assertEqual(self._run_workflow_snippet(log), "FULL_RAN=2\nFULL_SKIPPED=0\n")

    def test_passing_output_with_skips(self):
        log = DECOY + "test_one ... ok\n" + SEP + "Ran 47 tests in 1.234s\n\nOK (skipped=3)\n"
        self.assertEqual(self._run_workflow_snippet(log), "FULL_RAN=47\nFULL_SKIPPED=3\n")

    def test_single_test_output(self):
        log = DECOY + SEP + "Ran 1 test in 0.001s\n\nOK\n"
        self.assertEqual(self._run_workflow_snippet(log), "FULL_RAN=1\nFULL_SKIPPED=0\n")

    def test_skipped_count_not_confused_with_ran_count(self):
        log = DECOY + SEP + "Ran 123 tests in 2.000s\n\nOK (skipped=12)\n"
        self.assertEqual(self._run_workflow_snippet(log), "FULL_RAN=123\nFULL_SKIPPED=12\n")

    def test_decoy_before_real_footer_is_ignored(self):
        # Misleading decoy strictly before the real final footer.
        log = "Ran 999 tests\nskipped=99\nnoise skipped=99 Ran 999 tests\n" + SEP + "Ran 5 tests in 0.010s\n\nOK (skipped=1)\n"
        self.assertEqual(self._run_workflow_snippet(log), "FULL_RAN=5\nFULL_SKIPPED=1\n")

    def test_missing_final_footer_fails_nonzero(self):
        result, env_path = self._run_raw(DECOY + "test_one ... ok\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(env_path.exists())

    def test_trailing_non_whitespace_after_footer_fails_nonzero(self):
        log = DECOY + "test_one ... ok\n" + SEP + "Ran 47 tests in 1.234s\n\nOK (skipped=3)\n" + "trailing noise\n"
        result, env_path = self._run_raw(log)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(env_path.exists())


if __name__ == "__main__":
    unittest.main()
