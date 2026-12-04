import configparser
import importlib.util
import os
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

_TESTS_DIR = Path(os.getcwd(), "tests")
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from pg_worker_isolation import worker_isolated_dsn, worker_schema_name

_BASE_DSN = "postgresql://u:p@127.0.0.1:5432/sov_test"


def _has_adjacent_pair(tokens, first, second):
    return any(
        tokens[index] == first and tokens[index + 1] == second
        for index in range(len(tokens) - 1)
    )


def _split_shell_commands(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
    lexer.commenters = "#"
    lexer.whitespace_split = True
    tokens = list(lexer)
    commands = []
    current = []
    for token in tokens:
        if token in {";", "&", "&&", "|", "||"}:
            if current:
                commands.append(current)
                current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def _pytest_token_lists(line):
    pytest_token_lists = []
    for command in _split_shell_commands(line):
        if not command:
            continue
        executable = Path(command[0]).name
        if executable == "pytest":
            pytest_token_lists.append(command)
        elif executable in {"python", "python3"} or executable.startswith("python3."):
            index = 1
            is_pytest_module = False
            while index < len(command):
                token = command[index]
                if token in {"-W", "-X"}:
                    index += 2
                    continue
                if len(token) > 2 and token.startswith(("-W", "-X")):
                    index += 1
                    continue
                if token in {"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-s", "-u", "-v", "-q"}:
                    index += 1
                    continue
                if (
                    len(token) > 1
                    and token.startswith("-")
                    and not token.startswith("--")
                    and set(token[1:]) <= set("BEIOPSsuvq")
                ):
                    index += 1
                    continue
                if token == "-m":
                    is_pytest_module = (
                        index + 1 < len(command) and command[index + 1] == "pytest"
                    )
                break
            if is_pytest_module:
                pytest_token_lists.append(command)
    return pytest_token_lists


def _is_full_parallel_command(tokens):
    if "--" in tokens:
        tokens = tokens[: tokens.index("--")]
    return (
        _has_adjacent_pair(tokens, "-n", "auto")
        and _has_adjacent_pair(tokens, "-p", "randomly")
        and _has_adjacent_pair(tokens, "-W", "error")
        and any(
            token.startswith("--timeout=") and len(token) > len("--timeout=")
            for token in tokens
        )
        and "--durations=20" in tokens
    )


class ParallelPgIsolationTests(unittest.TestCase):
    def test_worker_dsn_isolation_and_prod_refusal(self):
        dsn_gw0, schema_gw0 = worker_isolated_dsn(_BASE_DSN, "gw0")
        dsn_gw1, schema_gw1 = worker_isolated_dsn(_BASE_DSN, "gw1")

        self.assertEqual(schema_gw0, "sov_test_gw0")
        self.assertEqual(schema_gw1, "sov_test_gw1")
        self.assertEqual(schema_gw0, worker_schema_name("gw0"))
        self.assertEqual(schema_gw1, worker_schema_name("gw1"))
        self.assertNotEqual(schema_gw0, schema_gw1)
        self.assertNotEqual(dsn_gw0, dsn_gw1)

        parsed_gw0 = urlsplit(dsn_gw0)
        self.assertEqual(parsed_gw0.hostname, "127.0.0.1")
        self.assertEqual(parsed_gw0.path, "/sov_test")
        params_gw0 = dict(parse_qsl(parsed_gw0.query, keep_blank_values=True))
        self.assertEqual(params_gw0["options"], "-c search_path=sov_test_gw0")
        self.assertNotIn(" ", dsn_gw0)
        self.assertNotIn("search_path=sov_test_gw0", parsed_gw0.query)
        self.assertIn("search_path%3Dsov_test_gw0", parsed_gw0.query)

        parsed_gw1 = urlsplit(dsn_gw1)
        self.assertEqual(parsed_gw1.hostname, "127.0.0.1")
        self.assertEqual(parsed_gw1.path, "/sov_test")
        params_gw1 = dict(parse_qsl(parsed_gw1.query, keep_blank_values=True))
        self.assertEqual(params_gw1["options"], "-c search_path=sov_test_gw1")
        self.assertNotIn(" ", dsn_gw1)
        self.assertNotIn("search_path=sov_test_gw1", parsed_gw1.query)
        self.assertIn("search_path%3Dsov_test_gw1", parsed_gw1.query)
        self.assertNotEqual(params_gw0["options"], params_gw1["options"])

        original_worker = os.environ.get("PYTEST_XDIST_WORKER")
        os.environ["PYTEST_XDIST_WORKER"] = "gw1"
        try:
            env_dsn, env_schema = worker_isolated_dsn(_BASE_DSN, None)
        finally:
            if original_worker is None:
                os.environ.pop("PYTEST_XDIST_WORKER", None)
            else:
                os.environ["PYTEST_XDIST_WORKER"] = original_worker
        self.assertEqual(env_schema, "sov_test_gw1")
        self.assertEqual(env_dsn, dsn_gw1)

        bad_dsns = (
            "postgresql://u:p@prod.db:5432/sov_test",
            "postgresql://u:p@127.0.0.1:5432/sov",
            "postgresql://u:p@127.0.0.1:5432/publishing",
            "postgresql://u:p@127.0.0.1:5432/postgres",
        )
        for bad_dsn in bad_dsns:
            with self.subTest(dsn=bad_dsn):
                with self.assertRaises(ValueError):
                    worker_isolated_dsn(bad_dsn, "gw0")

        with self.assertRaises(ValueError):
            worker_isolated_dsn(_BASE_DSN, "gw0; DROP TABLE")

    def test_ci_enforces_parallel_random_and_rejects_order_dependent_test(self):
        ci_path = Path(os.getcwd(), ".github", "workflows", "ci.yml")
        with open(ci_path, encoding="utf-8") as ci_file:
            ci_text = ci_file.read()

        parser = configparser.ConfigParser()
        parsed_files = parser.read(
            os.path.join(os.getcwd(), "pytest.ini"), encoding="utf-8"
        )
        self.assertTrue(parsed_files)
        addopts_tokens = shlex.split(parser.get("pytest", "addopts", fallback=""))
        self.assertTrue(_has_adjacent_pair(addopts_tokens, "-W", "error"))
        self.assertIn("-W error", " ".join(addopts_tokens))
        self.assertIn("--strict-markers", addopts_tokens)
        markers_lines = [
            line.strip()
            for line in parser.get("pytest", "markers", fallback="").splitlines()
            if line.strip()
        ]
        self.assertTrue(
            any(line.startswith("postgres:") for line in markers_lines)
        )

        run_values = []
        for raw_line in ci_text.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("run:"):
                value = stripped[len("run:"):].strip()
                if value and value not in ("|", "|-", ">", ">-", "|+", ">+"):
                    run_values.append(value)
        self.assertTrue(run_values)
        pytest_token_lists = []
        for value in run_values:
            pytest_token_lists.extend(_pytest_token_lists(value))
        self.assertTrue(pytest_token_lists)

        for bogus_line in (
            "pytest # -n auto -p randomly -W error --timeout=60 --durations=20",
            "pytest -W error; echo -n auto -p randomly --timeout=60 --durations=20",
            "pytest -W error && echo -n auto -p randomly --timeout=60 --durations=20",
            "pytest -W error || echo -n auto -p randomly --timeout=60 --durations=20",
            "pytest -W error | echo -n auto -p randomly --timeout=60 --durations=20",
        ):
            with self.subTest(bogus_line=bogus_line):
                bogus_pytest_lists = _pytest_token_lists(bogus_line)
                self.assertTrue(bogus_pytest_lists)
                self.assertFalse(
                    any(
                        _is_full_parallel_command(tokens)
                        for tokens in bogus_pytest_lists
                    )
                )

        for regression_line in (
            "echo pytest -n auto -p randomly -W error --timeout=60 --durations=20",
            "pytest -W error & echo -n auto -p randomly --timeout=60 --durations=20",
        ):
            with self.subTest(regression_line=regression_line):
                regression_lists = _pytest_token_lists(regression_line)
                self.assertFalse(
                    any(
                        _is_full_parallel_command(tokens)
                        for tokens in regression_lists
                    )
                )
        self.assertEqual(
            _pytest_token_lists(
                "echo pytest -n auto -p randomly -W error --timeout=60 --durations=20"
            ),
            [],
        )
        self.assertFalse(
            any(
                _is_full_parallel_command(tokens)
                for tokens in _pytest_token_lists(
                    "pytest -W error & echo -n auto -p randomly --timeout=60 --durations=20"
                )
            )
        )
        for regression_line in (
            "python3 script.py -m pytest -n auto -p randomly -W error --timeout=60 --durations=20",
            "pytest -- -n auto -p randomly -W error --timeout=60 --durations=20",
        ):
            with self.subTest(regression_line=regression_line):
                regression_lists = _pytest_token_lists(regression_line)
                self.assertFalse(
                    any(
                        _is_full_parallel_command(tokens)
                        for tokens in regression_lists
                    )
                )
        self.assertEqual(
            _pytest_token_lists(
                "python3 script.py -m pytest -n auto -p randomly -W error --timeout=60 --durations=20"
            ),
            [],
        )
        self.assertFalse(
            any(
                _is_full_parallel_command(tokens)
                for tokens in _pytest_token_lists(
                    "pytest -- -n auto -p randomly -W error --timeout=60 --durations=20"
                )
            )
        )

        self.assertTrue(
            any(_is_full_parallel_command(tokens) for tokens in pytest_token_lists)
        )
        matching_commands = [
            " ".join(tokens)
            for tokens in pytest_token_lists
            if _is_full_parallel_command(tokens)
        ]
        self.assertTrue(matching_commands)
        for required in ("-n auto", "-p randomly", "-W error", "--timeout=", "--durations=20"):
            self.assertTrue(
                any(required in command for command in matching_commands)
            )

        module_source = textwrap.dedent(
            """
            import unittest

            STATE = []


            class OrderDependentTests(unittest.TestCase):
                def test_a_writer(self):
                    STATE.append("written")

                def test_b_reader(self):
                    self.assertEqual(STATE, ["written"])
            """
        )
        runner_code = textwrap.dedent(
            """
            import importlib.util
            import sys
            import unittest

            spec = importlib.util.spec_from_file_location(
                "test_order_dependent_module", sys.argv[1]
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            suite = unittest.TestSuite()
            for name in sys.argv[2].split(","):
                suite.addTest(module.OrderDependentTests(name))
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            sys.exit(0 if result.wasSuccessful() else 1)
            """
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            module_path = Path(tmp_dir) / "test_order_dependent_module.py"
            module_path.write_text(module_source, encoding="utf-8")
            if (
                importlib.util.find_spec("pytest") is not None
                and importlib.util.find_spec("pytest_randomly") is not None
            ):
                passing_seed = None
                passing_output = ""
                failing_seed = None
                failing_output = ""
                last_pytest_output = ""
                for seed in range(20):
                    pytest_completed = subprocess.run(
                        [
                            "python3",
                            "-W",
                            "error",
                            "-m",
                            "pytest",
                            "-p",
                            "randomly",
                            f"--randomly-seed={seed}",
                            str(module_path),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    pytest_output = pytest_completed.stdout + pytest_completed.stderr
                    last_pytest_output = pytest_output
                    if pytest_completed.returncode == 0 and passing_seed is None:
                        passing_seed = seed
                        passing_output = pytest_output
                    if (
                        pytest_completed.returncode != 0
                        and "test_b_reader" in pytest_output
                        and failing_seed is None
                    ):
                        failing_seed = seed
                        failing_output = pytest_output
                    if passing_seed is not None and failing_seed is not None:
                        break
                self.assertIsNotNone(passing_seed, last_pytest_output)
                self.assertIsNotNone(failing_seed, last_pytest_output)
                self.assertIn("test_b_reader", passing_output + failing_output)
                self.assertIn("test_b_reader", failing_output)
            alphabetical = subprocess.run(
                [
                    "python3",
                    "-W",
                    "error",
                    "-c",
                    runner_code,
                    str(module_path),
                    "test_a_writer,test_b_reader",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            alphabetical_output = alphabetical.stdout + alphabetical.stderr
            self.assertEqual(alphabetical.returncode, 0, alphabetical_output)
            self.assertIn("test_a_writer", alphabetical_output)
            self.assertIn("test_b_reader", alphabetical_output)
            reversed_completed = subprocess.run(
                [
                    "python3",
                    "-W",
                    "error",
                    "-c",
                    runner_code,
                    str(module_path),
                    "test_b_reader,test_a_writer",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
        reversed_output = reversed_completed.stdout + reversed_completed.stderr
        self.assertNotEqual(reversed_completed.returncode, 0, reversed_output)
        self.assertIn("test_b_reader", reversed_output)
        self.assertIn("AssertionError", reversed_output)


if __name__ == "__main__":
    unittest.main()
