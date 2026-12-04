import contextlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite import router
from sov_agent_lite import vendor_adapters as vendor_adapters_module
from sov_agent_lite.adapters import run_subprocess_adapter
from sov_agent_lite.preflight import PreflightError, check_credentials
from sov_agent_lite.router import LaneSpec
from sov_agent_lite.vendor_adapters import execute_vendor_lane
from sov_agent_lite.vendor_sandbox import _sandbox_argv

SECRET_VALUE = "groq_" + "test_credential_value_12345"
TARGET_SECRET_VALUE = "groq_" + "target_credential_value_67890"
PARENT_SECRET_VALUE = "parent_" + "leak_marker_999"
HOST_ENV = {
    name: PARENT_SECRET_VALUE + '_' + name
    for name in (
        'OPENAI_API_KEY', 'AWS_SECRET_ACCESS_KEY',
        'SOV_AGENT_CALLER_TOKEN', 'UNRELATED_SECRET',
        'FAKE_BROKER_SECRET', 'OTHER_LANE_KEY', 'GROQ_API_KEY',
    )
}
SANDBOX_KEYS = {
    'HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME',
    'XDG_STATE_HOME', 'XDG_CACHE_HOME',
}
GUARD_ENV = {
    'GROK_SANDBOX': 'read-only',
    'OPENCODE_DISABLE_WRITE': '1',
    'GIT_TERMINAL_PROMPT': '0',
}
ALLOWED_SETENV_KEYS = SANDBOX_KEYS | set(GUARD_ENV) | {'AGY_CLI_DISABLE_AUTO_UPDATE'}
ALL_SECRET_VALUES = (SECRET_VALUE, TARGET_SECRET_VALUE, *HOST_ENV.values())


def _make_lane(client='opencode', credential_env=None):
    return LaneSpec(
        client=client, service='groq', model='test-model', family='test',
        cost_per_call_micros=0, workers=1, is_local=False,
        endpoint_url='', binary=sys.executable,
        credential_env=credential_env,
    )


def _setenv_pairs(wrapped):
    pairs = {}
    index = 1
    while index < len(wrapped) and wrapped[index] != '--':
        if wrapped[index] == '--setenv':
            assert index + 2 < len(wrapped), 'incomplete --setenv'
            key, value = wrapped[index + 1:index + 3]
            assert key not in pairs, 'duplicate --setenv'
            pairs[key] = value
            index += 3
        else:
            index += 1
    return pairs


def _write_secret(directory, name='groq.key', value=SECRET_VALUE):
    path = Path(directory) / name
    path.write_text(value + '\n', encoding='utf-8')
    path.chmod(0o600)
    return path


class TestClearenvCredentialsAttack(unittest.TestCase):
    def setUp(self):
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        home = Path(self.directory) / 'home'
        home.mkdir(mode=0o700)
        patcher = patch.dict(
            os.environ,
            dict(HOST_ENV, HOME=str(home), PATH='/usr/bin:/bin', LANG='C.UTF-8'),
            clear=True,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch(
            'sov_agent_lite.vendor_sandbox.shutil.which',
            return_value=sys.executable,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _guard(self):
        # Exercise the existing call shape before using the new keyword APIs.
        # PATH must be delivered by the returned process environment. BASE
        # returns only HOME/XDG settings, so this fails there as AssertionError.
        with contextlib.ExitStack() as resources:
            wrapped, subprocess_env = _sandbox_argv(
                [sys.executable, '-c', 'pass'], 'codex', resources,
                self.directory, None,
            )
            self.assertEqual(subprocess_env.get('PATH'), '/usr/bin:/bin')
            self.assert_host_absent(subprocess_env)
            self.assert_argv_private(wrapped)

    def assert_host_absent(self, env):
        for key, value in HOST_ENV.items():
            self.assertNotIn(key, env)
            self.assertNotIn(value, env.values())

    def assert_argv_private(self, argv):
        pairs = _setenv_pairs(argv)
        self.assertTrue(set(pairs).issubset(ALLOWED_SETENV_KEYS))
        for key in HOST_ENV:
            self.assertNotIn(key, pairs)
        for value in ALL_SECRET_VALUES:
            self.assertFalse(any(value in str(arg) for arg in argv))

    def test_clearenv_strips_parent_and_only_allowlisted_setenv(self):
        self._guard()
        for client in ('opencode', 'agy'):
            for channel in ('credential_env', 'extra_env'):
                with self.subTest(client=client, channel=channel):
                    kwargs = {channel: {'GROQ_API_KEY': SECRET_VALUE}}
                    with contextlib.ExitStack() as resources:
                        wrapped, subprocess_env = _sandbox_argv(
                            [sys.executable, '-c', 'pass'], client, resources,
                            self.directory, None, **kwargs,
                        )
                        self.assert_argv_private(wrapped)
                        self.assertEqual(subprocess_env.get('GROQ_API_KEY'), SECRET_VALUE)
                        for key, value in HOST_ENV.items():
                            if key != 'GROQ_API_KEY':
                                self.assertNotIn(key, subprocess_env)
                            self.assertNotIn(value, subprocess_env.values())
                        self.assertEqual(subprocess_env.get('PATH'), '/usr/bin:/bin')
                        self.assertEqual(subprocess_env.get('LANG'), 'C.UTF-8')
                        pairs = _setenv_pairs(wrapped)
                        expected = SANDBOX_KEYS | ({'AGY_CLI_DISABLE_AUTO_UPDATE'} if client == 'agy' else set())
                        self.assertEqual(set(pairs), expected)
                        for key in expected:
                            self.assertEqual(pairs[key], subprocess_env.get(key))

    def test_agy_lane_disables_auto_update_in_both_environments(self):
        with patch.object(vendor_adapters_module, 'run_subprocess_adapter', return_value={
            'ok': True, 'state': 'done', 'answer': '{"result":"ok"}', 'error': '',
        }) as runner:
            result = execute_vendor_lane(_make_lane(client='agy'), 'prompt', cwd=self.directory)

        self.assertTrue(result['ok'], result['error'])
        runner.assert_called_once()
        argv = runner.call_args.args[0]
        key = 'AGY_CLI_DISABLE_AUTO_UPDATE'
        self.assertEqual(_setenv_pairs(argv).get(key), '1')
        self.assertEqual(runner.call_args.kwargs['extra_env'].get(key), '1')

    def test_sandbox_without_lane_env_has_no_credential(self):
        self._guard()
        with contextlib.ExitStack() as resources:
            wrapped, subprocess_env = _sandbox_argv(
                [sys.executable, '-c', 'pass'], 'codex', resources,
                self.directory, None,
            )
            self.assert_argv_private(wrapped)
            self.assert_host_absent(subprocess_env)
            self.assertNotIn(SECRET_VALUE, subprocess_env.values())
            self.assertEqual(set(_setenv_pairs(wrapped)), SANDBOX_KEYS)

    def test_sandbox_guards_and_both_credential_channels(self):
        self._guard()
        with contextlib.ExitStack() as resources:
            wrapped, subprocess_env = _sandbox_argv(
                [sys.executable, '-c', 'pass'], 'opencode', resources,
                self.directory, None,
                credential_env={'GROQ_API_KEY': SECRET_VALUE},
                extra_env=dict(GUARD_ENV, GROQ_API_KEY=TARGET_SECRET_VALUE),
            )
            self.assert_argv_private(wrapped)
            self.assertEqual(subprocess_env.get('GROQ_API_KEY'), TARGET_SECRET_VALUE)
            pairs = _setenv_pairs(wrapped)
            self.assertEqual(set(pairs), SANDBOX_KEYS | set(GUARD_ENV))
            for key, value in GUARD_ENV.items():
                self.assertEqual(pairs.get(key), value)
                self.assertEqual(subprocess_env.get(key), value)

    def test_per_lane_isolation_via_execute_vendor_lane(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            key_file = _write_secret(directory)
            lane_a = _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': str(key_file)})
            lane_b = _make_lane(client='codex')
            captured = []

            def fake_run(argv, stdin_prompt, *, timeout_s=60.0, on_spawn=None, cwd=None, extra_env=None, exact_env=False):
                captured.append({'argv': list(argv), 'env': dict(extra_env or {}), 'exact_env': exact_env})
                return {'ok': True, 'answer': 'ok', 'stdout': 'ok', 'stderr': '', 'returncode': 0}

            with patch.object(vendor_adapters_module, 'build_vendor_argv', return_value=[sys.executable, '-c', 'pass']):
                with patch.object(vendor_adapters_module, 'run_subprocess_adapter', fake_run):
                    execute_vendor_lane(lane_a, 'hello', timeout_s=10.0)
                    execute_vendor_lane(lane_b, 'hello', timeout_s=10.0)
                    execute_vendor_lane(lane_a, 'hello', timeout_s=10.0)
            self.assertEqual(len(captured), 3)
            for index, call in enumerate(captured):
                self.assertIs(call['exact_env'], True)
                self.assert_argv_private(call['argv'])
                for key, value in HOST_ENV.items():
                    if key != 'GROQ_API_KEY':
                        self.assertNotIn(key, call['env'])
                    self.assertNotIn(value, call['env'].values())
                if index == 1:
                    self.assert_host_absent(call['env'])
                    self.assertNotIn(SECRET_VALUE, call['env'].values())
                else:
                    self.assertEqual(call['env'].get('GROQ_API_KEY'), SECRET_VALUE)
                    self.assertEqual(_setenv_pairs(call['argv']).get('OPENCODE_DISABLE_WRITE'), '1')
                    self.assertEqual(_setenv_pairs(call['argv']).get('GIT_TERMINAL_PROMPT'), '0')

    def test_fake_cli_boolean_check_without_echoing_secret(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            key_file = _write_secret(directory)
            fake_bwrap = Path(directory) / 'fake_bwrap'
            fake_bwrap.write_text(
                '#!' + sys.executable + '\n'
                'import os, subprocess, sys\n'
                'args = sys.argv[1:]\n'
                'secrets = ' + repr(ALL_SECRET_VALUES) + '\n'
                'if any(value in arg for value in secrets for arg in args):\n'
                '    sys.exit(91)\n'
                'env = dict(os.environ)\n'
                'command = []\n'
                'index = 0\n'
                'while index < len(args):\n'
                '    if args[index] == "--clearenv":\n'
                '        env = {}\n'
                '        index += 1\n'
                '    elif args[index] == "--setenv":\n'
                '        if args[index + 1] not in ' + repr(sorted(ALLOWED_SETENV_KEYS)) + ':\n'
                '            sys.exit(92)\n'
                '        env[args[index + 1]] = args[index + 2]\n'
                '        index += 3\n'
                '    elif args[index] == "--":\n'
                '        command = args[index + 1:]\n'
                '        break\n'
                '    else:\n'
                '        index += 1\n'
                'sys.exit(subprocess.run(command, env=env).returncode)\n',
                encoding='utf-8',
            )
            fake_bwrap.chmod(0o755)
            fake_cli = Path(directory) / 'fake_cli.py'
            fake_cli.write_text(
                'import json, os\n'
                'keys = ' + repr(sorted(HOST_ENV)) + '\n'
                'print(json.dumps({"present": {key: key in os.environ for key in keys}, '
                '"own_matches": os.environ.get("GROQ_API_KEY") == ' + repr(SECRET_VALUE) + '}))\n',
                encoding='utf-8',
            )
            captured = []

            def real_run(argv, stdin_prompt, *, timeout_s=60.0, on_spawn=None, cwd=None, extra_env=None, exact_env=False):
                result = run_subprocess_adapter(
                    argv, stdin_prompt, timeout_s=timeout_s, on_spawn=on_spawn,
                    cwd=cwd, extra_env=extra_env, exact_env=exact_env,
                )
                captured.append((list(argv), dict(extra_env or {}), exact_env, result))
                return result

            lane_a = _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': str(key_file)})
            lane_b = _make_lane(client='codex')
            with patch('sov_agent_lite.vendor_sandbox.shutil.which', return_value=str(fake_bwrap)):
                with patch.object(vendor_adapters_module, 'build_vendor_argv', return_value=[sys.executable, str(fake_cli)]):
                    with patch.object(vendor_adapters_module, 'run_subprocess_adapter', real_run):
                        for lane in (lane_a, lane_b, lane_a):
                            execute_vendor_lane(lane, 'hello', timeout_s=10.0, cwd=directory)
            self.assertEqual(len(captured), 3)
            for index, (argv, env, exact_env, result) in enumerate(captured):
                self.assertIs(exact_env, True)
                self.assert_argv_private(argv)
                self.assertTrue(result.get('ok'), result)
                output = result.get('answer', '')
                for value in ALL_SECRET_VALUES:
                    self.assertNotIn(value, output)
                    self.assertNotIn(value, result.get('error', '') or '')
                report = json.loads(output)
                has_own = index != 1
                self.assertEqual(report, {
                    'present': {key: has_own and key == 'GROQ_API_KEY' for key in HOST_ENV},
                    'own_matches': has_own,
                })
                for key, value in HOST_ENV.items():
                    if key != 'GROQ_API_KEY' or not has_own:
                        self.assertNotIn(key, env)
                    self.assertNotIn(value, env.values())
                if has_own:
                    self.assertEqual(env.get('GROQ_API_KEY'), SECRET_VALUE)
                else:
                    self.assertNotIn(SECRET_VALUE, env.values())

    def test_lane_spec_rejects_forbidden_system_vars(self):
        self._guard()
        names = (
            'HOME', 'PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH',
            'PYTHONSTARTUP', 'BASH_ENV', 'ENV', 'XDG_CONFIG_HOME',
            'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME',
            'SOV_AGENT_SANDBOX', 'GROK_SANDBOX', 'OPENCODE_DISABLE_WRITE',
            'GIT_TERMINAL_PROMPT', 'AGY_CLI_DISABLE_AUTO_UPDATE',
        )
        for env_name in names:
            with self.subTest(env_name=env_name):
                entry = {'env': env_name, 'file': '/tmp/credential.key'}
                with self.assertRaises(ValueError):
                    router._normalize_credential_env(entry)
                with self.assertRaises(ValueError):
                    _make_lane(credential_env=entry)

    def test_lane_spec_rejects_invalid_env_names(self):
        self._guard()
        for env_name in ('bad-name', '123', 'groq-key', '9LIVES'):
            with self.subTest(env_name=env_name):
                with self.assertRaises(ValueError):
                    _make_lane(credential_env={'env': env_name, 'file': '/tmp/credential.key'})

    def test_lane_spec_rejects_empty_and_newline_file_paths(self):
        self._guard()
        for file_path in ('', 'groq\nkey', 'groq\rkey', '\n'):
            with self.subTest(file_path=file_path):
                with self.assertRaises(ValueError):
                    _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': file_path})

    def assert_preflight_refusal(self, file_path):
        lane = _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': str(file_path)})
        with self.assertRaises(PreflightError) as caught:
            check_credentials({}, [lane])
        message = str(caught.exception)
        self.assertIn('preflight_failed: credential not delivered for lane', message)
        self.assertIn(Path(file_path).name, message)
        self.assertNotIn(SECRET_VALUE, message)
        self.assertNotIn(TARGET_SECRET_VALUE, message)

    def test_preflight_refuses_missing_file(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            self.assert_preflight_refusal(Path(directory) / 'groq.key')

    def test_preflight_refuses_empty_file(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'groq.key'
            path.write_text('', encoding='utf-8')
            path.chmod(0o600)
            self.assert_preflight_refusal(path)

    def test_preflight_refuses_symlink_file(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            target = _write_secret(directory, name='real.key')
            link = Path(directory) / 'groq.key'
            link.symlink_to(target)
            self.assert_preflight_refusal(link)

    def test_preflight_refuses_world_readable_file(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            path = _write_secret(directory)
            path.chmod(0o644)
            self.assert_preflight_refusal(path)

    def test_execute_fails_cleanly_when_file_removed_after_startup(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            key_file = _write_secret(directory)
            lane = _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': str(key_file)})
            check_credentials({}, [lane])
            key_file.unlink()
            captured = []

            def fake_build(*args, **kwargs):
                return [sys.executable, '-c', 'pass']

            def fake_run(argv, stdin_prompt, *, timeout_s=60.0, on_spawn=None, cwd=None, extra_env=None, exact_env=False):
                captured.append(list(argv))
                return {'ok': True, 'answer': '', 'stdout': '', 'stderr': '', 'returncode': 0}

            with patch.object(vendor_adapters_module, 'build_vendor_argv', fake_build):
                with patch.object(vendor_adapters_module, 'run_subprocess_adapter', fake_run):
                    result = execute_vendor_lane(lane, 'hello', timeout_s=10.0)
            self.assertFalse(result['ok'])
            self.assertIn('credential not delivered for lane', result['error'])
            self.assertIn('groq.key', result['error'])
            self.assertNotIn(SECRET_VALUE, result['error'])
            self.assertEqual(captured, [])

    def test_execute_fails_cleanly_when_file_replaced_by_symlink(self):
        self._guard()
        with tempfile.TemporaryDirectory() as directory:
            key_file = _write_secret(directory)
            target = _write_secret(directory, name='target.key', value=TARGET_SECRET_VALUE)
            lane = _make_lane(credential_env={'env': 'GROQ_API_KEY', 'file': str(key_file)})
            check_credentials({}, [lane])
            key_file.unlink()
            key_file.symlink_to(target)
            captured = []

            def fake_build(*args, **kwargs):
                return [sys.executable, '-c', 'pass']

            def fake_run(argv, stdin_prompt, *, timeout_s=60.0, on_spawn=None, cwd=None, extra_env=None, exact_env=False):
                captured.append(list(argv))
                return {'ok': True, 'answer': '', 'stdout': '', 'stderr': '', 'returncode': 0}

            with patch.object(vendor_adapters_module, 'build_vendor_argv', fake_build):
                with patch.object(vendor_adapters_module, 'run_subprocess_adapter', fake_run):
                    result = execute_vendor_lane(lane, 'hello', timeout_s=10.0)
            self.assertFalse(result['ok'])
            self.assertIn('credential not delivered for lane', result['error'])
            self.assertIn('groq.key', result['error'])
            self.assertNotIn(SECRET_VALUE, result['error'])
            self.assertNotIn(TARGET_SECRET_VALUE, result['error'])
            self.assertEqual(captured, [])


if __name__ == '__main__':
    unittest.main()
