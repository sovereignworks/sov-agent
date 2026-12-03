import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from sov_agent_lite import router, vendor_adapters
from sov_agent_lite.vendor_sandbox import _sandbox_argv


class TestP4BSandboxAttack(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        root = Path(self.resources.enter_context(tempfile.TemporaryDirectory()))
        self.home = root / 'home'
        self.work = root / 'work'
        self.home.mkdir()
        self.work.mkdir()
        self.resources.enter_context(mock.patch.dict(
            os.environ,
            {'HOME': str(self.home), 'SOV_AGENT_SANDBOX': 'bwrap'},
            clear=True,
        ))
        self.resources.enter_context(mock.patch(
            'sov_agent_lite.vendor_sandbox.shutil.which',
            return_value=sys.executable,
        ))

    def cwd_mounts(self, argv):
        cwd = str(self.work)
        return [
            tuple(argv[index:index + 3])
            for index, flag in enumerate(argv)
            if flag in ('--bind', '--ro-bind')
            and argv[index + 1:index + 3] == [cwd, cwd]
        ]

    def test_default_sandbox_mounts_cwd_read_only(self):
        argv, _ = _sandbox_argv(
            ['codex'], 'codex', self.resources, str(self.work), None,
        )
        self.assertEqual(
            self.cwd_mounts(argv),
            [('--ro-bind', str(self.work), str(self.work))],
        )

    def test_writable_cwd_true_mounts_cwd_read_write(self):
        try:
            argv, _ = _sandbox_argv(
                ['codex'], 'codex', self.resources, str(self.work), None,
                writable_cwd=True,
            )
        except TypeError as exc:
            self.fail(f'Sandbox could not mount an explicitly writable cwd: {exc}')
        self.assertEqual(
            self.cwd_mounts(argv),
            [('--bind', str(self.work), str(self.work))],
        )

    def test_symlinked_login_dir_and_parent_rejected(self):
        outside = self.home.parent / 'outside'
        outside.mkdir()
        (outside / 'grok').mkdir()
        for relative, client in (('.codex', 'codex'), ('.config', 'grok')):
            with self.subTest(relative=relative):
                link = self.home / relative
                link.symlink_to(outside, target_is_directory=True)
                self.addCleanup(link.unlink)
                with self.assertRaises(PermissionError):
                    _sandbox_argv(
                        [client], client, self.resources, str(self.work), None,
                    )

    def test_grok_and_opencode_receive_readonly_env_when_not_writable(self):
        cases = (
            ('grok', 'GROK_SANDBOX', 'read-only'),
            ('grok-build', 'GROK_SANDBOX', 'read-only'),
            ('opencode', 'OPENCODE_DISABLE_WRITE', '1'),
        )
        for client, guard, expected in cases:
            with self.subTest(client=client):
                captured = []

                def capture_invocation(argv, stdin_prompt, *, extra_env, **kwargs):
                    captured.append((list(argv), dict(extra_env)))
                    return {'ok': True, 'state': 'done', 'answer': 'ok', 'error': ''}

                lane = SimpleNamespace(
                    client=client, model='test-model', binary=sys.executable,
                )
                with ExitStack() as patches:
                    patches.enter_context(mock.patch.dict(
                        os.environ,
                        {
                            'GROK_SANDBOX': 'write',
                            'OPENCODE_DISABLE_WRITE': '0',
                            'GIT_TERMINAL_PROMPT': '1',
                        },
                    ))
                    runner = patches.enter_context(mock.patch.object(
                        vendor_adapters, 'run_subprocess_adapter',
                        side_effect=capture_invocation,
                    ))
                    try:
                        result = vendor_adapters.execute_vendor_lane(
                            lane, 'Attempt to write a tracked file.',
                            cwd=str(self.work), writable_workspace=False,
                        )
                    except TypeError as exc:
                        self.fail(f'{client} could not execute with a read-only workspace: {exc}')
                self.assertTrue(result['ok'], result)
                runner.assert_called_once()
                self.assertEqual(len(captured), 1)
                argv, extra_env = captured[0]
                self.assertEqual(argv[0], sys.executable)
                self.assertEqual(
                    self.cwd_mounts(argv),
                    [('--ro-bind', str(self.work), str(self.work))],
                )
                self.assertIn('HOME', extra_env)
                self.assertIn(
                    ['--setenv', 'HOME', extra_env['HOME']],
                    [argv[index:index + 3] for index in range(len(argv) - 2)],
                )
                self.assertEqual(extra_env[guard], expected)
                self.assertEqual(extra_env['GIT_TERMINAL_PROMPT'], '0')

    def test_default_executor_threads_writable_workspace_to_vendor(self):
        lane = SimpleNamespace(
            client='codex', service='test', model='test-model',
            adapter_kind='subprocess', command='codex', binary='codex',
        )
        result = {'output': 'captured'}
        with mock.patch.object(
            router, 'execute_vendor_lane', return_value=result,
        ) as execute:
            try:
                actual = router._default_executor(
                    lane, 'Update the workspace.', 30.0, None,
                    workspace_dir=str(self.work), writable_workspace=True,
                )
            except TypeError as exc:
                self.fail(f'Default executor could not forward a writable workspace: {exc}')
        execute.assert_called_once()
        self.assertIs(execute.call_args.kwargs['writable_workspace'], True)
        self.assertEqual(execute.call_args.kwargs['cwd'], str(self.work))
        self.assertEqual(execute.call_args.args, (lane, 'Update the workspace.'))
        self.assertIs(actual, result)

    def test_router_store_forwards_authorized_writable_workspace_to_executor(self):
        captured = []

        def executor(lane, prompt, timeout_s, on_spawn, *,
                     workspace_dir=None, writable_workspace=False):
            captured.append({
                'lane': lane,
                'prompt': prompt,
                'workspace_dir': workspace_dir,
                'writable_workspace': writable_workspace,
            })
            return {'ok': True, 'state': 'done', 'answer': 'ok', 'error': ''}

        lane = router.LaneSpec(
            client='codex', service='test', model='test-model', family='openai',
        )
        workspace_root = self.work / 'author-workspaces'
        workspace_root.mkdir()
        store = router.RouterStore(
            str(self.work / 'router-test.sqlite3'),
            [lane],
            executor=executor,
            caller_policies={'author': {'allow_writable_workspace': True}},
            workspace_root=workspace_root,
        )
        self.addCleanup(store.close)
        try:
            status, result = store.submit_call(
                'author', 'Update the workspace.',
                input_tiers=('external_ok',),
                writable_workspace=True,
                wait_s=10.0,
            )
        except TypeError as exc:
            self.fail(f'Router could not submit an authorized writable workspace: {exc}')
        self.assertEqual(status, 200)
        self.assertEqual(result['state'], 'done')
        self.assertEqual(result['answer'], 'ok')
        self.assertEqual(len(captured), 1)
        self.assertIs(captured[0]['writable_workspace'], True)
        self.assertIs(captured[0]['lane'], lane)
        self.assertEqual(captured[0]['prompt'], 'Update the workspace.')
        self.assertIsNotNone(captured[0]['workspace_dir'])
        self.assertTrue(
            Path(captured[0]['workspace_dir']).resolve().is_relative_to(
                workspace_root.resolve(),
            ),
        )


if __name__ == '__main__':
    unittest.main()
