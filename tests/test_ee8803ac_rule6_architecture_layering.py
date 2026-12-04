from pathlib import Path
import tempfile
import unittest

from sov_agent_lite.layer_guard import (
    ALLOWED_INTERNAL_IMPORTS as ALLOWED,
    DYNAMIC_IMPORT_UNVERIFIABLE,
    ENTRYPOINTS as FORBIDDEN,
    LEAF_MODULES as LEAVES,
    MID_LAYER_MODULES as MID_LAYER,
    PACKAGE_NAME as PACKAGE,
    check_agent_layers,
    check_live_package,
)


def make_package(parent, files):
    root = Path(parent) / PACKAGE
    root.mkdir()
    (root / '__init__.py').write_text('', encoding='utf-8')
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding='utf-8')
    return root


class ArchitectureLayeringTests(unittest.TestCase):
    def test_live_package(self):
        result = check_live_package()
        self.assertIs(result['ok'], True, result['violations'])
        self.assertEqual(result['violations'], [])
        self.assertGreaterEqual(result['scanned'], 15)

    def assert_rejected(self, module, source, target, line=1):
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, {module + '.py': source})
            result = check_agent_layers(root)
            parts = module.split('/')
            if parts[-1] == '__init__':
                parts = parts[:-1]
            source_module = '.'.join(parts)
            self.assertIs(result['ok'], False)
            self.assertEqual(result['scanned'], 1 if module == '__init__' else 2)
            self.assertEqual(result['violations'], [(source_module, line, target)])

    def test_required_synthetic_violations(self):
        cases = [
            ('privacy', 'import sov_agent_lite.server\n', 'sov_agent_lite.server', 1),
            ('router', 'from . import cli\n', 'sov_agent_lite.cli', 1),
            ('router', 'def deferred():\n    from sov_agent_lite.server import create_app\n',
             'sov_agent_lite.server.create_app', 2),
        ]
        for module, source, target, line in cases:
            with self.subTest(module=module, source=source):
                self.assert_rejected(module, source, target, line)

    def test_default_rule_covers_unlisted_root_and_nested_modules(self):
        for module in ('new_helper', '__init__', 'sub/mod', 'sub/__init__', 'sub/server',
                       'sub/__main__'):
            for dependency in sorted(FORBIDDEN):
                with self.subTest(module=module, dependency=dependency):
                    target = PACKAGE + '.' + dependency
                    self.assert_rejected(module, 'import ' + target + '\n', target)
        self.assert_rejected('__init__', 'from . import cli\n', PACKAGE + '.cli')
        self.assert_rejected('sub/mod', 'from .. import server\n', PACKAGE + '.server')
        self.assert_rejected('__main__', 'from . import server\n', PACKAGE + '.server')

    def test_nested_relative_aliases_and_wildcards(self):
        for module in ('sub/mod', 'sub/__init__'):
            for dependency in ('server', 'cli', '*'):
                with self.subTest(module=module, dependency=dependency):
                    self.assert_rejected(
                        module, 'from . import ' + dependency + '\n',
                        PACKAGE + '.sub.' + dependency,
                    )

    def test_forbidden_components_at_every_depth(self):
        for dependency in ('server', 'cli'):
            for target in (
                PACKAGE + '.sub.' + dependency,
                PACKAGE + '.sub.' + dependency + '.helpers',
                PACKAGE + '.sub.deep.' + dependency,
            ):
                with self.subTest(target=target):
                    self.assert_rejected('new_helper', 'import ' + target + '\n', target)
                    self.assert_rejected(
                        'new_helper', 'from ' + target + ' import helper\n',
                        target + '.helper',
                    )
        self.assert_rejected(
            'new_helper', 'from sov_agent_lite.sub.deep import *\n',
            PACKAGE + '.sub.deep.*',
        )

    def test_nested_relative_dynamic_imports(self):
        for module in ('sub/mod', 'sub/__init__'):
            for dependency in ('server', 'cli', '*'):
                with self.subTest(module=module, dependency=dependency):
                    self.assert_rejected(
                        module,
                        'import importlib\n'
                        + 'importlib.import_module(".' + dependency
                        + '", package="sov_agent_lite.sub")\n',
                        PACKAGE + '.sub.' + dependency, 2,
                    )

    def test_dynamic_literal_imports_are_rejected(self):
        cases = [
            ('importlib.import_module("sov_agent_lite.server")', PACKAGE + '.server'),
            ('importlib.import_module("sov_agent_lite.server", package="sov_agent_lite")',
             PACKAGE + '.server'),
            ('importlib.import_module(name="sov_agent_lite.server")', PACKAGE + '.server'),
            ('importlib.import_module(".server", package="sov_agent_lite")',
             PACKAGE + '.server'),
            ('importlib.import_module(".server", "sov_agent_lite")', PACKAGE + '.server'),
            ('__import__("sov_agent_lite.cli")', PACKAGE + '.cli'),
            ('__import__(name="sov_agent_lite.cli")', PACKAGE + '.cli'),
        ]
        for module in ('new_helper', '__init__', 'sub/mod', 'privacy', 'openrouter',
                       'sub/__main__'):
            for expression, target in cases:
                with self.subTest(module=module, expression=expression):
                    self.assert_rejected(
                        module, 'import importlib\n' + expression + '\n', target, 2,
                    )
        self.assert_rejected(
            'new_helper',
            'def deferred():\n    __import__("sov_agent_lite.cli")\n',
            PACKAGE + '.cli', 2,
        )
        self.assert_rejected(
            '__main__', '__import__("sov_agent_lite.server")\n', PACKAGE + '.server',
        )

    def test_dynamic_import_aliases(self):
        cases = [
            ('import importlib as loader', 'loader.import_module'),
            ('from importlib import import_module', 'import_module'),
            ('from importlib import import_module as load_mod', 'load_mod'),
        ]
        for statement, function in cases:
            with self.subTest(statement=statement):
                self.assert_rejected(
                    'new_helper', statement + '; ' + function
                    + '("sov_agent_lite.server")\n', PACKAGE + '.server',
                )
                self.assert_rejected(
                    'sub/mod', statement + '\n' + function
                    + '(".server", package="sov_agent_lite.sub")\n',
                    PACKAGE + '.sub.server', 2,
                )
                self.assert_rejected(
                    'new_helper', 'def deferred():\n    ' + statement
                    + '\n    ' + function + '("sov_agent_lite.server")\n',
                    PACKAGE + '.server', 3,
                )

    def test_dynamic_imports_fail_closed(self):
        cases = [
            ('import importlib', 'importlib.import_module'),
            ('import importlib as loader', 'loader.import_module'),
            ('from importlib import import_module', 'import_module'),
            ('from importlib import import_module as load_mod', 'load_mod'),
            ('import json', '__import__'),
        ]
        targets = [
            'target_name',
            '"sov_agent_lite." + "server"',
            'f"sov_agent_lite.{target_name}"',
            'get_target()',
            'None',
        ]
        for module in ('new_helper', 'privacy', 'server', 'cli', '__main__', 'sub/mod'):
            for statement, function in cases:
                for target in targets:
                    for argument in (target, 'name=' + target):
                        with self.subTest(module=module, function=function, argument=argument):
                            self.assert_rejected(
                                module, statement + '\n' + function + '(' + argument + ')\n',
                                DYNAMIC_IMPORT_UNVERIFIABLE, 2,
                            )
        for expression in (
            'importlib.import_module(*targets)',
            'importlib.import_module(**options)',
            'importlib.import_module(".server", package=package_name)',
            'importlib.import_module(".server", package="sov_agent_" + "lite")',
            '__import__(*targets)',
        ):
            with self.subTest(expression=expression):
                self.assert_rejected(
                    'new_helper', 'import importlib\n' + expression + '\n',
                    DYNAMIC_IMPORT_UNVERIFIABLE, 2,
                )

    def test_dynamic_imports_obey_strict_allowlists(self):
        for module in sorted(ALLOWED):
            with self.subTest(module=module):
                self.assert_rejected(
                    module, '__import__("sov_agent_lite.router")\n', PACKAGE + '.router',
                )

    def test_every_leaf_rejects_internal_imports(self):
        for module in sorted(LEAVES):
            with self.subTest(module=module):
                self.assert_rejected(module, 'from . import router\n', 'sov_agent_lite.router')

    def test_restricted_allowlists(self):
        for module in ('adapters', 'autopsy', 'openrouter'):
            for dependency in ('router', 'server', 'cli', 'vendor_adapters'):
                with self.subTest(module=module, dependency=dependency):
                    target = PACKAGE + '.' + dependency
                    self.assert_rejected(module, 'import ' + target + '\n', target)
        self.assert_rejected('openrouter', 'from . import privacy\n', 'sov_agent_lite.privacy')

    def test_every_mid_layer_rejects_server_and_cli(self):
        for module in sorted(MID_LAYER):
            for dependency in sorted(FORBIDDEN):
                with self.subTest(module=module, dependency=dependency):
                    self.assert_rejected(
                        module, 'from . import ' + dependency + '\n',
                        PACKAGE + '.' + dependency,
                    )

    def test_root_wildcard_cannot_hide_dependency(self):
        for module in ('privacy', 'adapters', 'openrouter', 'router', 'new_helper', '__init__',
                       '__main__'):
            with self.subTest(module=module):
                self.assert_rejected(module, 'from . import *\n', PACKAGE + '.*')

    def test_allowed_dependencies(self):
        files = {module + '.py': 'import json\n' for module in LEAVES}
        files.update({
            'adapters.py': 'from .privacy import redact\n',
            'autopsy.py': 'from sov_agent_lite import privacy\n',
            'openrouter.py': (
                'import sov_agent_lite.http_adapters\n'
                'def deferred():\n    from .secrets_loader import load\n'
                'import importlib\n'
                'importlib.import_module("sov_agent_lite.http_adapters")\n'
                '__import__("sov_agent_lite.secrets_loader")\n'
                'import importlib as loader\n'
                'loader.import_module("sov_agent_lite.http_adapters")\n'
                'from importlib import import_module as load_mod\n'
                'load_mod("sov_agent_lite.secrets_loader")\n'
            ),
            '__main__.py': (
                'import sov_agent_lite.cli\n'
                'from . import cli\n'
                'from sov_agent_lite.cli import main\n'
                'import importlib\n'
                'importlib.import_module(".cli", package="sov_agent_lite")\n'
                '__import__("sov_agent_lite.cli")\n'
            ),
            'new_helper.py': 'from . import privacy\n',
            'sub/mod.py': 'from .. import privacy\nfrom . import helper\n',
            'sub/__init__.py': 'from . import helper\n',
            'server.py': 'import sov_agent_lite.cli\n',
            'cli.py': '__import__("sov_agent_lite.server")\n',
        })
        for module in MID_LAYER:
            files[module + '.py'] = 'from . import privacy\n'
        with tempfile.TemporaryDirectory() as temporary:
            root = make_package(temporary, files)
            result = check_agent_layers(root)
            self.assertIs(result['ok'], True, result['violations'])
            self.assertEqual(result['violations'], [])
            self.assertEqual(result['scanned'], len(files) + 1)

    def test_missing_empty_and_invalid_packages_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                check_agent_layers(Path(temporary) / 'missing')
            with self.assertRaises(ValueError):
                check_agent_layers(Path(temporary))
            root = make_package(temporary, {'privacy.py': 'def broken(:\n'})
            with self.assertRaises(SyntaxError):
                check_agent_layers(root)


# Findings: internal ImportFrom aliases now expand for every package depth.
# Forbidden entrypoint and wildcard components are checked throughout targets.
# Importlib module/function aliases are tracked; nonliteral dynamic targets
# produce dynamic_import_unverifiable, including in entrypoint modules.
# The expanded ImportFrom target changes the create_app assertion accordingly.
# Alias collection is conservative across scopes; shadowed names may be flagged.
# No commands, filesystem reads, writes, tests, or CI gates were executed.
# Live sources beyond the supplied files were unavailable: zero live violations,
# absence of live dynamic targets, and sov_qa.test_gate = OK remain unverified.
if __name__ == '__main__':
    unittest.main()
