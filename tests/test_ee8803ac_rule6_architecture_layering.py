import ast
from pathlib import Path
import tempfile
import unittest


PACKAGE = 'sov_agent_lite'
LEAVES = frozenset({
    'privacy', 'secrets_loader', 'db_backend', 'http_adapters', 'metrics',
    'probes', 'quota', 'rate_limits', 'vendor_sandbox', 'workspaces',
})
ALLOWED = {module: frozenset() for module in LEAVES}
ALLOWED.update({
    'adapters': frozenset({'privacy'}),
    'autopsy': frozenset({'privacy'}),
    'openrouter': frozenset({'http_adapters', 'secrets_loader'}),
})
MID_LAYER = frozenset({
    'router', 'router_lifecycle', 'vendor_adapters', 'doctor',
    'preflight', 'catalog', 'smoke_providers',
})
FORBIDDEN = frozenset({'server', 'cli'})
# Only the root CLI entrypoint may bypass the default prohibition on cli.
ENTRYPOINT_ALLOWED = {'__main__': frozenset({'cli'})}


def internal_dependency(target):
    if target == PACKAGE:
        return ''
    if target.startswith(PACKAGE + '.'):
        return target[len(PACKAGE) + 1:].split('.')[0]
    return None


def literal_string(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def call_argument(node, position, keyword):
    if len(node.args) > position:
        return node.args[position]
    return next((item.value for item in node.keywords if item.arg == keyword), None)


def dynamic_import_targets(node):
    if not isinstance(node, ast.Call):
        return []
    function = node.func
    is_import_module = (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id == 'importlib'
        and function.attr == 'import_module'
    )
    is_builtin_import = isinstance(function, ast.Name) and function.id == '__import__'
    if not (is_import_module or is_builtin_import):
        return []
    target = literal_string(call_argument(node, 0, 'name'))
    if target is None:
        return []
    if is_import_module and target.startswith('.'):
        package = literal_string(call_argument(node, 1, 'package'))
        if not package:
            raise ValueError('cannot resolve literal relative dynamic import')
        level = len(target) - len(target.lstrip('.'))
        parts = package.split('.')
        if level > len(parts):
            raise ValueError('relative dynamic import escapes package')
        base = '.'.join(parts[:len(parts) - level + 1])
        suffix = target[level:]
        target = base + ('.' + suffix if suffix else '')
    return [target]


def import_targets(node, package_parts):
    if isinstance(node, ast.Call):
        return dynamic_import_targets(node)
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    if node.level:
        if node.level > len(package_parts):
            raise ValueError('relative import escapes package')
        base_parts = package_parts[:len(package_parts) - node.level + 1]
        if node.module:
            base_parts = base_parts + node.module.split('.')
        base = '.'.join(base_parts)
    else:
        base = node.module or ''
    if base == PACKAGE:
        return [base + '.' + alias.name for alias in node.names]
    return [base]


def check_agent_layers(pkg_dir):
    pkg_dir = Path(pkg_dir)
    if not pkg_dir.is_dir():
        raise ValueError('missing package directory')
    scanned = 0
    violations = []
    for p in sorted(pkg_dir.rglob('*')):
        if not p.is_file() or p.suffix != '.' + 'py' or '__pycache__' in p.parts:
            continue
        scanned += 1
        parts = list(p.relative_to(pkg_dir).with_suffix('').parts)
        if parts[-1] == '__init__':
            module_parts = parts[:-1]
            package_parts = [PACKAGE] + module_parts
        else:
            module_parts = parts
            package_parts = [PACKAGE] + parts[:-1]
        source_module = '.'.join(module_parts)
        tree = ast.parse(p.read_bytes().decode('utf-8-sig'), filename=str(p))
        for node in ast.walk(tree):
            for target in import_targets(node, package_parts):
                dependency = internal_dependency(target)
                if dependency is None:
                    continue
                disallowed = (
                    source_module in ALLOWED
                    and dependency not in ALLOWED[source_module]
                ) or (
                    source_module not in FORBIDDEN
                    and dependency in FORBIDDEN.union({'*'})
                    and dependency not in ENTRYPOINT_ALLOWED.get(source_module, frozenset())
                )
                if disallowed:
                    violations.append((source_module, node.lineno, target))
    if scanned == 0:
        raise ValueError('empty package')
    return {'ok': not violations, 'scanned': scanned, 'violations': violations}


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
        import sov_agent_lite

        pkg_dir = Path(sov_agent_lite.__file__).resolve().parent
        result = check_agent_layers(pkg_dir)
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
             'sov_agent_lite.server', 2),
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
            'sub/mod.py': 'from .. import privacy\n',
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


# Findings: the explicit root __main__ exception permits cli only; server and
# wildcard imports remain forbidden there, and nested modules gain no exception.
# All 11 test methods are retained. Tests and sov_qa.test_gate were not executed
# because this request prohibits shell commands and filesystem access.
if __name__ == '__main__':
    unittest.main()
