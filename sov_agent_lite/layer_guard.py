"""Enforce package architecture layers using only the Python standard library."""

import ast
from importlib.util import find_spec
from pathlib import Path


class LayerGuardError(ValueError):
    """The package layout or an import cannot be checked reliably."""


PACKAGE_NAME = 'sov_agent_lite'
DYNAMIC_IMPORT_UNVERIFIABLE = 'dynamic_import_unverifiable'
LEAF_MODULES = frozenset({
    'privacy', 'secrets_loader', 'db_backend', 'http_adapters', 'metrics',
    'probes', 'quota', 'rate_limits', 'vendor_sandbox', 'workspaces',
    'layer_guard',
})
ALLOWED_INTERNAL_IMPORTS = {module: frozenset() for module in LEAF_MODULES}
ALLOWED_INTERNAL_IMPORTS.update({
    'adapters': frozenset({'privacy'}),
    'autopsy': frozenset({'privacy'}),
    'openrouter': frozenset({'http_adapters', 'secrets_loader'}),
})
MID_LAYER_MODULES = frozenset({
    'router', 'router_lifecycle', 'vendor_adapters', 'doctor',
    'preflight', 'catalog', 'smoke_providers',
})
ENTRYPOINTS = frozenset({'server', 'cli'})
# Only the root CLI entrypoint may bypass the default prohibition on cli.
ENTRYPOINT_ALLOWED = {'__main__': frozenset({'cli'})}


def internal_dependency(target):
    if target == PACKAGE_NAME:
        return ''
    if target.startswith(PACKAGE_NAME + '.'):
        return target[len(PACKAGE_NAME) + 1:].split('.')[0]
    return None


def literal_string(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def call_argument(node, position, keyword):
    if len(node.args) > position:
        return node.args[position]
    return next((item.value for item in node.keywords if item.arg == keyword), None)


def dynamic_import_aliases(tree):
    # Collect across the entire tree, including imports inside functions.
    # Retain conventional spellings so unresolved calls also fail closed.
    libraries = {'importlib'}
    functions = {'import_module'}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == 'importlib':
                    libraries.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module == 'importlib':
                for alias in node.names:
                    if alias.name == 'import_module':
                        functions.add(alias.asname or alias.name)
    return libraries, functions


def dynamic_import_targets(node, libraries=None, functions=None):
    if not isinstance(node, ast.Call):
        return []
    if libraries is None:
        libraries = {'importlib'}
    if functions is None:
        functions = {'import_module'}
    function = node.func
    is_import_module = (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id in libraries
        and function.attr == 'import_module'
    ) or (
        isinstance(function, ast.Name) and function.id in functions
    )
    is_builtin_import = isinstance(function, ast.Name) and function.id == '__import__'
    if not (is_import_module or is_builtin_import):
        return []
    target = literal_string(call_argument(node, 0, 'name'))
    if target is None:
        return [DYNAMIC_IMPORT_UNVERIFIABLE]
    if is_import_module and target.startswith('.'):
        package = literal_string(call_argument(node, 1, 'package'))
        if package is None:
            return [DYNAMIC_IMPORT_UNVERIFIABLE]
        if not package:
            raise LayerGuardError('cannot resolve literal relative dynamic import')
        level = len(target) - len(target.lstrip('.'))
        parts = package.split('.')
        if level > len(parts):
            raise LayerGuardError('relative dynamic import escapes package')
        base = '.'.join(parts[:len(parts) - level + 1])
        suffix = target[level:]
        target = base + ('.' + suffix if suffix else '')
    return [target]


def import_targets(node, package_parts, libraries=None, functions=None):
    if isinstance(node, ast.Call):
        return dynamic_import_targets(node, libraries, functions)
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    if node.level:
        if node.level > len(package_parts):
            raise LayerGuardError('relative import escapes package')
        base_parts = package_parts[:len(package_parts) - node.level + 1]
        if node.module:
            base_parts = base_parts + node.module.split('.')
        base = '.'.join(base_parts)
    else:
        base = node.module or ''
    if internal_dependency(base) is not None:
        return [f'{base}.{alias.name}' for alias in node.names]
    return [base]


def check_agent_layers(pkg_dir):
    pkg_dir = Path(pkg_dir)
    if not pkg_dir.is_dir():
        raise LayerGuardError('missing package directory')
    scanned = 0
    violations = []
    for p in sorted(pkg_dir.rglob('*')):
        if not p.is_file() or p.suffix != '.' + 'py' or '__pycache__' in p.parts:
            continue
        scanned += 1
        parts = list(p.relative_to(pkg_dir).with_suffix('').parts)
        if parts[-1] == '__init__':
            module_parts = parts[:-1]
            package_parts = [PACKAGE_NAME] + module_parts
        else:
            module_parts = parts
            package_parts = [PACKAGE_NAME] + parts[:-1]
        source_module = '.'.join(module_parts)
        tree = ast.parse(p.read_bytes().decode('utf-8-sig'), filename=str(p))
        libraries, functions = dynamic_import_aliases(tree)
        for node in ast.walk(tree):
            for target in import_targets(node, package_parts, libraries, functions):
                if target == DYNAMIC_IMPORT_UNVERIFIABLE:
                    violations.append((source_module, node.lineno, target))
                    continue
                dependency = internal_dependency(target)
                if dependency is None:
                    continue
                components = target.split('.')[1:]
                forbidden = ENTRYPOINTS.union({'*'}).difference(
                    ENTRYPOINT_ALLOWED.get(source_module, frozenset())
                )
                disallowed = (
                    source_module in ALLOWED_INTERNAL_IMPORTS
                    and dependency not in ALLOWED_INTERNAL_IMPORTS[source_module]
                ) or (
                    source_module not in ENTRYPOINTS
                    and any(component in forbidden for component in components)
                )
                if disallowed:
                    violations.append((source_module, node.lineno, target))
    if scanned == 0:
        raise LayerGuardError('empty package')
    return {'ok': not violations, 'scanned': scanned, 'violations': violations}


def check_live_package():
    """Check the discoverable package without importing its implementation modules."""
    spec = find_spec(PACKAGE_NAME)
    if spec is None or not spec.submodule_search_locations:
        raise LayerGuardError('missing package directory')
    scanned = 0
    violations = []
    for location in spec.submodule_search_locations:
        result = check_agent_layers(location)
        scanned += result['scanned']
        violations.extend(result['violations'])
    return {'ok': not violations, 'scanned': scanned, 'violations': violations}
