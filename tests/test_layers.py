"""The two programs keep their layers apart (docs/layout.md).

    domain          imports no other layer
    application     never imports interface
    infrastructure  imports neither application nor interface

The operator and the target run on different machines, so neither imports
the other: what they agree on is a package of its own (spec/).
"""

import ast
import os

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAMS = {
    "depend_shirudo": os.path.join(REPO, "target", "src", "depend_shirudo"),
    "depend_shirudo_op": os.path.join(REPO, "op", "src", "depend_shirudo_op"),
}
FORBIDDEN = {
    "domain": ("application", "infrastructure", "interface"),
    "application": ("interface",),
    "infrastructure": ("application", "interface"),
}


def python_files(directory):
    for base, directories, names in os.walk(directory):
        directories[:] = [name for name in directories if name not in ("__pycache__", "static")]
        for name in names:
            if name.endswith(".py"):
                yield os.path.join(base, name)


def imported_modules(path, package):
    """Every module a file imports, as an absolute dotted name."""
    with open(path, encoding="utf-8") as file:
        tree = ast.parse(file.read())
    relative = os.path.relpath(path, PROGRAMS[package])[:-3].split(os.sep)
    here = [package] + relative[:-1]
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = here[:len(here) - (node.level - 1)]
                module = ".".join(base + ([node.module] if node.module else []))
            else:
                module = node.module or ""
            found.append(module)
            found += [f"{module}.{alias.name}" for alias in node.names]
    return found


@pytest.mark.parametrize("package", sorted(PROGRAMS))
def test_no_layer_imports_from_a_layer_below_it(package):
    problems = []
    for layer, forbidden in FORBIDDEN.items():
        for path in python_files(os.path.join(PROGRAMS[package], layer)):
            for module in imported_modules(path, package):
                for other in forbidden:
                    if module == f"{package}.{other}" or module.startswith(f"{package}.{other}."):
                        problems.append(f"{os.path.relpath(path, REPO)} imports {module}")
    assert not problems, "\n".join(sorted(set(problems)))


@pytest.mark.parametrize("package", sorted(PROGRAMS))
def test_every_program_has_the_four_layers(package):
    for layer in ("domain", "application", "infrastructure", "interface"):
        assert os.path.isfile(os.path.join(PROGRAMS[package], layer, "__init__.py"))


def test_the_target_side_imports_nothing_from_the_operator():
    for path in python_files(PROGRAMS["depend_shirudo"]):
        for module in imported_modules(path, "depend_shirudo"):
            assert module.split(".")[0] != "depend_shirudo_op", path


def test_the_operator_imports_nothing_from_the_target():
    """Only the harness may: it is the one file that runs inside the sandbox,
    where the target's engine is the thing a candidate is loaded with."""
    problems = []
    for path in python_files(PROGRAMS["depend_shirudo_op"]):
        if path.endswith(os.path.join("infrastructure", "harness.py")):
            continue
        for module in imported_modules(path, "depend_shirudo_op"):
            if module.split(".")[0] == "depend_shirudo":
                problems.append(f"{os.path.relpath(path, REPO)} imports {module}")
    assert not problems, "\n".join(problems)


def test_the_shared_formats_import_neither_side():
    spec = os.path.join(REPO, "spec", "src", "depend_shirudo_spec")
    for path in python_files(spec):
        with open(path, encoding="utf-8") as file:
            tree = ast.parse(file.read())
        for node in ast.walk(tree):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else \
                [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            for name in names:
                assert name.split(".")[0] not in ("depend_shirudo", "depend_shirudo_op"), path
