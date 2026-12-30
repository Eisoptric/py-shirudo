"""AST gate for upatch sources.

This is a lint for machine-written patches, not a sandbox: Python has no
AST-level sandbox. The trust boundary is the signature over the tree. The
gate keeps an honest author (or model) inside a small, reviewable subset.

A upatch source is exactly one top-level ``def`` or ``async def``. Inside
it, two names are reserved and supplied by the engine:

- ``Blocked``: raise ``Blocked("reason")`` to refuse an input, or
  ``Blocked("reason", instead=SomeError("..."))`` to have the caller see
  the exception the fixed release raises for it.
- ``original``: the function as it was before the upatch.
"""

import ast

from depend_shirudo_spec.errors import GateError

RESERVED = frozenset({"Blocked", "original"})

ALLOWED_IMPORTS = frozenset({
    "re", "string", "math", "ipaddress", "urllib.parse", "posixpath",
    "ntpath", "unicodedata", "html", "base64", "binascii", "json",
})

BANNED_NAMES = frozenset({
    "eval", "exec", "compile", "open", "input", "getattr", "setattr",
    "delattr", "globals", "locals", "vars", "breakpoint", "help", "exit",
    "quit", "Formatter",
})

BANNED_ATTRS = frozenset({
    # frame / code escapes
    "f_globals", "f_locals", "f_builtins", "f_back", "f_code", "gi_frame",
    "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code", "tb_frame",
    "tb_next",
    # format-string attribute traversal: "{0.__class__}".format(x), and the
    # same operation under its other names in the string module
    "format", "format_map", "vformat", "Formatter", "get_field", "format_field",
    "convert_field",
})

_BANNED_NODES = (ast.Global, ast.Nonlocal, ast.ClassDef)


def _reject(node, why):
    line = getattr(node, "lineno", "?")
    raise GateError(f"line {line}: {why}")


def _check_binding(node, name):
    if name is None:
        return
    if name in RESERVED:
        _reject(node, f"'{name}' is reserved and cannot be rebound")
    if name.startswith("__"):
        _reject(node, f"dunder name '{name}' is not allowed")


def check(source, filename="<upatch>"):
    """Parse and vet a upatch source. Returns the ``ast.Module``."""
    if isinstance(source, bytes):
        try:
            source = source.decode("utf-8")
        except UnicodeDecodeError as e:
            raise GateError(f"source is not UTF-8: {e}") from None
    try:
        tree = ast.parse(source, filename)
    except SyntaxError as e:
        raise GateError(f"syntax error: {e}") from None

    if len(tree.body) != 1 or not isinstance(
        tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        raise GateError("source must be exactly one top-level function definition")
    top = tree.body[0]
    if top.decorator_list:
        _reject(top, "the upatch function must not be decorated")

    for node in ast.walk(tree):
        if isinstance(node, _BANNED_NODES):
            _reject(node, f"{type(node).__name__} is not allowed")
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name not in ALLOWED_IMPORTS:
                    _reject(node, f"import of '{a.name}' is not allowed")
                _check_binding(node, a.asname or a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in ALLOWED_IMPORTS:
                _reject(node, f"import from '{node.module}' is not allowed")
            for a in node.names:
                if a.name == "*":
                    _reject(node, "star import is not allowed")
                _check_binding(node, a.asname or a.name)
        elif isinstance(node, ast.Name):
            if node.id.startswith("__"):
                _reject(node, f"dunder name '{node.id}' is not allowed")
            if node.id in BANNED_NAMES:
                _reject(node, f"use of '{node.id}' is not allowed")
            if node.id in RESERVED and not isinstance(node.ctx, ast.Load):
                _reject(node, f"'{node.id}' is reserved and cannot be rebound")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                _reject(node, f"dunder attribute '.{node.attr}' is not allowed")
            if node.attr in BANNED_ATTRS:
                _reject(node, f"attribute '.{node.attr}' is not allowed")
        elif isinstance(node, ast.arg):
            _check_binding(node, node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node is not top:
                _check_binding(node, node.name)
        elif isinstance(node, ast.ExceptHandler):
            _check_binding(node, node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            _check_binding(node, node.name)
        elif isinstance(node, ast.MatchMapping):
            _check_binding(node, node.rest)
    return tree
