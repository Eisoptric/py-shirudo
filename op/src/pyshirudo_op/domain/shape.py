"""What the text of a upatch says about it, without running it.

``check_refusals``  is every ``Blocked(...)`` one the engine can carry out?
"""

import ast

from pyshirudo_spec.errors import GateError


def _function(source):
    if isinstance(source, bytes):
        source = source.decode("utf-8")
    return ast.parse(source).body[0]


def check_refusals(source):
    """Raise GateError for a ``Blocked(...)`` that would fail when it is made.

    ``Blocked`` takes a reason and ``instead``. With any other keyword the
    refusal itself raises TypeError: the input is stopped, but as a fault of
    the upatch, and after a few of those the engine unloads it. Checked by the
    operator only. A target must not refuse a signed upatch for this, because
    then it would have none at all.
    """
    for node in ast.walk(_function(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "Blocked"):
            continue
        given = ["reason", "instead"][:len(node.args)]
        if len(node.args) > 2 or any(isinstance(arg, ast.Starred) for arg in node.args):
            raise GateError(f"line {node.lineno}: Blocked takes a reason and instead=, nothing more")
        for keyword in node.keywords:
            if keyword.arg not in ("reason", "instead") or keyword.arg in given:
                raise GateError(f"line {node.lineno}: Blocked has no keyword '{keyword.arg or '**'}' "
                                "here; write Blocked(\"reason\", instead=SomeError(\"...\"))")
            given.append(keyword.arg)
