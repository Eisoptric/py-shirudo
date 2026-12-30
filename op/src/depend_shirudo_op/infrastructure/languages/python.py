"""The adapter for Python: what a upatch for a Python function may contain,
and how one is tried."""

import ast

from depend_shirudo_spec import gate
from depend_shirudo_spec.errors import GateError
from depend_shirudo_op.domain import shape
from depend_shirudo_op.domain.language import Language, Rejected
from depend_shirudo_op.infrastructure import sandbox


class Python(Language):
    name = "python"
    commonly_converted = ("ValueError", "SyntaxError", "OSError", "KeyError", "IndexError",
                          "TypeError", "EOFError", "RuntimeError", "AttributeError",
                          "NotImplementedError")

    def runner(self, options):
        return sandbox.make(options)

    def check(self, source):
        try:
            gate.check(source)
            shape.check_refusals(source)
        except GateError as error:
            raise Rejected(str(error)) from None

    def form(self, source):
        return shape.of(source)

    def refuse_everything(self, source, error):
        """``source`` with its body replaced by one refusal shown as ``error``."""
        try:
            tree = ast.parse(source)
            tree.body[0].body = ast.parse(f'raise Blocked("probe", instead={error}("probe"))').body
            return ast.unparse(tree)
        except (SyntaxError, ValueError):
            return None

    def with_one_refusal(self, source, error):
        """``source`` with every ``Blocked(..., instead=...)`` naming ``error``."""
        try:
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Blocked":
                    for keyword in node.keywords:
                        if keyword.arg == "instead":
                            keyword.value = ast.parse(f'{error}("refused")', mode="eval").body
            return ast.unparse(tree)
        except (SyntaxError, ValueError):
            return None
