"""Cut a long source file down to what matters about one function.

A model is shown the file that defines the target function with every call.
For a file too long for that, it is shown an excerpt instead: the target's
definition and what it leans on.
"""

import ast

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _names_used(nodes):
    used = set()
    for node in nodes:
        for inner in ast.walk(node):
            if isinstance(inner, ast.Name):
                used.add(inner.id)
    return used


def _methods_called_on_self(method):
    called = set()
    for node in ast.walk(method):
        on_self = isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) \
            and node.value.id in ("self", "cls")
        if on_self:
            called.add(node.attr)
    return called


def excerpt(source, qualname, limit):
    """The excerpt, or None when the file is short enough to show whole.

    For a function: the function and the module-level functions it names.
    For a method of a class that is itself too long: the method, the class's
    own ``__init__``, the other methods it calls on ``self``, and the
    module-level functions those name.
    """
    if len(source) <= limit:
        return None
    tree = ast.parse(source)
    top_name, _, rest = qualname.partition(".")
    definition = None
    for node in tree.body:
        if getattr(node, "name", None) == top_name:
            definition = node
            break
    if definition is None:
        return None

    shown = [definition]
    inside_class = False
    note = "the target's definition and the module-level functions it uses"
    whole = ast.get_source_segment(source, definition) or ""
    if isinstance(definition, ast.ClassDef) and rest and len(whole) > limit // 2:
        methods = {}
        for member in definition.body:
            if isinstance(member, FUNCTIONS):
                methods[member.name] = member
        target_method = methods.get(rest.split(".")[0])
        if target_method is not None:
            shown = [target_method]
            for name in ["__init__"] + sorted(_methods_called_on_self(target_method)):
                if name in methods and methods[name] is not target_method:
                    shown.append(methods[name])
            inside_class = True
            note = (f"class {top_name}: only the target method, __init__ and the methods it "
                    "calls on self; then the module-level functions they use")

    used = _names_used(shown)
    helpers = [node for node in tree.body
               if isinstance(node, FUNCTIONS) and node.name in used
               and node not in shown and node is not definition]

    pieces = []
    for node in shown:
        text = ast.get_source_segment(source, node)
        if text:
            pieces.append("    " + text if inside_class else text)
    for node in helpers:
        text = ast.get_source_segment(source, node)
        if text:
            pieces.append(text)
    header = f"class {top_name}:\n    ...\n\n" if inside_class else ""
    text = f"# Excerpt of a longer file: {note}.\n\n" + header + "\n\n\n".join(pieces) + "\n"
    return text[:limit]
