"""What the text of a upatch says about it, without running it.

``check_refusals``  is every ``Blocked(...)`` one the engine can carry out?
``of``              the form of the upatch: may it change an answer?

A upatch is in the *refuse-or-original* form when its only ways out are
refusing and ``return original(<its own parameters, unchanged>)``, and it
plainly changes nothing it was given. What such a upatch does not refuse gets
the original's own answer. Any other upatch is to be compared with the
original on the same inputs (``infrastructure/compare.py``).

This is a reading of the source by simple rules. It is not a proof: a call
such as ``fp.read(1)`` or ``self.close()`` may change what the original finds,
and the reading does not follow it. Those calls are listed under ``unread``.
Nor does the form say anything about refusing one input too many.
"""

import ast

from depend_shirudo_spec.errors import GateError
from depend_shirudo_op.domain.language import COMPARE, REFUSE_OR_ORIGINAL

# Calls that cannot change what they are given, by name.
_BUILTINS = frozenset((
    "Blocked len isinstance issubclass str int float bool bytes bytearray list tuple dict set "
    "frozenset min max sum any all range sorted reversed enumerate zip abs ord chr hex repr round "
    "type hasattr id callable divmod pow slice memoryview complex").split())
_READING = frozenset((
    "encode decode rsplit split splitlines translate index find rfind rindex get lower upper casefold "
    "title items keys values finditer findall startswith endswith strip lstrip rstrip isdigit isalnum "
    "isalpha isascii isspace isdecimal isnumeric isidentifier join count partition rpartition group "
    "groups groupdict match search fullmatch bit_length to_bytes from_bytes replace removeprefix "
    "removesuffix hex fromhex copy zfill ljust rjust center span start end is_integer total "
    "intersection union difference issubset issuperset isdisjoint").split())
_CHANGING = frozenset((
    "append add extend insert remove discard pop popitem clear update setdefault sort reverse").split())
_FRESH = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp, ast.Constant,
          ast.JoinedStr, ast.Compare)
_FRESH_CALLS = frozenset("list dict set bytearray sorted".split())
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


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


def of(source):
    """``{"form", "why", "unread"}``: the form of a upatch that passed the
    gate; for ``COMPARE``, what in the source speaks against the other; and
    the calls whose effect cannot be read off this source."""
    function = _function(source)
    why, unread = [], []

    def note(node, text):
        why.append((node.lineno, text))

    def cannot_say(node, text):
        unread.append((node.lineno, text))

    if isinstance(function, ast.AsyncFunctionDef):
        note(function, "is async")
    names = _parameters(function.args)
    _ways_out(function, names, note)
    _touches(function, names, note, cannot_say)
    if not _always_leaves(function.body):
        note(function.body[-1], "can reach its end without the original's answer")

    def lines(notes):
        return [f"line {number}: {text}" for number, text in sorted(set(notes))]

    return {"form": COMPARE if why else REFUSE_OR_ORIGINAL, "why": lines(why),
            "unread": lines(unread)}


def _parameters(args):
    every = args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]
    return {arg.arg for arg in every if arg is not None}


def _own_nodes(function):
    """The nodes of a function, without those of functions inside it."""
    waiting = list(function.body)
    while waiting:
        node = waiting.pop()
        yield node
        if not isinstance(node, _FUNCTIONS):
            waiting.extend(ast.iter_child_nodes(node))


def _hands_on(call, args):
    """Is this ``original(...)`` with the function's own parameters?"""
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == "original"):
        return False

    def name_of(node):
        if isinstance(node, ast.Starred):
            inner = name_of(node.value)
            return inner and "*" + inner
        return node.id if isinstance(node, ast.Name) else None

    positional = [arg.arg for arg in args.posonlyargs + args.args]
    given = [name_of(arg) for arg in call.args]
    keywords = {keyword.arg or "**": name_of(keyword.value) for keyword in call.keywords}
    rest = given[len(positional):] if args.vararg else []
    if args.vararg and rest != ["*" + args.vararg.arg]:
        return False
    if not args.vararg and len(given) > len(positional):
        return False
    named = dict(zip(positional, given))
    if set(named) & set(keywords):
        return False
    named.update((key, value) for key, value in keywords.items() if key != "**")
    wanted = {arg.arg: arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs}
    return named == wanted and keywords.get("**") == (args.kwarg.arg if args.kwarg else None)


def _ways_out(function, names, note):
    handed_on = set()
    for node in _own_nodes(function):
        if isinstance(node, ast.Return):
            if _hands_on(node.value, function.args):
                handed_on.add(node.value)
            else:
                note(node, "returns something other than the original's answer")
        elif isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await)):
            note(node, "yields or awaits")
        elif isinstance(node, ast.Raise):
            call = node.exc
            if call is not None and not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                                         and call.func.id == "Blocked"):
                note(node, "raises an error of its own")
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and node.id == "original" and not any(
                node is call.func for call in handed_on):
            note(node, "uses the original other than to return its answer")
        if isinstance(node, ast.Try) and node.handlers:
            inside = {inner for part in node.body for inner in ast.walk(part)}
            if inside & handed_on and not all(_always_leaves(h.body) for h in node.handlers):
                note(node, "can swallow what the original raises")
        if isinstance(node, ast.Try) and any(
                isinstance(inner, ast.Return) for part in node.finalbody for inner in ast.walk(part)):
            note(node, "returns from a finally block")
    for node in ast.walk(function):
        for bound in _bound_by(node, function):
            if bound in names:
                note(node, f"rebinds {bound}")


def _bound_by(node, top):
    if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
        return [node.id]
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return [alias.asname or alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return [node.name] if node.name else []
    if isinstance(node, ast.MatchMapping):
        return [node.rest] if node.rest else []
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not top:
        return [node.name]
    return []


def _touches(function, names, note, cannot_say):
    """Whatever may change something the upatch did not make itself."""
    made, own_functions, imported = _made_here(function, names)

    def is_made(node):
        return isinstance(node, ast.Name) and node.id in made

    def root_of(node):
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    for node in ast.walk(function):
        if isinstance(node, (ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
            if not (isinstance(node, ast.Subscript) and is_made(node.value)):
                (note if root_of(node) in names else cannot_say)(
                    node, f"changes {ast.unparse(node)}")
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            # += on a list changes the list, whoever else holds it
            if node.target.id not in made:
                cannot_say(node, f"may change {node.target.id} in place")
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            cannot_say(node, "enters a context")
        elif isinstance(node, ast.Call):
            called = node.func
            if isinstance(called, ast.Name):
                error_like = called.id[:1].isupper() and called.id.endswith(("Error", "Exception"))
                if called.id not in _BUILTINS and called.id not in own_functions \
                        and called.id != "original" and not error_like:
                    cannot_say(node, f"calls {called.id}")
            elif isinstance(called, ast.Attribute):
                if root_of(called) in imported:
                    continue        # the gate lets only modules without effects in
                if called.attr in _READING:
                    continue
                if called.attr not in _CHANGING:
                    cannot_say(node, f"calls {ast.unparse(called)}")
                elif not is_made(called.value):
                    (note if root_of(called) in names else cannot_say)(
                        node, f"changes {ast.unparse(called.value)}")
            else:
                cannot_say(node, "calls the result of an expression")


def _made_here(function, names):
    """Names only ever bound to something new, functions defined inside, and
    modules imported inside."""
    fresh, other, functions, imported = set(), set(names), set(), set()

    def is_fresh(value):
        if isinstance(value, _FRESH):
            return True
        if isinstance(value, ast.BinOp):
            return is_fresh(value.left) or is_fresh(value.right)
        return (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                and value.func.id in _FRESH_CALLS | {"len", "int", "ord", "sum", "str", "bool"})

    judged = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    judged.add(target)
                    (fresh if is_fresh(node.value) else other).add(target.id)
                elif (isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple)
                        and len(target.elts) == len(node.value.elts)):
                    for one, value in zip(target.elts, node.value.elts):
                        if isinstance(one, ast.Name):
                            judged.add(one)
                            (fresh if is_fresh(value) else other).add(one.id)
        elif isinstance(node, ast.AugAssign):
            judged.add(node.target)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not function:
            functions.add(node.name)
            other |= _parameters(node.args)
        elif isinstance(node, ast.Lambda):
            other |= _parameters(node.args)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imported.update(_bound_by(node, function))
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node not in judged:
            other.add(node.id)
    return fresh - other, functions - other - fresh, imported - other - fresh


def _always_leaves(body):
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, ast.If):
        return bool(last.orelse) and _always_leaves(last.body) and _always_leaves(last.orelse)
    if isinstance(last, ast.Try):
        if last.finalbody and _always_leaves(last.finalbody):
            return True
        return (_always_leaves(last.orelse or last.body)
                and all(_always_leaves(handler.body) for handler in last.handlers))
    return False
