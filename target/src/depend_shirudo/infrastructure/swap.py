"""Compile a upatch and swap it into a live function's ``__code__``.

Nothing from the upatch module is ever executed here: the source is
compiled, the function's code object is lifted out of the module code's
constants, and that object replaces ``func.__code__``. Default-value and
annotation expressions in the upatch are therefore never evaluated; the
live function keeps its own ``__defaults__`` and ``__kwdefaults__``.
"""

import ast
import inspect
import re
import types

from depend_shirudo_spec import gate
from depend_shirudo.errors import SwapError
from depend_shirudo.domain.breaker import Handle

_FACTORY = "__depend_shirudo_factory__"
_EXC = "__depend_shirudo_exc__"
_CALL = "__depend_shirudo_call__"
_KIND_FLAGS = (
    inspect.CO_VARARGS | inspect.CO_VARKEYWORDS | inspect.CO_GENERATOR
    | inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR
)


class _RewriteReserved(ast.NodeTransformer):
    """``Blocked`` / ``original`` -> ``<handle>.Blocked`` / ``<handle>.original``."""

    def __init__(self, handle_name, observe=False):
        self.handle_name = handle_name
        self.observe = observe

    def _handle(self, attr):
        return ast.Attribute(value=ast.Name(id=self.handle_name, ctx=ast.Load()),
                             attr=attr, ctx=ast.Load())

    def visit_Call(self, node):
        if self.observe and isinstance(node.func, ast.Name) and node.func.id == "original":
            node.func = self._handle("observed_call")
            node.args = [ast.Name(id=_CALL, ctx=ast.Load())] + [self.visit(a) for a in node.args]
            for keyword in node.keywords:
                self.generic_visit(keyword)
            return node
        return self.generic_visit(node)

    def visit_Raise(self, node):
        self.generic_visit(node)
        if node.exc is not None:
            node.exc = ast.copy_location(ast.Call(
                func=self._handle("deliberate"), args=[node.exc], keywords=[]), node.exc)
        return node

    def visit_Name(self, node):
        if node.id in gate.RESERVED and isinstance(node.ctx, ast.Load):
            return ast.copy_location(
                ast.Attribute(
                    value=ast.Name(id=self.handle_name, ctx=ast.Load()),
                    attr=node.id, ctx=ast.Load(),
                ),
                node,
            )
        return node


def _same_call(a):
    """Arguments that pass a function's own parameters on unchanged."""
    args = [ast.Name(id=p.arg, ctx=ast.Load()) for p in a.posonlyargs + a.args]
    if a.vararg:
        args.append(ast.Starred(value=ast.Name(id=a.vararg.arg, ctx=ast.Load()), ctx=ast.Load()))
    keywords = [ast.keyword(arg=p.arg, value=ast.Name(id=p.arg, ctx=ast.Load()))
                for p in a.kwonlyargs]
    if a.kwarg:
        keywords.append(ast.keyword(arg=None, value=ast.Name(id=a.kwarg.arg, ctx=ast.Load())))
    return args, keywords


def _build(tree, handle_name, freevars, observe=False):
    """Wrap the body for the breaker and force the closure shape."""
    fn = _RewriteReserved(handle_name, observe).visit(tree).body[0]
    is_async = isinstance(fn, ast.AsyncFunctionDef)
    if observe and any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(fn)):
        raise SwapError("observe mode does not support generators", "observe_unsupported")

    report = ast.Expr(ast.Call(
        func=ast.Attribute(
            value=ast.Name(id=handle_name, ctx=ast.Load()),
            attr="on_exception", ctx=ast.Load(),
        ),
        args=[ast.Name(id=_EXC, ctx=ast.Load())], keywords=[],
    ))
    # except Exception as exc: report; if <handle>.instead(exc) is not None:
    #     raise <handle>.instead(exc) from exc; raise
    def instead():
        return ast.Call(
            func=ast.Attribute(value=ast.Name(id=handle_name, ctx=ast.Load()),
                               attr="instead", ctx=ast.Load()),
            args=[ast.Name(id=_EXC, ctx=ast.Load())], keywords=[])

    as_the_fix_does = ast.If(
        test=ast.Compare(left=instead(), ops=[ast.IsNot()], comparators=[ast.Constant(None)]),
        body=[ast.Raise(exc=instead(), cause=ast.Name(id=_EXC, ctx=ast.Load()))],
        orelse=[])
    guarded = ast.Try(
        body=fn.body,
        handlers=[ast.ExceptHandler(
            type=ast.Name(id="Exception", ctx=ast.Load()), name=_EXC,
            body=[report, as_the_fix_does, ast.Raise(exc=None, cause=None)],
        )],
        orelse=[], finalbody=[],
    )
    count = ast.Expr(ast.Call(
        func=ast.Attribute(value=ast.Name(id=handle_name, ctx=ast.Load()),
                           attr="called", ctx=ast.Load()), args=[], keywords=[]))
    fn.body = [guarded] if observe else [count, guarded]
    if observe:
        # except ...: report; if <handle>.observing(exc): return <handle>.passthrough(call)
        handle = lambda attr: ast.Attribute(  # noqa: E731
            value=ast.Name(id=handle_name, ctx=ast.Load()), attr=attr, ctx=ast.Load())
        args, keywords = _same_call(fn.args)
        through = ast.Call(func=handle("apassthrough" if is_async else "passthrough"),
                           args=[ast.Name(id=_CALL, ctx=ast.Load())], keywords=[])
        guarded.handlers[0].body.insert(1, ast.If(
            test=ast.Call(func=handle("observing"),
                          args=[ast.Name(id=_EXC, ctx=ast.Load())], keywords=[]),
            body=[ast.Return(ast.Await(through) if is_async else through)],
            orelse=[]))
        fn.body.insert(0, ast.Assign(targets=[ast.Name(id=_CALL, ctx=ast.Store())],
                                     value=ast.Call(func=handle("begin"), args=args,
                                                    keywords=keywords)))

    if not freevars:
        module = ast.Module(body=[fn], type_ignores=[])
    else:
        # func.__code__ only accepts a code object with as many free
        # variables as the function has closure cells. Compile inside a
        # factory that binds the same names, and reference each one in dead
        # code so the symbol table makes all of them free variables.
        touch = ast.If(
            test=ast.Constant(False),
            body=[ast.Expr(ast.Tuple(
                elts=[ast.Name(id=v, ctx=ast.Load()) for v in freevars],
                ctx=ast.Load(),
            ))],
            orelse=[],
        )
        fn.body.insert(0, touch)
        binds = [
            ast.Assign(targets=[ast.Name(id=v, ctx=ast.Store())], value=ast.Constant(None))
            for v in freevars
        ]
        factory = ast.FunctionDef(
            name=_FACTORY,
            args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
            body=binds + [fn, ast.Return(ast.Name(id=fn.name, ctx=ast.Load()))],
            decorator_list=[],
        )
        module = ast.Module(body=[factory], type_ignores=[])
    ast.fix_missing_locations(module)
    return module, fn.name


def _find_code(code, name):
    for const in code.co_consts:
        if isinstance(const, types.CodeType) and const.co_name == name:
            return const
    raise SwapError(f"compiled upatch holds no code object named '{name}'")


def _nparams(code):
    n = code.co_argcount + code.co_kwonlyargcount
    n += bool(code.co_flags & inspect.CO_VARARGS)
    n += bool(code.co_flags & inspect.CO_VARKEYWORDS)
    return n


def _check_compatible(old, new):
    if new.co_freevars != old.co_freevars:
        raise SwapError(
            f"free variables differ: target {old.co_freevars}, upatch {new.co_freevars}"
        )
    if (old.co_flags & _KIND_FLAGS) != (new.co_flags & _KIND_FLAGS):
        raise SwapError(
            "function kind differs (sync/async/generator, *args or **kwargs)"
        )
    shape = lambda c: (c.co_argcount, c.co_posonlyargcount, c.co_kwonlyargcount)
    if shape(old) != shape(new):
        raise SwapError("parameter counts differ from the target's signature")
    if old.co_varnames[:_nparams(old)] != new.co_varnames[:_nparams(new)]:
        raise SwapError(
            f"parameter names differ: target {old.co_varnames[:_nparams(old)]}, "
            f"upatch {new.co_varnames[:_nparams(new)]}"
        )


class Installed:
    """One loaded upatch: what was swapped, and how to put it back."""

    def __init__(self, upatch_id, payload_sha256, target, func, old_code, new_code, handle):
        self.upatch_id = upatch_id
        self.payload_sha256 = payload_sha256
        self.target = target
        self.func = func
        self.old_code = old_code
        self.new_code = new_code
        self.handle = handle
        self.tripped = False
        self.mode = "observe" if handle.observe else "enforce"

    def revert(self):
        """Restore the original code. Returns False if the function no longer
        runs this upatch (someone else replaced its code): then nothing is
        touched."""
        if self.func.__code__ is self.new_code:
            self.func.__code__ = self.old_code  # single attribute store
            return True
        return self.func.__code__ is self.old_code


def install(upatch_id, payload_sha256, source, func, *, target="", breaker,
            on_block=lambda exc: None, on_trip=lambda exc: None,
            on_fault=lambda exc: None, observe=False):
    """Gate, compile, check and swap. Returns an ``Installed``.

    With ``observe`` the upatch refuses nothing: where it would raise
    ``Blocked``, or fails by itself, the callback is called and the call goes
    through as if unpatched."""
    filename = f"<upatch:{upatch_id}>"
    tree = gate.check(source, filename)

    old = func.__code__
    if tree.body[0].name != old.co_name:
        raise SwapError(
            f"upatch defines '{tree.body[0].name}' but the target function is '{old.co_name}'"
        )

    handle_name = "__upatch_{}_{}__".format(
        re.sub(r"\W", "_", upatch_id), payload_sha256[:8]
    )
    if observe and (old.co_flags & (inspect.CO_GENERATOR | inspect.CO_ASYNC_GENERATOR)):
        raise SwapError("observe mode does not support generators", "observe_unsupported")
    module_ast, name = _build(tree, handle_name, old.co_freevars, observe)
    try:
        module_code = compile(module_ast, filename, "exec", dont_inherit=True)
    except (SyntaxError, ValueError) as e:
        raise SwapError(f"upatch does not compile: {e}") from None
    if old.co_freevars:
        module_code = _find_code(module_code, _FACTORY)
    new = _find_code(module_code, name)
    _check_compatible(old, new)

    original = types.FunctionType(
        old, func.__globals__, func.__name__, func.__defaults__, func.__closure__
    )
    original.__kwdefaults__ = func.__kwdefaults__
    original.__qualname__ = func.__qualname__

    handle = Handle(upatch_id, filename, original, breaker, on_block, on_trip, observe, on_fault)
    # The handle stays in the module's globals after an unload: a frame that
    # is still running the upatch may reach for it on its way out.
    func.__globals__[handle_name] = handle
    func.__code__ = new  # single attribute store; running frames finish on the old code
    return Installed(upatch_id, payload_sha256, target, func, old, new, handle)
