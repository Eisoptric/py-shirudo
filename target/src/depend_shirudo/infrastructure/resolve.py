"""Find the function object a upatch targets, from ``module:qualname``."""

import functools
import sys
import types

from depend_shirudo.errors import Pending, ResolveError

_MAX_UNWRAP = 16


def _unwrap(obj):
    """Peel descriptors and ``functools.wraps`` layers down to the function
    that holds the code to replace."""
    for _ in range(_MAX_UNWRAP):
        if isinstance(obj, (staticmethod, classmethod)):
            obj = obj.__func__
        elif isinstance(obj, property):
            obj = obj.fget
        elif isinstance(obj, types.MethodType):
            obj = obj.__func__
        elif isinstance(obj, functools.partial):
            obj = obj.func
        elif isinstance(obj, types.FunctionType) and hasattr(obj, "__wrapped__"):
            obj = obj.__wrapped__
        else:
            return obj
    raise ResolveError("too many wrapper layers around the target")


def resolve(target):
    """Return the ``types.FunctionType`` named by ``module:qualname``.

    Raises ``Pending`` when the module is not imported yet: the engine never
    imports application code itself.
    """
    module_name, sep, qualname = target.partition(":")
    if not sep or not module_name or not qualname:
        raise ResolveError(f"target '{target}' is not 'module:qualname'")
    if "<locals>" in qualname:
        raise ResolveError("functions defined inside other functions are not addressable")
    module = sys.modules.get(module_name)
    if module is None:
        raise Pending(f"module '{module_name}' is not imported yet")

    obj = module
    for part in qualname.split("."):
        # Read the raw attribute so classmethod/staticmethod are seen unbound.
        namespace = getattr(obj, "__dict__", None)
        if namespace is not None and part in namespace:
            obj = namespace[part]
        else:
            try:
                obj = getattr(obj, part)
            except AttributeError:
                raise ResolveError(f"'{target}': no attribute '{part}'") from None

    func = _unwrap(obj)
    if not isinstance(func, types.FunctionType):
        raise ResolveError(
            f"'{target}' is a {type(func).__name__}, not a pure-Python function"
        )
    return func
