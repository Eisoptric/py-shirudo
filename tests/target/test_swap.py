import asyncio
import hashlib
import inspect

import pytest

import targets
from depend_shirudo.errors import GateError, Pending, ResolveError, SwapError, UpatchBlocked
from depend_shirudo.infrastructure import swap
from depend_shirudo.domain.breaker import Breaker
from depend_shirudo.infrastructure.resolve import resolve


@pytest.fixture
def patch():
    installed = []

    def _patch(target, source, **kw):
        func = resolve(target)
        digest = hashlib.sha256(source.encode()).hexdigest()
        kw.setdefault("breaker", Breaker(3, 60))
        inst = swap.install("t", digest, source, func, target=target, **kw)
        installed.append(inst)
        return inst

    yield _patch
    for inst in reversed(installed):
        inst.revert()


# -- shapes ---------------------------------------------------------------

def test_plain_function_blocks_and_delegates(patch):
    from targets import plain as alias  # a reference copied before the patch

    inst = patch("targets:plain", """
def plain(x):
    if x < 0:
        raise Blocked("negative")
    return original(x)
""")
    assert alias(4) == 8
    with pytest.raises(UpatchBlocked, match="negative"):
        alias(-1)
    assert alias is targets.plain  # same object: only its code changed
    assert inst.revert()
    assert alias(-1) == -2


def test_a_refusal_can_reach_the_caller_as_the_error_the_fix_raises(patch):
    blocked = []
    patch("targets:plain", """
def plain(x):
    if x < 0:
        raise Blocked("negative", instead=ValueError("x must not be negative"))
    return original(x)
""", on_block=blocked.append)
    assert targets.plain(4) == 8
    with pytest.raises(ValueError, match="must not be negative") as caught:
        targets.plain(-1)
    # The refusal is still counted, and still to be found behind the error.
    assert len(blocked) == 1 and isinstance(caught.value.__cause__, UpatchBlocked)


def test_in_observe_mode_a_refusal_with_another_error_still_refuses_nothing(patch):
    blocked = []
    patch("targets:plain", """
def plain(x):
    if x < 0:
        raise Blocked("negative", instead=ValueError("no"))
    return original(x)
""", on_block=blocked.append, observe=True)
    assert targets.plain(-1) == -2 and len(blocked) == 1


def test_signature_is_preserved(patch):
    before = inspect.signature(targets.with_defaults)
    patch("targets:with_defaults", """
def with_defaults(a, b=None, *args, c=None, **kwargs):
    if a == "evil":
        raise Blocked("evil")
    return original(a, b, *args, c=c, **kwargs)
""")
    assert inspect.signature(targets.with_defaults) == before
    # The live function keeps its own defaults, not the upatch's.
    assert targets.with_defaults(1) == (1, 10, (), 3, {})
    assert targets.with_defaults(1, 2, 9, c=4, z=5) == (1, 2, (9,), 4, {"z": 5})


def test_positional_only(patch):
    patch("targets:posonly", """
def posonly(a, b, /, c):
    return original(a, b, c) + 1000
""")
    assert targets.posonly(1, 2, c=3) == 1006


def test_closure_keeps_its_cells(patch):
    add = targets.closure_add5
    assert add.__code__.co_freevars == ("label", "n")
    patch("targets:closure_add5", """
def add(x):
    if x > 100:
        raise Blocked("too big")
    return original(x) + n
""")
    assert add(1) == 11  # original gives 6, the upatch reads the cell n == 5
    with pytest.raises(UpatchBlocked):
        add(101)
    # Other closures made by the same factory share the code object, not the function.
    assert targets.make_adder(1)(1) == 2


def test_decorated_function_patches_the_inner_one(patch):
    patch("targets:decorated", """
def decorated(x):
    return original(x) * 10
""")
    calls = targets.decorated.calls
    assert targets.decorated(1) == 20
    assert targets.decorated.calls == calls + 1  # the decorator still runs


def test_method_using_super(patch):
    assert targets.Child.greet.__code__.co_freevars == ("__class__",)
    patch("targets:Child.greet", """
def greet(self, name):
    if "<" in name:
        raise Blocked("markup")
    return original(self, name) + "!"
""")
    assert targets.Child().greet("bob") == "HELLO BOB!"
    with pytest.raises(UpatchBlocked):
        targets.Child().greet("<b>")


def test_classmethod_staticmethod_property(patch):
    patch("targets:Child.scaled", "def scaled(cls, x):\n    return original(cls, x) + 1\n")
    patch("targets:Child.parse", """
def parse(text):
    if not text.isdigit():
        raise Blocked("not digits")
    return original(text)
""")
    patch("targets:Child.size", "def size(self):\n    return original(self) + 1\n")
    assert targets.Child.scaled(2) == 7
    assert targets.Child.parse("12") == 12
    with pytest.raises(UpatchBlocked):
        targets.Child.parse("1e3")
    assert targets.Child().size == 43


def test_coroutine(patch):
    patch("targets:fetch", """
async def fetch(x):
    if x < 0:
        raise Blocked("negative")
    return await original(x) + 1
""")
    assert asyncio.run(targets.fetch(1)) == 102
    with pytest.raises(UpatchBlocked):
        asyncio.run(targets.fetch(-1))


def test_generator(patch):
    patch("targets:countdown", """
def countdown(n):
    if n > 5:
        raise Blocked("too long")
    yield from original(n)
""")
    assert list(targets.countdown(3)) == [3, 2, 1]
    gen = targets.countdown(3)
    next(gen)
    gen.close()  # GeneratorExit must pass through quietly
    with pytest.raises(UpatchBlocked):
        list(targets.countdown(6))


def test_running_frame_finishes_on_old_code(patch):
    gen = targets.countdown(2)
    assert next(gen) == 2
    patch("targets:countdown", "def countdown(n):\n    yield 'patched'\n")
    assert next(gen) == 1  # the suspended frame still runs the original
    assert list(targets.countdown(2)) == ["patched"]


# -- refusals -------------------------------------------------------------

@pytest.mark.parametrize("source, why", [
    ("def plain(x, y):\n    return x\n", "parameter counts"),
    ("def plain(y):\n    return y\n", "parameter names"),
    ("def plain(*x):\n    return x\n", "kind differs"),
    ("async def plain(x):\n    return x\n", "kind differs"),
    ("def plain(x):\n    yield x\n", "kind differs"),
    ("def other(x):\n    return x\n", "target function is 'plain'"),
])
def test_incompatible_upatch_is_refused(patch, source, why):
    before = targets.plain.__code__
    with pytest.raises(SwapError, match=why):
        patch("targets:plain", source)
    assert targets.plain.__code__ is before


@pytest.mark.parametrize("source", [
    "import os\ndef plain(x):\n    return x\n",
    "def plain(x):\n    import os\n    return x\n",
    "def plain(x):\n    import os.path\n    return x\n",
    "def plain(x):\n    from subprocess import run\n    return x\n",
    "def plain(x):\n    return eval(x)\n",
    "def plain(x):\n    return open(x).read()\n",
    "def plain(x):\n    return x.__class__\n",
    "def plain(x):\n    return __import__('os')\n",
    "def plain(x):\n    return getattr(x, 'y')\n",
    "def plain(x):\n    global y\n    y = x\n",
    "def plain(x):\n    class C: pass\n    return x\n",
    "def plain(x):\n    return '{0.real}'.format(x)\n",
    "def plain(x):\n    original = None\n    return x\n",
    "def plain(x):\n    return (lambda Blocked: 1)(x)\n",
    "def plain(x):\n    return x.gi_frame.f_globals\n",
    "@staticmethod\ndef plain(x):\n    return x\n",
    "x = 1\n",
    "def plain(x):\n    return x\nprint('side effect')\n",
    "def plain(x:\n",
])
def test_gate_rejects(patch, source):
    before = targets.plain.__code__
    with pytest.raises(GateError):
        patch("targets:plain", source)
    assert targets.plain.__code__ is before


def test_gate_allows_listed_imports(patch):
    patch("targets:plain", """
def plain(x):
    import re
    from urllib.parse import unquote
    if re.search(r"[^0-9]", unquote(str(x))):
        raise Blocked("non-digit")
    return original(x)
""")
    assert targets.plain(21) == 42


def test_resolve_errors():
    with pytest.raises(Pending):
        resolve("not_imported_module_xyz:f")
    with pytest.raises(ResolveError):
        resolve("targets:nope")
    with pytest.raises(ResolveError, match="builtin"):
        resolve("targets:builtin_alias")
    with pytest.raises(ResolveError):
        resolve("targets")


# -- breaker --------------------------------------------------------------

def test_original_errors_do_not_count(patch):
    tripped = []
    patch("targets:raises_value_error",
          "def raises_value_error(x):\n    return original(x)\n",
          breaker=Breaker(1, 60), on_trip=tripped.append)
    for _ in range(5):
        with pytest.raises(ValueError):
            targets.raises_value_error(1)
    assert tripped == []


def test_blocked_does_not_count_and_is_reported(patch):
    tripped, blocked = [], []
    patch("targets:plain", "def plain(x):\n    raise Blocked('no')\n",
          breaker=Breaker(1, 60), on_trip=tripped.append, on_block=blocked.append)
    for _ in range(3):
        with pytest.raises(UpatchBlocked):
            targets.plain(1)
    assert tripped == [] and len(blocked) == 3


def test_patch_bug_trips_the_breaker(patch):
    tripped = []
    inst = patch("targets:breaker_target",
                 "def breaker_target(x):\n    return x.no_such_attribute\n",
                 breaker=Breaker(3, 60), on_trip=tripped.append)
    for _ in range(2):
        with pytest.raises(AttributeError):
            targets.breaker_target(1)
    assert tripped == []
    with pytest.raises(AttributeError):
        targets.breaker_target(1)
    assert len(tripped) == 1
    inst.revert()
    assert targets.breaker_target(1) == 1


def test_breaker_window():
    b = Breaker(2, 10)
    assert not b.record(now=0)
    assert not b.record(now=11)  # the first hit aged out
    assert b.record(now=12)


def test_breaker_leaves_a_upatch_that_fails_on_a_small_part_of_the_calls():
    """Three requests from somebody who found an input that breaks it."""
    b = Breaker(3, 60, share=0.1)
    b.sample(0, now=0)
    assert not any(b.record(calls=1000 + n, now=50) for n in range(20))
    # The same number when few others call: a tenth is reached.
    b = Breaker(3, 60, share=0.1)
    assert [b.record(calls=20 + n, now=50) for n in range(3)] == [False, False, True]


def test_breaker_counts_only_the_calls_of_the_window():
    b = Breaker(3, 60, share=0.1)
    for second in range(0, 1000, 5):
        b.sample(100_000, now=second)            # busy once, quiet since
    assert [b.record(calls=100_000 + n, now=1000) for n in range(1, 4)] == [False, False, True]


def test_gate_refuses_format_string_traversal_under_every_name():
    """`"{0.__class__}".format(x)` reaches attributes the gate cannot see. The
    string module offers the same operation under other names."""
    from depend_shirudo_spec import gate

    for body in ('return "{0.real}".format(x)',
                 'return "{0.real}".format_map({"0": x})',
                 'import string\n    return string.Formatter().vformat("{0.real}", (x,), {})',
                 'from string import Formatter\n    return Formatter().vformat("{0.real}", (x,), {})',
                 'import string\n    f = string.Formatter\n    return f().get_field("0.real", (x,), {})'):
        with pytest.raises(GateError):
            gate.check(f"def plain(x):\n    {body}\n")
    gate.check('def plain(x):\n    import string\n    return original(x) if x in string.digits else x\n')
