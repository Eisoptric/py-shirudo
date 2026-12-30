"""The original and a upatch side by side, on the same input."""

import hashlib
import io
import os
import socket
import types

import pytest

from depend_shirudo.domain.breaker import Breaker
from depend_shirudo.infrastructure import swap
from depend_shirudo_op.application import forge
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.infrastructure import compare, sandbox
from depend_shirudo_spec.errors import UpatchBlocked

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")


OF_PYTEST = set()


@pytest.fixture(autouse=True)
def files_of_pytest():
    """The files pytest itself holds open are not the target's."""
    OF_PYTEST.clear()
    for number in range(3, 1024):
        try:
            os.fstat(number)
        except OSError:
            continue
        OF_PYTEST.add(number)


class Box:
    def __init__(self, items):
        self.items, self.fp = items, io.BytesIO(b"abcdef")


def make(source, names=None):
    names = dict(names or {})
    exec(source, names)
    return names["f"]


def beside(original, patched, payloads, invoke=None, names=None):
    """The totals and examples for a target and a upatch, both as source."""
    func = make(original, names)

    def install():
        swap.install("x", hashlib.sha256(patched.encode()).hexdigest(), patched, func,
                     breaker=Breaker(10 ** 9, 1))

    oracle = types.SimpleNamespace(invoke=invoke or (lambda func, ctx, one: func(one)))
    found = compare.run(oracle, func, None, payloads, install, UpatchBlocked, OF_PYTEST)
    return found["calls"], [example["detail"] for example in found["examples"]]


ADD = "def f(x):\n    return x + 1\n"


def test_the_same_answer():
    assert beside(ADD, "def f(x):\n    return original(x)\n", [1, 2, 3]) == ({"same": 3}, [])


def test_a_upatch_that_quietly_changes_the_answer_is_found():
    calls, details = beside(ADD, "def f(x):\n    return original(x) + 1\n", [1, 2, 3])
    assert calls == {"different": 3}
    assert details == ["another answer"] * 3


def test_a_change_for_one_input_only_is_found_when_that_input_is_tried():
    patched = "def f(x):\n    if x == 77:\n        return 0\n    return original(x)\n"
    assert beside(ADD, patched, [1, 2])[0] == {"same": 2}
    assert beside(ADD, patched, [1, 77])[0] == {"same": 1, "different": 1}


def test_a_refusal_is_told_from_a_difference():
    calls, details = beside(ADD, "def f(x):\n    raise Blocked('no', instead=ValueError())\n", [1])
    assert (calls, details) == ({"refused": 1}, ["no"])


def test_another_exception_is_a_difference():
    calls, details = beside("def f(x):\n    raise KeyError(x)\n",
                            "def f(x):\n    raise IndexError(x)\n", [1])
    assert (calls, details) == ({"different": 1}, ["raised KeyError; with the upatch: raised IndexError"])


def test_an_argument_left_in_another_state_is_named():
    def invoke(func, ctx, one):
        return func(Box(list(one)))

    original = "def f(box):\n    return len(box.items)\n"
    calls, details = beside(original, "def f(box):\n    n = original(box)\n    box.items.clear()\n"
                            "    return n\n", [[1, 2]], invoke)
    assert calls == {"different": 1}
    assert details == ["the same answer, but it leaves another state: argument 1.items"]
    calls, details = beside(original, "def f(box):\n    box.fp.read(2)\n    return original(box)\n",
                            [[1, 2]], invoke)
    assert details == ["the same answer, but it leaves another state: argument 1.fp"]


def test_a_trial_leaves_nothing_behind():
    """What a trial changes ends with it: the real call goes on as if alone."""
    seen = []

    def invoke(func, ctx, one):
        box = Box([1])
        seen.append((func(box), box.items))
        assert seen[-1] == (1, [1, 1])
        os.write(told, b"ok")

    hear, told = os.pipe()
    calls, _ = beside("def f(box):\n    n = len(box.items)\n    box.items.append(1)\n    return n\n",
                      "def f(box):\n    return original(box)\n", [0], invoke)
    os.close(told)
    assert calls == {"same": 1} and os.read(hear, 9) == b"ok"
    os.close(hear)


def test_an_original_that_is_not_steady_is_not_held_against_the_upatch():
    calls, _ = beside("def f(x):\n    return os.urandom(8)\n", "def f(x):\n    return original(x)\n",
                      [1], names={"os": os})
    assert calls == {"unsteady": 1}


@pytest.mark.parametrize("effect", [
    "open(x + '/new', 'w').write('once')", "os.mkdir(x + '/new')", "os.system('touch ' + x + '/new')",
    "subprocess.run(['touch', x + '/new'])", "os.close(os.open(x + '/new', os.O_CREAT | os.O_WRONLY))"])
def test_an_effect_outside_the_process_is_stopped_before_it_happens(tmp_path, effect):
    import subprocess

    def invoke(func, ctx, one):
        func(one)

    original = (f"def f(x):\n    if not on():\n        return 1\n    try:\n        {effect}\n"
                "    except Exception:\n        pass\n    return 1\n")

    def on():
        # Only in a trial: the real call, which the oracle asked for, is not under test.
        return os.getppid() != here

    here = os.getpid()
    calls, _ = beside(original, "def f(x):\n    return original(x)\n", [str(tmp_path)], invoke,
                      {"os": os, "subprocess": subprocess, "on": on})
    assert calls == {"unsafe": 1}
    assert not os.path.exists(tmp_path / "new")


def test_a_call_with_an_open_connection_is_not_repeated():
    one, other = socket.socketpair()
    try:
        other.sendall(b"hello")
        calls, details = beside("def f(x):\n    return x.recv(5)\n",
                                "def f(x):\n    return original(x)\n", [one])
        assert calls == {"unsafe": 1}
        assert details == ["the process holds an open connection"]
    finally:
        one.close()
        other.close()


def test_a_file_open_for_reading_is_put_back_between_trials(tmp_path):
    path = tmp_path / "text"
    path.write_bytes(b"0123456789")
    with open(path, "rb", buffering=0) as file:
        file.read(2)
        calls, _ = beside("def f(x):\n    return x.read(4)\n", "def f(x):\n    return original(x)\n",
                          [file])
    assert calls == {"same": 1}


def test_an_input_that_never_reaches_the_target():
    calls, _ = beside(ADD, "def f(x):\n    return original(x)\n", [1], lambda func, ctx, one: None)
    assert calls == {"not_reached": 1}


def test_a_upatch_that_hangs(monkeypatch):
    monkeypatch.setattr(compare, "TRIAL_TIMEOUT", 1)
    calls, details = beside(ADD, "def f(x):\n    while True:\n        pass\n", [1])
    assert (calls, details) == ({"different": 1}, ["the patched function did not finish"])


def test_every_kind_of_argument_reaches_the_trial():
    calls, _ = beside("def f(a, /, b, *c, d=4, **e):\n    return a, b, c, d, e\n",
                      "def f(a, /, b, *c, d=4, **e):\n    return original(a, b, *c, d=d, **e)\n",
                      [0], lambda func, ctx, one: func(1, 2, 3, 3, d=5, z=6))
    assert calls == {"same": 1}


def test_equal_values_are_described_alike_and_cycles_end():
    def ring(last):
        first = [1, {"b": 2, "a": {3, 4}}, io.BytesIO(b"x"), last]
        first.append(first)
        return first

    assert compare.describe(ring(5)) == compare.describe(ring(5))
    assert compare.describe(ring(5)) != compare.describe(ring(6))
    assert compare.describe(1) != compare.describe(True) != compare.describe(1.0)


def test_through_the_sandbox_with_a_case():
    case = Case(os.path.join(FIXTURES, "forge_case"))
    with open(os.path.join(FIXTURES, "patches", "files-traversal.py"), encoding="utf-8") as file:
        good = file.read()
    found = forge.compare_answers(case, case.lists(), good, ["docs/../hello.txt"],
                                  sandbox.LocalRunner())
    assert found["form"] == "refuse_or_original"
    assert found["calls"]["same"] == 5 and "different" not in found["calls"]
    assert found["cpu_seconds"] > 0
    quiet_change = "def read_user_file(base_dir, name):\n    return original(base_dir, name).upper()\n"
    found = forge.compare_answers(case, case.lists(), quiet_change, [], sandbox.LocalRunner())
    assert found["form"] == "compare"
    assert found["calls"] == {"different": 4, "same": 1}      # a missing file is missing for both
    assert "4 different" in forge.comparison_in_words(found)
