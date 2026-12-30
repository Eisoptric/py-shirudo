import importlib
import os
import sys

import pytest

import targets
from depend_shirudo.application.engine import Engine
from depend_shirudo_spec import tree as tree_mod, versions
from depend_shirudo.errors import GateError, TreeError, TrustError, UpatchBlocked
from depend_shirudo.infrastructure.source import LocalDirSource
from depend_shirudo_spec.trust import RejectAll, UnsignedVerifier
from publishing import add_upatch
from depend_shirudo_op.application import publish
from depend_shirudo_op.errors import ForgeError

GUARD = """
def plain(x):
    if x < 0:
        raise Blocked("negative")
    return original(x)
"""


class Env:
    def __init__(self, tmp_path):
        self.dir = str(tmp_path / "tree")
        self.tmp = tmp_path
        self.events = []
        self.engine = Engine(LocalDirSource(self.dir), UnsignedVerifier(),
                             threshold=2, emit=self.emit)
        self.n = 0

    def emit(self, event, **fields):
        self.events.append((event, fields))

    def named(self, event):
        return [f for e, f in self.events if e == event]

    def add(self, upatch_id, target, source, **how):
        add_upatch(self.dir, upatch_id, target, source, tree_id="test", **how)

    def delete(self, upatch_id):
        publish.withdraw(self.dir, upatch_id)


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    for inst in list(e.engine.applied.values()):
        inst.revert()


def test_add_then_delete(env):
    assert env.engine.reconcile()["generation"] is None  # no tree yet

    env.add("neg", "targets:plain", GUARD, fixes=["CVE-0000-0001"])
    st = env.engine.reconcile()
    assert st["generation"] == 1 and [u["id"] for u in st["loaded"]] == ["neg"]
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)
    assert env.named("upatch_loaded")[0]["fixes"] == ["CVE-0000-0001"]
    assert env.named("upatch_blocked")[0]["reason"] == "negative"
    chain_loaded = st["chain"]

    env.engine.reconcile()  # an unchanged tree is a no-op
    assert len(env.named("upatch_loaded")) == 1

    env.delete("neg")
    st = env.engine.reconcile()
    assert st["generation"] == 2 and st["loaded"] == []
    assert targets.plain(-1) == -2
    assert st["chain"] not in (chain_loaded, "0" * 64)


def test_replacing_a_payload(env):
    env.add("neg", "targets:plain", GUARD)
    env.engine.reconcile()
    env.add("neg", "targets:plain", "def plain(x):\n    return original(x) + 1\n")
    env.engine.reconcile()
    assert targets.plain(-1) == -1  # new payload wraps the true original, not the old upatch
    assert len(env.named("upatch_unloaded")) == 1


def test_one_upatch_per_function(env):
    env.add("first", "targets:plain", GUARD)
    env.add("second", "targets:plain", "def plain(x):\n    return original(x) + 1\n")
    st = env.engine.reconcile()
    assert [u["id"] for u in st["loaded"]] == ["first"]
    assert env.named("upatch_pending")[0]["category"] == "target_busy"
    env.delete("first")
    env.engine.reconcile()  # unloads "first"; "second" was already passed over
    st = env.engine.reconcile()
    assert [u["id"] for u in st["loaded"]] == ["second"]
    assert targets.plain(1) == 3


def test_rollback_and_equivocation_are_refused(env):
    env.add("neg", "targets:plain", GUARD)
    gen1 = open(os.path.join(env.dir, "tree.json"), "rb").read()
    env.delete("neg")
    gen2 = open(os.path.join(env.dir, "tree.json"), "rb").read()
    env.engine.reconcile()
    assert env.engine.tree.generation == 2

    open(os.path.join(env.dir, "tree.json"), "wb").write(gen1)  # replay the old tree
    st = env.engine.reconcile()
    assert st["generation"] == 2 and st["loaded"] == []
    assert env.named("tree_refused")[0]["category"] == "tree_rollback"

    open(os.path.join(env.dir, "tree.json"), "wb").write(gen2.replace(b'"neg"', b'"gen"'))
    env.engine.reconcile()
    assert env.named("tree_refused")[-1]["category"] == "tree_equivocation"


def test_withheld_tree_keeps_what_is_loaded(env):
    env.add("neg", "targets:plain", GUARD)
    env.engine.reconcile()
    os.remove(os.path.join(env.dir, "tree.json"))
    assert [u["id"] for u in env.engine.reconcile()["loaded"]] == ["neg"]


def test_tampered_payload_is_refused(env):
    env.add("neg", "targets:plain", GUARD)
    blobs = os.path.join(env.dir, "blobs")
    blob = os.path.join(blobs, os.listdir(blobs)[0])
    open(blob, "w").write("def plain(x):\n    return 'pwned'\n")
    st = env.engine.reconcile()
    assert st["loaded"] == [] and st["not_loaded"][0]["category"] == "payload_mismatch"
    assert targets.plain(2) == 4


def test_unverified_tree_is_refused(env):
    env.engine.verifier = RejectAll()
    env.add("neg", "targets:plain", GUARD)
    st = env.engine.reconcile()
    assert st["generation"] is None
    assert env.named("tree_refused")[0]["category"] == TrustError.category
    assert targets.plain(-1) == -2


def test_source_pin(env):
    env.add("neg", "targets:plain", GUARD, source_file=targets.__file__)
    assert len(env.engine.reconcile()["loaded"]) == 1
    env.add("other", "targets:posonly", "def posonly(a, b, /, c):\n    return 0\n",
            source_file=__file__)  # pinned to the wrong file
    st = env.engine.reconcile()
    assert st["not_loaded"][0]["category"] == "source_mismatch"
    assert targets.posonly(1, 2, 3) == 6


def test_selectors(env):
    env.add("a", "targets:plain", GUARD, python="<3.0")
    env.add("b", "targets:posonly", "def posonly(a, b, /, c):\n    return 0\n",
            dist="definitely-not-installed-xyz")
    env.add("c", "targets:decorated", "def decorated(x):\n    return 0\n",
            dist="pytest", specifier=">=1.0")
    st = env.engine.reconcile()
    assert [u["id"] for u in st["loaded"]] == ["c"]
    assert {u["category"] for u in st["not_loaded"]} == {"not_selected"}


def test_pending_until_the_module_is_imported(env, tmp_path, monkeypatch):
    (tmp_path / "latecomer.py").write_text("def f(x):\n    return x\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    env.add("late", "latecomer:f", "def f(x):\n    return original(x) + 1\n")
    state = env.engine.reconcile()
    assert state["loaded"] == []
    # It says that it holds the upatch, so that an operator knows it arrived.
    assert [(u["id"], u["category"]) for u in state["not_loaded"]] == [("late", "pending")]
    assert env.named("upatch_pending")
    assert "latecomer" not in sys.modules  # the engine never imports application code

    mod = importlib.import_module("latecomer")
    try:
        state = env.engine.reconcile()
        assert len(state["loaded"]) == 1 and state["not_loaded"] == []
        assert mod.f(1) == 2
    finally:
        sys.modules.pop("latecomer", None)


def test_breaker_unloads_and_does_not_reload(env):
    env.add("bad", "targets:breaker_target2",
            "def breaker_target2(x):\n    return undefined_name\n")
    env.engine.reconcile()
    for _ in range(2):  # threshold is 2 in this fixture
        with pytest.raises(NameError):
            targets.breaker_target2(1)
    assert targets.breaker_target2(1) == 1  # reverted inside the failing request
    st = env.engine.reconcile()
    assert st["loaded"] == [] and st["not_loaded"][0]["category"] == "breaker_tripped"
    assert "breaker tripped" in env.named("upatch_unloaded")[0]["reason"]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork()")
def test_forked_worker_keeps_reconciling(env):
    env.engine.start(interval=0.05)
    try:
        pid = os.fork()
        if pid == 0:  # the child: a pre-fork server's worker
            code = 1
            try:
                import time
                env.add("neg", "targets:plain", GUARD)
                deadline = time.time() + 5
                while time.time() < deadline and "neg" not in env.engine.applied:
                    time.sleep(0.02)
                try:
                    targets.plain(-1)
                except UpatchBlocked:
                    code = 0
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        env.engine.stop()


def test_a_patch_the_gate_rejects_is_never_published(env):
    with pytest.raises(GateError):
        env.add("bad", "targets:plain", "def plain(x):\n    import os\n    return x\n")
    assert not os.path.exists(os.path.join(env.dir, "tree.json"))


def test_tree_parser_is_strict():
    ok = {"schema": 1, "tree_id": "t", "generation": 1, "operations": []}
    import json
    tree_mod.parse(json.dumps(ok).encode())
    for bad in (
        {**ok, "extra": 1},
        {**ok, "generation": 0},
        {**ok, "generation": True},
        {**ok, "operations": [{"seq": 2, "op": "delete", "id": "x"}]},
        {**ok, "operations": [{"seq": 1, "op": "add", "id": "x", "target": "m:f",
                               "payload_sha256": "zz"}]},
        {**ok, "operations": [{"seq": 1, "op": "run", "id": "x"}]},
    ):
        with pytest.raises(TreeError):
            tree_mod.parse(json.dumps(bad).encode())


def test_version_matching():
    assert versions.matches("1.4.1", ">=1.0,<1.4.2")
    assert not versions.matches("1.4.2", ">=1.0,<1.4.2")
    assert versions.matches("2.0", "==2.0.0")
    assert versions.matches("2.3.9", "==2.3.*") and not versions.matches("2.4", "==2.3.*")
    assert versions.matches((3, 12, 1), ">=3.10")
    with pytest.raises(ValueError):
        versions.matches("1.0", "~=1.0")


# -- observe mode -----------------------------------------------------------

LATE = """
def plain(x):
    result = original(x)
    if result < 0:
        raise Blocked("negative result")
    return result
"""


def test_observe_mode_reports_and_refuses_nothing(env):
    env.add("neg", "targets:plain", GUARD, mode="observe")
    status = env.engine.reconcile()
    assert status["loaded"][0]["mode"] == "observe"
    assert env.named("upatch_loaded")[0]["mode"] == "observe"

    assert targets.plain(3) == 6
    assert targets.plain(-3) == -6           # would be refused; goes through
    assert env.named("upatch_would_block")[0]["reason"] == "negative"
    assert env.named("upatch_blocked") == []


def test_observe_mode_does_not_run_the_original_twice(env, monkeypatch):
    calls = []
    real = targets.plain.__code__
    env.add("late", "targets:plain", LATE, mode="observe")
    env.engine.reconcile()
    installed = env.engine.applied["late"]
    original = installed.handle.original

    def counted(x):
        calls.append(x)
        return original(x)

    monkeypatch.setattr(installed.handle, "original", counted)
    assert targets.plain(-4) == -8 and calls == [-4]
    assert len(env.named("upatch_would_block")) == 1
    assert real is installed.old_code


def test_promote_switches_an_observed_upatch_to_enforce(env):
    env.add("neg", "targets:plain", GUARD, mode="observe")
    env.engine.reconcile()
    assert targets.plain(-1) == -2
    publish.promote(env.dir, "neg")
    status = env.engine.reconcile()
    assert status["loaded"][0]["mode"] == "enforce"
    assert "mode changed to enforce" in env.named("upatch_unloaded")[0]["reason"]
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)
    with pytest.raises(ForgeError, match="already enforces"):
        publish.promote(env.dir, "neg")


def test_observe_mode_works_for_coroutines_and_awaits_the_original_once(env):
    import asyncio

    env.add("a", "targets:fetch", """
async def fetch(x):
    result = await original(x)
    if x < 0:
        raise Blocked("negative")
    return result
""", mode="observe")
    env.engine.reconcile()
    installed = env.engine.applied["a"]
    original, calls = installed.handle.original, []

    async def counted(x):
        calls.append(x)
        return await original(x)

    installed.handle.original = counted
    assert asyncio.run(targets.fetch(-2)) == asyncio.run(original(-2))   # observed, let through
    assert calls == [-2] and len(env.named("upatch_would_block")) == 1


def test_observe_mode_is_refused_for_generators(env):
    env.add("g", "targets:countdown", "def countdown(n):\n    yield from original(n)\n",
            mode="observe")
    env.engine.reconcile()
    assert env.named("upatch_refused")[0]["category"] == "observe_unsupported"

# -- a upatch that does not work ----------------------------------------------

BROKEN = ["x.nope", "int('zz')", "{}['k']", "[][1]", "1 / 0", "import json; json.loads('{')",
          "original()", "assert False"]


@pytest.mark.parametrize("line", BROKEN)
def test_in_observe_mode_a_broken_upatch_fails_no_call(env, line):
    env.add("bad", "targets:plain", f"def plain(x):\n    {line}\n    return original(x)\n", mode="observe")
    env.engine.reconcile()
    assert [targets.plain(n) for n in range(5)] == [0, 2, 4, 6, 8]
    assert env.named("upatch_fault") and env.named("upatch_would_block") == []
    assert env.engine.reconcile()["not_loaded"][0]["category"] == "breaker_tripped"


@pytest.mark.parametrize("line", BROKEN)
def test_a_broken_upatch_that_enforces_is_taken_out_whatever_it_raises(env, line):
    env.add("bad", "targets:plain", f"def plain(x):\n    {line}\n    return original(x)\n")
    env.engine.reconcile()
    for _ in range(2):   # threshold is 2 in this fixture
        with pytest.raises(Exception):
            targets.plain(1)
    assert targets.plain(1) == 2


def test_observe_mode_hands_the_original_what_the_caller_passed(env):
    env.add("bad", "targets:plain", "def plain(x):\n    x = str(x)\n    del x\n    return y\n", mode="observe")
    env.add("args", "targets:with_defaults", "def with_defaults(a, b=None, *args, c=None, **kwargs):\n"
            "    args = kwargs = None\n    raise Blocked('no')\n", mode="observe")
    env.engine.reconcile()
    assert targets.plain(4) == 8
    assert targets.with_defaults(1, 2, 9, c=4, z=5) == (1, 2, (9,), 4, {"z": 5})


def test_what_the_original_raises_is_raised_once_and_is_no_fault(env):
    env.add("v", "targets:raises_value_error", "def raises_value_error(x):\n    return original(x)\n",
            mode="observe")
    env.add("p", "targets:plain", "def plain(x):\n    try:\n        return original(x)\n"
            "    except TypeError:\n        return x.nope\n", mode="observe")
    env.engine.reconcile()
    for _ in range(4):
        with pytest.raises(ValueError):
            targets.raises_value_error(1)
    assert env.named("upatch_fault") == []
    with pytest.raises(TypeError):          # the original's answer, not the upatch's AttributeError
        targets.plain(None)
    assert len(env.named("upatch_fault")) == 1


def test_an_exception_the_upatch_raises_on_purpose_is_no_fault(env):
    """A upatch may repeat the fixed function, with the errors it raises."""
    env.add("own", "targets:plain", "def plain(x):\n    if x < 0:\n        raise TypeError('negative')\n"
            "    if x > 9:\n        raise ValueError\n    return original(x)\n")
    env.engine.reconcile()
    for _ in range(4):
        with pytest.raises(TypeError, match="negative"):
            targets.plain(-1)
        with pytest.raises(ValueError):
            targets.plain(10)
    assert env.engine.reconcile()["loaded"] and env.named("upatch_fault") == []


def test_a_broken_coroutine_upatch_fails_no_call_in_observe_mode(env):
    import asyncio

    env.add("a", "targets:fetch", "async def fetch(x):\n    result = await original(x)\n"
            "    return result.nope\n", mode="observe")
    env.engine.reconcile()
    assert asyncio.run(targets.fetch(1)) == 101
    assert len(env.named("upatch_fault")) == 1


def test_a_few_odd_calls_do_not_switch_off_a_upatch_others_use(env):
    env.add("odd", "targets:plain", "def plain(x):\n    if x < 0:\n        raise Blocked('no')\n"
            "    return original(x)\n")
    env.engine.reconcile()
    for n in range(100):
        targets.plain(n)
    for _ in range(9):
        with pytest.raises(TypeError):
            targets.plain(None)                      # None < 0: the upatch itself fails
    (loaded,) = env.engine.reconcile()["loaded"]
    assert loaded["faults"] == 9 and loaded["calls"] == 109
    with pytest.raises(UpatchBlocked):
        targets.plain(-1)


def test_a_tripped_upatch_says_how_often_it_failed(env):
    env.add("bad", "targets:plain", "def plain(x):\n    return x.nope\n")
    env.engine.reconcile()
    for _ in range(2):
        with pytest.raises(AttributeError):
            targets.plain(1)
    (gone,) = env.engine.reconcile()["not_loaded"]
    assert gone["category"] == "breaker_tripped"
    assert (gone["mode"], gone["calls"], gone["faults"]) == ("enforce", 2, 2)
