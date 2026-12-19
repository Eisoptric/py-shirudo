"""Runs inside the sandbox: try payloads on the target, before and after
the candidate upatch.

    python -m pyshirudo_op.forge.harness <job.json>

Prints one line, ``PYSHIRUDO_RESULT <json>``, last. The candidate runs in
this same process, so a hostile candidate could forge that line; the gate
and the human review before signing are what stand against that, not
this harness.
"""

import hashlib
import importlib
import importlib.util
import json
import os
import signal
import sys
import time

CALL_TIMEOUT = 2          # seconds per call; catches a patch that hangs on an input
WORKDIR = "/tmp/pyshirudo-case"
MARKER = "PYSHIRUDO_RESULT "


def _digest(value):
    return hashlib.sha256(repr(value).encode("utf-8", "replace")).hexdigest()[:16]


def _outcome(oracle, func, ctx, payload, blocked_type):
    # Was the target function entered at all? An exploit that never passes
    # through it cannot be stopped by a upatch on it.
    reached = []
    if func is not None:
        code = func.__code__

        def watch(frame, event, arg):
            if event == "call" and frame.f_code is code:
                reached.append(True)
                sys.setprofile(None)

        sys.setprofile(watch)
    try:
        outcome = _call(oracle, func, ctx, payload, blocked_type)
    finally:
        sys.setprofile(None)
    if func is not None and "kind" in outcome:
        outcome["reached"] = bool(reached)
    return outcome


def _call(oracle, func, ctx, payload, blocked_type):
    try:
        result = oracle.invoke(func, ctx, payload)
    except blocked_type as error:
        outcome = {"kind": "blocked", "detail": str(error)[:200]}
    except Exception as error:
        refusal = error.__cause__
        if isinstance(refusal, blocked_type):
            # Refused, and the caller sees the exception the upatch chose.
            outcome = {"kind": "blocked", "detail": str(refusal)[:200],
                       "as": type(error).__name__}
        else:
            outcome = {"kind": "raised", "detail": type(error).__name__}
    else:
        outcome = {"kind": "returned", "value": _digest(result)}
        try:
            outcome["exploited"] = bool(oracle.exploited(ctx, payload, result))
        except Exception as error:
            return {"kind": "oracle_error", "detail": f"{type(error).__name__}: {error}"[:200]}
    # An attack that happens to fail is still an attack: refusing it is not
    # a false positive.
    hostile = getattr(oracle, "hostile", None)
    if hostile is not None:
        try:
            if hostile(ctx, payload):
                outcome["hostile"] = True
        except Exception as error:
            return {"kind": "oracle_error", "detail": f"{type(error).__name__}: {error}"[:200]}
    # An exploit can do its damage and then fail, or be refused too late.
    side_effect = getattr(oracle, "side_effect", None)
    if side_effect is not None:
        try:
            if side_effect(ctx, payload):
                outcome["exploited"] = True
        except Exception as error:
            return {"kind": "oracle_error", "detail": f"{type(error).__name__}: {error}"[:200]}
    return outcome


def _try(oracle, func, ctx, payload, blocked_type):
    """One call in a forked child, reduced to a comparable outcome.

    A payload for a code-execution bug runs arbitrary code on the unpatched
    function. In a child, whatever it does to the interpreter dies with it,
    and one payload cannot disturb the next or the harness.
    """
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            os.close(read_end)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)  # the alarm kills a child that hangs
            signal.alarm(CALL_TIMEOUT)
            outcome = _outcome(oracle, func, ctx, payload, blocked_type)
            signal.alarm(0)
            os.write(write_end, json.dumps(outcome).encode())
        except BaseException:
            code = 3
        finally:
            os._exit(code)
    os.close(write_end)
    chunks = []
    while True:
        chunk = os.read(read_end, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_end)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGALRM:
        return {"kind": "timeout"}
    try:
        outcome = json.loads(b"".join(chunks))
        if isinstance(outcome, dict) and isinstance(outcome.get("kind"), str):
            return outcome
    except ValueError:
        pass
    return {"kind": "crashed", "detail": f"wait status {status}"}


def _bench(oracle, func, ctx, payloads, budget=0.25):
    """Median nanoseconds per call over the payloads that return normally."""
    if not payloads:
        return None
    samples = []
    deadline = time.perf_counter() + budget
    while time.perf_counter() < deadline and len(samples) < 200:
        start = time.perf_counter_ns()
        for payload in payloads:
            try:
                oracle.invoke(func, ctx, payload)
            except Exception:
                pass
        samples.append((time.perf_counter_ns() - start) / len(payloads))
    samples.sort()
    return round(samples[len(samples) // 2])


def run(job):
    from pyshirudo_spec.errors import UpatchBlocked, UpatchError
    from pyshirudo.infrastructure import swap
    from pyshirudo.domain.breaker import Breaker
    from pyshirudo.infrastructure.resolve import resolve

    root = job["root"]
    for entry in reversed(job["pythonpath"]):
        sys.path.insert(0, os.path.normpath(os.path.join(root, entry)))
    spec = importlib.util.spec_from_file_location("pyshirudo_case_oracle", job["oracle"])
    oracle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oracle)

    workdir = job.get("workdir", WORKDIR)
    os.makedirs(workdir, exist_ok=True)
    ctx = oracle.setup(workdir)

    try:
        importlib.import_module(job["target"].partition(":")[0])
        func = resolve(job["target"])
    except Exception:
        if not job.get("target_optional"):
            raise
        func = None  # another release may have moved it; the oracle goes through the public API

    def run_all():
        """Every payload of every group, once: {group: [outcome, ...]}."""
        outcomes = {}
        for group, payloads in job["payloads"].items():
            outcomes[group] = [_try(oracle, func, ctx, payload, UpatchBlocked)
                               for payload in payloads]
        return outcomes

    def rows(first, second):
        """Pair each payload with what it did the first and the second time."""
        paired = {}
        for group, payloads in job["payloads"].items():
            paired[group] = []
            for payload, original, patched in zip(payloads, first[group], second[group]):
                paired[group].append({"payload": payload, "original": original,
                                      "patched": patched})
        return paired

    result = {"install_error": None, "groups": {}, "perf": None}
    unpatched = run_all()

    # Ordinary inputs that return normally: what the cost of the upatch is measured on.
    ordinary = job["payloads"].get("benign", [])
    steady = [payload for payload, outcome in zip(ordinary, unpatched.get("benign", []))
              if outcome["kind"] == "returned"]
    time_unpatched = _bench(oracle, func, ctx, steady)

    # A candidate is normally loaded on the function the oracle calls. For a
    # neighbour check it is loaded on another function of the same package,
    # to see whether guarding that one changes calls that pass through it.
    patched_func = func
    if job.get("patch_target"):
        importlib.import_module(job["patch_target"].partition(":")[0])
        patched_func = resolve(job["patch_target"])

    source = job["patch"]
    if source is None:
        # No candidate: a second unpatched run, so that the caller can tell
        # which payloads behave the same way twice.
        result["groups"] = rows(unpatched, run_all())
        return result

    try:
        digest = hashlib.sha256(source.encode()).hexdigest()
        installed = swap.install(job.get("id", "candidate"), digest, source, patched_func,
                                 breaker=Breaker(10 ** 9, 1))
    except UpatchError as error:
        result["install_error"] = {"category": error.category, "detail": str(error)}
        return result
    try:
        with_upatch = run_all()
        time_patched = _bench(oracle, func, ctx, steady)
    finally:
        installed.revert()

    result["groups"] = rows(unpatched, with_upatch)
    if time_unpatched and time_patched:
        overhead = time_patched - time_unpatched
        result["perf"] = {"original_ns": time_unpatched, "patched_ns": time_patched,
                          "overhead_ns": overhead,
                          "overhead_pct": round(100 * overhead / time_unpatched, 1)}
    return result


def probe(job):
    """Can the target be found and patched here? No oracle is involved."""
    import types

    from pyshirudo.infrastructure.resolve import resolve

    root = job["root"]
    for entry in reversed(job["pythonpath"]):
        sys.path.insert(0, os.path.normpath(os.path.join(root, entry)))
    try:
        importlib.import_module(job["target"].partition(":")[0])
        func = resolve(job["target"])
    except Exception as error:
        return {"probe": f"it cannot be found there ({type(error).__name__}: {error})"[:300]}
    if not isinstance(func, types.FunctionType):
        return {"probe": "it is not a Python function there"}
    return {"probe": None}


def main(argv):
    with open(argv[1], encoding="utf-8") as file:
        job = json.load(file)
    try:
        result = probe(job) if job.get("probe") else run(job)
    except BaseException as error:  # a broken case or oracle: report it, do not guess
        result = {"harness_error": f"{type(error).__name__}: {error}"[:500]}
    sys.stdout.flush()
    print("\n" + MARKER + json.dumps(result), flush=True)


if __name__ == "__main__":
    main(sys.argv)
