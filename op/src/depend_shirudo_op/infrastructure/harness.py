"""Runs inside the sandbox: try payloads on the target, before and after
the candidate upatch.

    python -m depend_shirudo_op.infrastructure.harness <job.json>

Prints one line, ``DEPEND_SHIRUDO_RESULT <json>``, last. The candidate runs in
this same process, so a hostile candidate could forge that line; the gate
and the human review before signing are what stand against that, not
this harness.
"""

import faulthandler
import hashlib
import importlib
import importlib.util
import json
import os
import re
import select
import signal
import sys
import time

CALL_TIMEOUT = 2          # seconds per call; catches a patch that hangs on an input
WORKDIR = "/tmp/depend-shirudo-case"
MARKER = "DEPEND_SHIRUDO_RESULT "
ENTERED = b"\n"            # what a child writes first, when the target function is entered
CRASH_REPLAYS = 3         # how often a call that crashed is made again, to see it crash once more
LOOKS = 8                 # how often a call that takes long is looked at: where is it now?


def _digest(value):
    return hashlib.sha256(repr(value).encode("utf-8", "replace")).hexdigest()[:16]


def _outcome(oracle, func, ctx, payload, blocked_type, on_entry):
    # Was the target function entered at all? An exploit that never passes
    # through it cannot be stopped by a upatch on it. ``on_entry`` is told at
    # once, because a call that hangs or crashes gets no second chance to say.
    reached = []
    if func is not None:
        code = func.__code__

        def watch(frame, event, arg):
            if event == "call" and frame.f_code is code:
                sys.setprofile(None)
                reached.append(True)
                on_entry()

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


def _hung_elsewhere(looks, code):
    """Was a call that ran out of time held up outside the target?

    ``looks`` is the stack of the call, written at regular times (``_watch``).
    Only the second half counts: a fixed release that "comes back in good
    time" has finished by then, so this is the time it did not need. A look
    whose stack was cut short may have the target further down, and no look
    at all says nothing: neither is held against the input."""
    late = [look for number, look in enumerate(looks.split("Stack (")[1:], 1)
            if number >= LOOKS / 2]
    names = {code.co_name, getattr(code, "co_qualname", code.co_name)}

    def in_the_target(look):
        frames = re.findall(r'^  File "(.*)", line \S+ in (.+)$', look, re.MULTILINE)
        return "\n  ..." in look or any(
            file == code.co_filename and name.strip() in names for file, name in frames)

    return bool(late) and sum(map(in_the_target, late)) < len(late) / 2


def _try(oracle, func, ctx, payload, blocked_type):
    """One call in a forked child, reduced to a comparable outcome.

    A payload for a code-execution bug runs arbitrary code on the unpatched
    function. In a child, whatever it does to the interpreter dies with it,
    and one payload cannot disturb the next or the harness.
    """
    read_end, write_end = os.pipe()
    looks_read, looks_write = os.pipe()
    # Until the child is ready to be looked at, a look must not end it.
    signal.signal(signal.SIGUSR1, signal.SIG_IGN)
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            os.close(read_end)
            os.close(looks_read)
            # A handler in C, so it also works while C code holds the call. In the thread
            # it looks at: ``dump_traceback_later`` reads the stack from another one while
            # it changes, and that crashed one long call in five.
            faulthandler.register(signal.SIGUSR1, file=looks_write, all_threads=False)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)  # the alarm kills a child that hangs
            signal.alarm(CALL_TIMEOUT)
            started = time.monotonic()
            outcome = _outcome(oracle, func, ctx, payload, blocked_type,
                               lambda: os.write(write_end, ENTERED))
            if time.monotonic() - started > CALL_TIMEOUT / 2:
                outcome["slow"] = True
            signal.alarm(0)
            os.write(write_end, json.dumps(outcome).encode())
        except BaseException:
            code = 3
        finally:
            os._exit(code)
    os.close(write_end)
    os.close(looks_write)
    said = _watch(pid, read_end)
    looks = _read_all(looks_read).decode("utf-8", "replace")
    _, status = os.waitpid(pid, 0)
    hung = os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGALRM
    if not hung:
        try:
            outcome = json.loads(said)      # the mark of entry is white space to JSON
            if isinstance(outcome, dict) and isinstance(outcome.get("kind"), str):
                return outcome
        except ValueError:
            pass
    outcome = {"kind": "timeout"} if hung else {"kind": "crashed", "detail": f"wait status {status}"}
    if func is not None:
        outcome["reached"] = said.startswith(ENTERED)
        if hung and outcome["reached"] and _hung_elsewhere(looks, func.__code__):
            outcome["elsewhere"] = True
    return outcome


def _try_until_sure(oracle, func, ctx, payload, blocked_type):
    """``_try``, but a crash counts only if it happens again.

    A process can die for a reason that is not the input. A call that crashed
    is made again, at most ``CRASH_REPLAYS`` times. The first crash among
    those settles it. If none crashes, what the last one did is reported, with
    the crash on record as ``crashed_once``: it may still have been real."""
    first = _try(oracle, func, ctx, payload, blocked_type)
    if first["kind"] != "crashed":
        return first
    for _ in range(CRASH_REPLAYS):
        again = _try(oracle, func, ctx, payload, blocked_type)
        if again["kind"] == "crashed":
            return first
    return dict(again, crashed_once=first["detail"])


def _watch(pid, descriptor):
    """What the child says until it ends. It is asked for its stack at regular times."""
    said, due = b"", time.monotonic() + CALL_TIMEOUT / LOOKS
    while True:
        ready, _, _ = select.select([descriptor], [], [], max(0, due - time.monotonic()))
        if ready:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                return said
            said += chunk
        if time.monotonic() >= due:
            os.kill(pid, signal.SIGUSR1)    # not reaped yet, so the number is still its own
            due += CALL_TIMEOUT / LOOKS


def _read_all(descriptor):
    chunks = []
    while True:
        chunk = os.read(descriptor, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(descriptor)
    return b"".join(chunks)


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
    from depend_shirudo_spec.errors import UpatchBlocked, UpatchError
    from depend_shirudo.infrastructure import swap
    from depend_shirudo.domain.breaker import Breaker
    from depend_shirudo.infrastructure.resolve import resolve

    root = job["root"]
    for entry in reversed(job["pythonpath"]):
        sys.path.insert(0, os.path.normpath(os.path.join(root, entry)))
    spec = importlib.util.spec_from_file_location("depend_shirudo_case_oracle", job["oracle"])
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

    if job.get("compare"):
        # Not whether the upatch holds, but whether the function still does the
        # same: every call of it is tried with and without (``compare.py``).
        from depend_shirudo_op.infrastructure import compare

        source = job["patch"]
        digest = hashlib.sha256(source.encode()).hexdigest()

        def install():
            swap.install("candidate", digest, source, func, breaker=Breaker(10 ** 9, 1))

        payloads = [one for group in job["payloads"].values() for one in group]
        return {"comparison": compare.run(oracle, func, ctx, payloads, install, UpatchBlocked)}

    def run_all(known=None):
        """Every payload of every group, once: {group: [outcome, ...]}.
        ``known`` holds, in the same shape, outcomes that need no run."""
        outcomes = {}
        for group, payloads in job["payloads"].items():
            given = (known or {}).get(group) or [None] * len(payloads)
            outcomes[group] = [
                outcome or _try_until_sure(oracle, func, ctx, payload, UpatchBlocked)
                for payload, outcome in zip(payloads, given, strict=True)]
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
    unpatched = run_all(job.get("originals"))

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

    from depend_shirudo.infrastructure.resolve import resolve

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
