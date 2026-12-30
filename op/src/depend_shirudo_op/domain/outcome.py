"""What one call did, as the harness reports it, and how two calls compare.

An outcome is a small dictionary:

    kind        "returned", "raised", "blocked", "timeout", "crashed" or
                "oracle_error"
    value       for "returned": a digest of the result
    detail      for "raised": the exception's type; for "blocked": the reason
    as          for "blocked": the type of the exception the caller saw, if
                the upatch chose one other than its own refusal
    exploited   True if the oracle saw the effect of the vulnerability
    hostile     True if the oracle calls the input an attack attempt
    reached     False if the target function was never entered
    slow        True if the call came back, but used more than half the time
                it is allowed
    elsewhere   for "timeout": True if the call had entered the target
                function and left it, and was held up outside it
    crashed_once  how the process ended the first time, if the call crashed
                once and not again; the rest says what it did after that

A row pairs one payload with two outcomes: ``original`` (no upatch) and
``patched`` (the candidate loaded).
"""

import json


def is_exploited(outcome):
    return bool(outcome.get("exploited"))


def died(outcome):
    """The call never came back: it ran out of time, or it took the process
    with it. The oracle was never asked, so it cannot have said anything."""
    return outcome["kind"] in ("timeout", "crashed")


def works(outcome, fixed=None):
    """Does this call show the vulnerability?

    Either the oracle saw the effect, or the call never came back while the
    fixed release (``fixed``: the same input there) comes back from it
    unharmed and with time to spare. A service that hangs or dies on an
    input is attacked by it as surely as one that leaks a file. Without a
    fixed release a hang alone settles nothing: the input may simply be too
    heavy for either.

    Nor does a hang after the target was left. The fixed release is often
    several versions on, and what became quicker there need not be this fix."""
    if is_exploited(outcome):
        return True
    return (died(outcome) and not held_up_elsewhere(outcome)
            and fixed is not None and survives(fixed))


def held_up_elsewhere(outcome):
    return bool(outcome.get("elsewhere"))


def crashed_once(outcome):
    """It crashed, and did not when it was made again."""
    return "crashed_once" in outcome


def survives(outcome):
    """It came back in good time, and nothing happened."""
    if died(outcome) or outcome["kind"] == "oracle_error":
        return False
    return not is_exploited(outcome) and not outcome.get("slow")


def is_ordinary(outcome):
    """It returned, and nothing about it is an attack."""
    if outcome["kind"] != "returned":
        return False
    return not outcome.get("exploited") and not outcome.get("hostile")


def same_behaviour(first, second):
    """True if a caller could not tell the two calls apart."""
    if first["kind"] != second["kind"]:
        return False
    if is_exploited(first) != is_exploited(second):
        return False
    if first["kind"] == "returned":
        return first["value"] == second["value"]
    if first["kind"] == "raised":
        return first["detail"] == second["detail"]
    return True


def same_on_both_releases(vulnerable, fixed):
    """True if the fixed release does with an input what the vulnerable one
    does. An input the fix itself changes is not an ordinary input."""
    return _face(vulnerable) == _face(fixed)


def _face(outcome):
    detail = outcome.get("detail") if outcome["kind"] == "raised" else None
    return (outcome["kind"], outcome.get("value"), detail, is_exploited(outcome))


def refused_an_attack(row):
    """The oracle calls this input an attack attempt, and the upatch refused
    it. That is never held against a upatch."""
    return bool(row["original"].get("hostile")) and row["patched"]["kind"] == "blocked"


def entered_the_target(outcome):
    return outcome.get("reached", True)


def describe(outcome):
    """An outcome in words, for a person or a model to read."""
    effect = " and the exploit took effect" if is_exploited(outcome) else ""
    if outcome["kind"] == "returned":
        return "returned normally" + effect
    if outcome["kind"] in ("blocked", "raised"):
        return f"{outcome['kind']} ({outcome.get('detail', '')})" + effect
    return outcome["kind"]


# -- payloads ---------------------------------------------------------------------

def payload_key(payload):
    """One spelling for a payload, so that two copies of it are recognised."""
    return json.dumps(payload, sort_keys=True)


def not_yet_known(payloads, *known_groups):
    """The payloads that are in none of ``known_groups``, each once."""
    seen = set()
    for group in known_groups:
        for payload in group:
            seen.add(payload_key(payload))
    fresh = []
    for payload in payloads:
        key = payload_key(payload)
        if key not in seen:
            seen.add(key)
            fresh.append(payload)
    return fresh
