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

A row pairs one payload with two outcomes: ``original`` (no upatch) and
``patched`` (the candidate loaded).
"""

import json


def is_exploited(outcome):
    return bool(outcome.get("exploited"))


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
