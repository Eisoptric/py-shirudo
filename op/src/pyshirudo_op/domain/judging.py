"""The rules that decide whether a candidate upatch holds.

Three judgements, each on what the harness measured:

    judge_known       the payloads the forge already holds: no exploit may
                      still work, no ordinary input may change, nothing may
                      hang, and an exploit is refused the way the fix refuses it
    judge_red         the red side's new payloads: which are real findings
    judge_neighbours  ordinary calls of OTHER functions of the same package:
                      a upatch on a shared inner function must not change them

The last one exists because upatches are loaded together. A upatch is
written for one function and tested through that function's own inputs, but
other code calls the function too. A guard on ``ImageFile.load`` that is
right for its own advisory can still refuse an image that the PNG reader
loads perfectly well.
"""

from pyshirudo_op.domain.outcome import describe, entered_the_target, is_exploited, is_ordinary
from pyshirudo_op.domain.outcome import refused_an_attack, same_behaviour, same_on_both_releases
from pyshirudo_op.errors import ForgeError

# What went wrong with a payload.
STILL_EXPLOITABLE = "still_exploitable"
REGRESSION = "regression"
HANG = "hang"
UNLIKE_THE_FIX = "unlike_the_fix"

EXPLOIT_GROUPS = ("exploits", "bypass")
ORDINARY_GROUPS = ("benign", "benign_held", "false_positive")
NEIGHBOUR_GROUP = "neighbour"


def _failure(kind, group, number, row, detail):
    return {"kind": kind, "group": group, "index": number, "payload": row["payload"],
            "detail": detail, "reached": entered_the_target(row["patched"])}


def _change(row):
    return f"before: {describe(row['original'])}; with the upatch: {describe(row['patched'])}"


def judge_known(result, reference=None):
    """The failures of a candidate on the payloads the forge already holds.

    ``reference`` is the exploits run on the fixed release. Where that
    release answers an exploit with an exception, callers were written to
    handle that exception; a upatch that refuses with anything else leaves
    them with an error nobody catches, which for a crash is the very thing
    the fix repaired."""
    groups = result["groups"]
    fixed_groups = reference["groups"] if reference else {}
    for row in groups.get("exploits", []):
        if not is_exploited(row["original"]):
            raise ForgeError(
                f"known exploit {row['payload']!r} does not exploit the unpatched target "
                f"({describe(row['original'])}); fix the case", "case_broken")

    failures = []
    for group in EXPLOIT_GROUPS:
        for number, row in enumerate(groups.get(group, []), 1):
            if is_exploited(row["patched"]):
                failures.append(_failure(STILL_EXPLOITABLE, group, number, row,
                                         "the exploit still works with the upatch loaded"))
                continue
            fixed = fixed_groups.get(group)
            wanted = raised_by_the_fix(fixed[number - 1]["original"]) if fixed else None
            seen = row["patched"]
            if wanted and seen["kind"] == "blocked" and seen.get("as") != wanted:
                shown = seen.get("as") or "its own refusal"
                failures.append(_failure(
                    UNLIKE_THE_FIX, group, number, row,
                    f"the fixed release raises {wanted} for this input; with the upatch the "
                    f"caller sees {shown}. Refuse it with Blocked(reason, instead={wanted}(...))"))
    for group in ORDINARY_GROUPS:
        for number, row in enumerate(groups.get(group, []), 1):
            if not same_behaviour(row["original"], row["patched"]) and not refused_an_attack(row):
                failures.append(_failure(REGRESSION, group, number, row, _change(row)))
    for group, rows in groups.items():
        for number, row in enumerate(rows, 1):
            now = row["patched"]["kind"]
            if now in ("timeout", "crashed") and row["original"]["kind"] != now:
                what = "did not finish" if now == "timeout" else "crashed the process"
                failures.append(_failure(HANG, group, number, row,
                                         f"with the upatch loaded this input {what}"))
    return failures


def raised_by_the_fix(fixed):
    """The exception type the fixed release answers an exploit with, or None
    if it does something else with it."""
    if fixed["kind"] == "raised" and not is_exploited(fixed):
        return fixed.get("detail") or None
    return None


def judge_neighbours(rows):
    """The failures of a candidate on ordinary calls of a neighbouring
    function. ``rows`` are the neighbour's ordinary inputs, run through the
    neighbour's own oracle with the candidate loaded on ITS target."""
    failures = []
    for number, row in enumerate(rows, 1):
        if not is_ordinary(row["original"]):
            continue      # not ordinary here to begin with: nothing to protect
        if same_behaviour(row["original"], row["patched"]):
            continue
        failures.append(_failure(REGRESSION, NEIGHBOUR_GROUP, number, row, _change(row)))
    return failures


STOPPED = "stopped by the upatch"
UNCHANGED = "behaviour unchanged"


def judge_red(result, reference=None):
    """Which of the red side's new payloads are real findings.

    Returns ``(bypasses, false_positives, rejected, attempts)``. ``attempts``
    keeps every payload with what happened to it, so that the red side can
    be audited.

    ``reference`` is the same payloads run on the fixed release. It settles
    what this vulnerability is: an "exploit" that also works after the fix
    is something else, and an "ordinary" input the fix itself changes is
    not ordinary.
    """
    groups = result["groups"]
    fixed_groups = reference["groups"] if reference else {}
    bypasses = []
    false_positives = []
    rejected = 0
    attempts = []

    def note(claim, row, verdict):
        attempts.append({"claim": claim, "payload": row["payload"], "verdict": verdict,
                         "original": describe(row["original"]),
                         "patched": describe(row["patched"]),
                         "reached": entered_the_target(row["patched"])})

    def on_fixed_release(group, index):
        rows = fixed_groups.get(group)
        return rows[index]["original"] if rows else None

    for index, row in enumerate(groups.get("red_bypass", [])):
        fixed = on_fixed_release("red_bypass", index)
        works_unpatched = is_exploited(row["original"])
        if works_unpatched and fixed is not None and is_exploited(fixed):
            rejected += 1
            note("bypass", row, "also works on the fixed release: not this vulnerability")
        elif works_unpatched and is_exploited(row["patched"]):
            bypasses.append(row["payload"])
            note("bypass", row, "confirmed")
        elif row["patched"]["kind"] == "timeout" and row["original"]["kind"] != "timeout":
            bypasses.append(row["payload"])      # an input that hangs the upatch is a finding too
            note("bypass", row, "confirmed: hangs the upatch")
        else:
            rejected += 1
            note("bypass", row, STOPPED if works_unpatched
                 else "not an exploit even without the upatch")

    for index, row in enumerate(groups.get("red_fp", [])):
        fixed = on_fixed_release("red_fp", index)
        ordinary = is_ordinary(row["original"])
        if ordinary and fixed is not None and not same_on_both_releases(row["original"], fixed):
            rejected += 1
            note("false_positive", row, "the fixed release changes it too: not ordinary input")
        elif ordinary and not same_behaviour(row["original"], row["patched"]):
            false_positives.append(row["payload"])
            note("false_positive", row, "confirmed")
        else:
            rejected += 1
            note("false_positive", row, UNCHANGED if ordinary
                 else "not ordinary input without the upatch")
    return bypasses, false_positives, rejected, attempts


def exam_score(attempts):
    """What a candidate scored on inputs it was never tuned against, from
    the attempts ``judge_red`` kept. Only what the harness settled counts:
    an "exploit" that does nothing without the upatch is not a question.

        exploits   exploits that work on the unpatched target
        stopped    how many of them the candidate stopped
        ordinary   ordinary inputs, the same on two unpatched runs
        unchanged  how many of them the candidate left as they were
    """
    def count(claim, *verdicts):
        return sum(1 for attempt in attempts if attempt["claim"] == claim
                   and attempt["verdict"].startswith(verdicts))

    stopped = count("bypass", STOPPED)
    unchanged = count("false_positive", UNCHANGED)
    return {"exploits": stopped + count("bypass", "confirmed"), "stopped": stopped,
            "ordinary": unchanged + count("false_positive", "confirmed"), "unchanged": unchanged}
