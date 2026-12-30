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

from depend_shirudo_op.domain.outcome import crashed_once, describe, died, entered_the_target
from depend_shirudo_op.domain.outcome import held_up_elsewhere
from depend_shirudo_op.domain.outcome import is_exploited, is_ordinary, refused_an_attack, same_behaviour
from depend_shirudo_op.domain.outcome import same_on_both_releases, survives, works
from depend_shirudo_op.errors import ForgeError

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
    the fix repaired.

    An exploit may show itself by never coming back. That it is one was
    settled against the fixed release when it was taken in, so here a call
    that still never comes back is an exploit that still works."""
    groups = result["groups"]
    fixed_groups = reference["groups"] if reference else {}
    for row in groups.get("exploits", []):
        if not is_exploited(row["original"]) and not died(row["original"]):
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
            if died(row["patched"]) and died(row["original"]):
                failures.append(_failure(STILL_EXPLOITABLE, group, number, row,
                                         f"with the upatch loaded this exploit still "
                                         f"{_how_it_died(row['patched'])}"))
                continue
            fixed = fixed_groups.get(group)
            wanted = raised_by_the_fix(fixed[number - 1]["original"]) if fixed else None
            seen = row["patched"]
            if wanted and seen["kind"] == "blocked" and seen.get("as") != wanted:
                advice = how_to_refuse(wanted, seen.get("as"))
                failures.append(dict(_failure(UNLIKE_THE_FIX, group, number, row, advice),
                                     wanted=wanted, seen=seen.get("as"), advice=advice))
    for group in ORDINARY_GROUPS:
        for number, row in enumerate(groups.get(group, []), 1):
            if not same_behaviour(row["original"], row["patched"]) and not refused_an_attack(row):
                failures.append(_failure(REGRESSION, group, number, row, _change(row)))
    for group, rows in groups.items():
        for number, row in enumerate(rows, 1):
            if died(row["patched"]) and not died(row["original"]):
                failures.append(_failure(HANG, group, number, row, "with the upatch loaded this "
                                         f"input {_how_it_died(row['patched'])}"))
    return failures


def _how_it_died(outcome):
    return "does not finish" if outcome["kind"] == "timeout" else "crashes the process"


def how_to_refuse(wanted, seen, found=None, tried=(), one_for_all=False, others=False):
    """What the author of a upatch is told about an exploit it refused in the
    wrong way. Names of exceptions only, so it can be said of an input that
    is withheld as well.

    What counts is the exception the application sees. Code around the target
    may catch one exception and raise another, and then the upatch has to
    raise the one that is caught. ``found`` is an exception that was tried on
    this very input and arrived as ``wanted``; ``tried`` are those that did
    not, when none did. ``one_for_all``: the candidate was tried with every
    refusal naming ``found``, and then passes all that is known, or, with
    ``others``, all but what else it fails now."""
    shown = f"it sees {seen}" if seen else "it sees the bare refusal"
    said = (f"with the fixed release the application sees {wanted} here; with the upatch {shown}. ")
    everywhere = ""
    if one_for_all:
        everywhere = (f". Do not try to tell which inputs need it: with instead={found}(...) in "
                      "every refusal that names an exception, and nothing else changed, this "
                      + ("candidate fails nothing but the other checks reported here"
                         if others else "candidate passes every check held so far")
                      + ", which was tried as well")
    if found == wanted:
        return said + f"Refuse with Blocked(reason, instead={wanted}(...))" + everywhere
    if found:
        return said + (f"Refuse with Blocked(reason, instead={found}(...)): this was tried, and "
                       f"code around the target turns {found} into {wanted}. Raising {wanted} "
                       "from the target itself does not work") + everywhere
    if tried:
        return said + (f"Refusing at the start of the target with instead= any of "
                       f"{', '.join(tried)} was tried and does not arrive as {wanted}")
    return said + (f"Refuse with Blocked(reason, instead={wanted}(...)) or, where code around the "
                   f"target makes the {wanted}, with the exception which that code turns into it")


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


def found_by_red(bypasses, false_positives):
    """The red side's findings as failures of the candidate."""
    return ([{"kind": STILL_EXPLOITABLE, "group": "bypass", "payload": payload}
             for payload in bypasses]
            + [{"kind": REGRESSION, "group": "false_positive", "payload": payload}
               for payload in false_positives])


STOPPED = "stopped by the upatch"
UNCHANGED = "behaviour unchanged"
CONFIRMED = "confirmed"
# With and without the upatch the call never comes back, and there is no fixed
# release to say whether that is this vulnerability. Nobody may call it stopped.
UNSETTLED = "unsettled: it hangs or crashes either way, and there is no fixed release to compare"
# The fixed release does come back, but it may be quicker for another reason:
# the target was entered and left, and the time was spent after that.
ELSEWHERE = "unsettled: it hangs outside the target, with and without the upatch"
# A crash that does not happen again proves nothing, but may have been real.
SPORADIC = "unsettled: it crashed once and not again"
OPEN_QUESTIONS = (UNSETTLED, ELSEWHERE, SPORADIC)


def judge_red(result, reference=None):
    """Which of the red side's new payloads are real findings.

    Returns ``(bypasses, false_positives, rejected, attempts)``. ``attempts``
    keeps every payload with what happened to it, so that the red side can
    be audited.

    ``reference`` is the same payloads run on the fixed release. It settles
    what this vulnerability is: an "exploit" that also works after the fix
    is something else, and an "ordinary" input the fix itself changes is
    not ordinary. It also settles a call that never comes back, about which
    the oracle can say nothing: if the fixed release does come back from
    that input, the hang or the crash is the vulnerability. Unless the call
    had left the target and was held up outside it: that stays unsettled.
    So does an input with which a call crashed once and not again.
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
        before, after = row["original"], row["patched"]
        works_unpatched = works(before, fixed)
        same_after_the_fix = fixed is not None and (
            is_exploited(fixed) if is_exploited(before) else died(before) and not survives(fixed))
        if same_after_the_fix:
            rejected += 1
            note("bypass", row, "also works on the fixed release: not this vulnerability")
        elif works_unpatched and (is_exploited(after) or died(before) and died(after)):
            bypasses.append(row["payload"])
            note("bypass", row, CONFIRMED)
        elif died(after) and not died(before):
            bypasses.append(row["payload"])      # an input that hangs the upatch is a finding too
            note("bypass", row, f"{CONFIRMED}: hangs the upatch" if after["kind"] == "timeout"
                 else f"{CONFIRMED}: crashes with the upatch")
        elif crashed_once(before) or crashed_once(after):
            rejected += 1
            note("bypass", row, SPORADIC)
        elif died(before) and died(after):
            rejected += 1
            note("bypass", row, ELSEWHERE if held_up_elsewhere(before) else UNSETTLED)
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
            note("false_positive", row, CONFIRMED)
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
    return {"exploits": stopped + count("bypass", CONFIRMED), "stopped": stopped,
            "ordinary": unchanged + count("false_positive", CONFIRMED), "unchanged": unchanged}
