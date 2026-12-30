"""What the blue side is told when its candidate fails.

One rule: the blue side gets the description of the vulnerability, never the
test. A failure on something it was shown is named. A failure on anything
it was not shown is reduced to a kind, a count and a few words about the
kinds of input involved, never the payloads. A candidate then has to
address the cause; it cannot be fitted to the test set.
"""

from depend_shirudo_op.domain.judging import HANG, NEIGHBOUR_GROUP, REGRESSION, STILL_EXPLOITABLE
from depend_shirudo_op.domain.judging import UNLIKE_THE_FIX
from depend_shirudo_op.domain.outcome import payload_key

# Groups whose payloads the blue side was shown, and what to call them.
SHOWN = {"exploits": "known exploit", "benign": "public ordinary input"}
WITHHELD = {
    "bypass": "exploit input(s) found by the red side",
    "false_positive": "ordinary input(s) found by the red side",
    "benign_held": "held-out ordinary input(s)",
    NEIGHBOUR_GROUP: "ordinary call(s) of other functions of this package, which run through "
                     "the function you are guarding,",
}
EFFECT = {
    STILL_EXPLOITABLE: "still exploit the target with the upatch loaded",
    REGRESSION: "behave differently with the upatch loaded (refused, or a changed result)",
    HANG: "do not finish, or crash, with the upatch loaded",
    UNLIKE_THE_FIX: "are refused, but the application does not see the exception it sees with "
                    "the fixed release, which is the one it handles",
}
# The phrases above are no secret, whatever an input happens to contain.
FIXED_WORDS = (*SHOWN.values(), *WITHHELD.values(), *EFFECT.values())
# How a withheld failure is named to the blue side.
FINDING_NAME = {(STILL_EXPLOITABLE, "bypass"): "bypass",
                (REGRESSION, "false_positive"): "false_positive"}


def for_blue(failures, hints=None, failed_before=()):
    """The feedback the blue side may read.

    ``hints`` maps a payload's key to a few words about it (see ``safe_hint``).
    ``failed_before`` holds the keys of the payloads the previous candidate
    failed, so that the blue side learns when a change did not help.
    """
    hints = hints or {}
    feedback = []
    withheld = {}
    advice = {}
    for failure in failures:
        group = failure.get("group")
        if group is None:
            feedback.append(failure)      # the gate or the install: mechanical, nothing to leak
        elif group in SHOWN:
            feedback.append({"kind": failure["kind"], "payload": failure["payload"],
                             "detail": f"{SHOWN[group]} #{failure['index']}: {failure['detail']}"})
        else:
            keys = withheld.setdefault((failure["kind"], group), [])
            keys.append(payload_key(failure["payload"]))
            if failure.get("advice"):       # names of exceptions, nothing of the input
                advice.setdefault((failure["kind"], group), set()).add(failure["advice"])

    for (kind, group), keys in withheld.items():
        detail = f"{len(keys)} {WITHHELD.get(group, 'withheld input(s)')} {EFFECT[kind]}."
        for words in sorted(advice.get((kind, group), ())):
            detail += f" {words[0].upper()}{words[1:]}."
        repeated = sum(1 for key in keys if key in failed_before)
        if repeated:
            detail += (f" {repeated} of them failed your previous candidate in the same way: "
                       "that change did not address them.")
        kinds = sorted({hints[key] for key in keys if hints.get(key)})
        if kinds:
            detail += " Kinds of input involved: " + "; ".join(kinds) + "."
        detail += " The inputs themselves are withheld on purpose."
        feedback.append({"kind": FINDING_NAME.get((kind, group), kind), "payload": None,
                         "detail": detail})
    return feedback


def history_for_blue(history, hints=None):
    """Earlier candidates of a run (``ledger.Ledger.history``), one line each,
    told by the same rule as ``for_blue``."""
    lines = []
    for number, entry in enumerate(history, 1):
        if entry.get("refused"):
            lines.append(f"candidate {number}: not run. {entry['refused']}")
            continue
        if entry.get("by_red"):
            said = "passed every check known then; the red side then broke it"
        elif entry["best"]:
            said = f"better than all before it, with {len(entry['failures'])} check(s) failed"
        else:
            said = f"mended {entry['mended']} check(s) and broke {len(entry['broke'])}, not kept"
        about = entry["failures"] if entry["best"] else entry["broke"]
        kinds = sorted({_named(failure, hints or {}) for failure in about})
        lines.append(f"candidate {number}: {said}" + (": " + "; ".join(kinds) if kinds else ""))
    return lines


def _named(failure, hints):
    """A few words on one failure."""
    group = failure.get("group")
    if group in SHOWN:
        words = f"{SHOWN[group]} #{failure['index']}"
    else:
        words = hints.get(payload_key(failure["payload"])) or WITHHELD[group].rstrip(",")
    return f"{failure['kind'].replace('_', ' ')} ({words})"


def safe_hint(payload, words):
    """The red side's few words about a payload, or None if they give the
    payload away by quoting part of it."""
    words = " ".join(str(words or "").split())[:120]
    if not words:
        return None
    for part in strings_in(payload):
        if len(part) >= 4 and part in words:
            return None
    return words


def strings_in(value):
    """Every string inside a payload, keys included."""
    if isinstance(value, str):
        return [value]
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            found += strings_in(key) + strings_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            found += strings_in(item)
    return found
