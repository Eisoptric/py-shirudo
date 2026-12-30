"""Small projections of facts already visible to the candidate author."""

from dataclasses import dataclass, field
from hashlib import sha256
from math import isfinite

from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.outcome import payload_key


def check_status(results):
    """Missing, empty and observed data are different. None implies approval."""
    status = {}
    for name, field in ((toolbox.CHECK_PATCH, "accepted"), (toolbox.RUN_INPUTS, "observations"),
                        (toolbox.COMPARE_CALLS, "calls"), (toolbox.HISTORY, "candidates")):
        if name not in results:
            status[name] = "missing"
        elif name == toolbox.CHECK_PATCH:
            status[name] = "available"  # Rejection is still a completed check.
        else:
            value = results[name][field]
            if name == toolbox.COMPARE_CALLS:
                value = sum(value.values())
            status[name] = "available" if value else "empty"
    return status


def outcome_changes(observations):
    """These categories say nothing about equality of returned values."""
    groups = {"same_category": [], "changed_category": [], "inconclusive": []}
    completed = {"returned", "raised", "refused"}
    for row in observations:
        before, after = row["without"], row["with"]
        if before not in completed or after not in completed:
            group = "inconclusive"
        else:
            group = "same_category" if before == after else "changed_category"
        groups[group].append(row["input"])
    return groups


def comparison_summary(counts):
    """A not_reached record is per example, never an observed call."""
    return {
        "conclusive_calls": sum(counts.get(k, 0) for k in ("same", "different", "refused")),
        "changed_or_refused_calls": sum(counts.get(k, 0) for k in ("different", "refused")),
        "inconclusive_calls": sum(counts.get(k, 0) for k in ("unsafe", "unsteady", "unfinished")),
        "unreached_examples": counts.get("not_reached", 0),
    }


@dataclass
class _Previous:
    first_round: int
    last_round: int
    submissions: int = 0
    inputs: set[bytes] = field(default_factory=set)


def _key(text):
    return sha256(text.encode("utf-8")).digest()


def _json_value(value):
    # Don't let e.g. integer keys become strings and match an unrelated example.
    if type(value) is dict:
        return all(type(key) is str and _json_value(item) for key, item in value.items())
    if type(value) is list:
        return all(map(_json_value, value))
    return (value is None or type(value) in (bool, int, str)
            or (type(value) is float and isfinite(value)))


class Submissions:
    """One case, one run. Remember proposals only, never decisions or raw data."""

    def __init__(self):
        self._candidates = {}
        self._inputs = set()
        self.last_round = 0
        self.count = 0

    def describe(self, number, limit, source, own_inputs):
        candidate = _key(source)
        prior = self._candidates.get(candidate)
        facts = {
            "round_progress": {"round": number, "remaining_rounds": limit - number,
                               "prior_submissions": self.count,
                               "prior_distinct_candidates": len(self._candidates)},
            "candidate_reuse": {"prior_submissions": prior.submissions if prior else 0,
                                "first_round": prior.first_round if prior else None,
                                "last_round": prior.last_round if prior else None},
        }
        batch = set()
        if own_inputs is not None:
            groups = {"new": [], "same_candidate": [], "other_candidate": [], "within_batch": []}
            for index, item in enumerate(own_inputs, 1):
                if not _json_value(item):
                    raise ValueError("invalid JSON example")
                key = _key(payload_key(item))
                if key in batch:
                    group = "within_batch"
                elif prior and key in prior.inputs:
                    group = "same_candidate"
                elif key in self._inputs:
                    group = "other_candidate"
                else:
                    group = "new"
                groups[group].append(index)
                batch.add(key)
            facts["input_reuse"] = groups
        return facts, candidate, batch

    def remember(self, number, candidate, batch):
        previous = self._candidates.setdefault(candidate, _Previous(number, number))
        previous.last_round = number
        previous.submissions += 1
        previous.inputs.update(batch)
        self._inputs.update(batch)
        self.last_round = number
        self.count += 1
