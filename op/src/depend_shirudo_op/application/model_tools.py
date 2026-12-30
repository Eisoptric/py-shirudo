"""Read-only, provider-independent view of one candidate's completed checks.

Only the Operator constructs a snapshot, from blue results and its own submissions.
Neither a prompt nor a tool request can supply a role, a candidate or inputs.
No reference to a runner, model, case or ledger is needed to answer a request.
"""

from copy import deepcopy
from dataclasses import dataclass
import time
from threading import Lock
from typing import Callable

from depend_shirudo_op.application.tools import quiet
from depend_shirudo_op.domain import language, model_summaries, toolbox
from depend_shirudo_op.domain.r1_verification import R1Contract

VERSION = 1


class InvalidResult(ValueError):
    """A completed check did not conform to its expected result format."""


def _require(condition):
    if not condition:
        raise InvalidResult("unexpected model tool result")


def _gate(result):
    _require(isinstance(result, dict) and type(result.get("accepted")) is bool)
    if not result["accepted"]:
        return {"accepted": False}
    shape = result.get("form")
    _require(isinstance(shape, dict) and shape.get("form") in (
        language.REFUSE_OR_ORIGINAL, language.COMPARE))
    return {"accepted": True, "form": shape["form"]}


def _outcome(text):
    # Tools.use returns toolbox.as_blue_sees text. Never forward exception names.
    _require(isinstance(text, str))
    if text.startswith("raised "):
        return "raised"
    if text.startswith("refused, seen as "):
        return "refused"
    _require(text in ("returned", "refused", "did not finish", "crashed the process",
                      "could not be run"))
    return text


def _own(rows):
    _require(isinstance(rows, list) and len(rows) <= toolbox.MOST_INPUTS)
    items = []
    for index, row in enumerate(rows, 1):
        _require(isinstance(row, dict) and type(row.get("input")) is int
                 and row["input"] == index)
        items.append({"input": index, "without": _outcome(row.get("without")),
                      "with": _outcome(row.get("with"))})
    return {"observations": items}


def _comparisons(counts):
    categories = ("same", "different", "refused", "unsafe", "unsteady", "unfinished", "not_reached")
    _require(isinstance(counts, dict) and all(key in categories for key in counts))
    _require(all(type(n) is int and 0 <= n <= 2**31 - 1 for n in counts.values()))
    return {"calls": {key: counts[key] for key in categories if key in counts}}


def _history(lines):
    _require(isinstance(lines, list) and all(isinstance(line, str) for line in lines))
    return {"candidates": len(lines)}


@dataclass(frozen=True)
class _Tool:
    description: str
    summarize: Callable


_TOOLS = {
    toolbox.CHECK_PATCH: _Tool("Read the candidate's structural check only.", _gate),
    toolbox.RUN_INPUTS: _Tool("Read observed outcomes for the author's own examples.", _own),
    toolbox.COMPARE_CALLS: _Tool("Read comparison counts for public ordinary inputs.", _comparisons),
    toolbox.HISTORY: _Tool("Read the number of previous candidates.", _history),
}

# Views inherit their sources' permissions. They are never passed to Tools.use.
_VIEWS = {
    "candidate_reuse": ("Read previous submissions of this exact candidate.", (toolbox.HISTORY,)),
    "input_reuse": ("Group submitted example indices by prior use.",
                    (toolbox.HISTORY, toolbox.RUN_INPUTS)),
    "round_progress": ("Read remaining rounds and previous candidate counts.", (toolbox.HISTORY,)),
    "check_status": ("Distinguish missing, empty and available checks.", tuple(_TOOLS)),
    "outcome_changes": ("Group example indices by change of outcome category.", (toolbox.RUN_INPUTS,)),
    "comparison_summary": ("Separate conclusive calls, uncertain calls and unreached examples.",
                           (toolbox.COMPARE_CALLS,)),
    "formal_verification": ("Read R1 policy equivalence and original-call preservation only.",
                            (toolbox.CHECK_PATCH,)),
}


def _permit(role, name):
    if name in _VIEWS:
        for source in _VIEWS[name][1]:
            toolbox.permit(role, source)
    else:
        toolbox.permit(role, name)


def _description(name):
    return _VIEWS[name][0] if name in _VIEWS else _TOOLS[name].description


class ModelTools:
    """One short-lived view. Do not reuse it across candidates, cases or roles."""

    def __init__(self, *, role, results, vault, note=quiet):
        if role != toolbox.BLUE:
            raise toolbox.NotAllowed("no model tool view for this role")
        _require(isinstance(results, dict) and results.keys() <= _TOOLS.keys())
        self._role = role
        self._vault = vault
        self._note = note
        self._results = {}
        for name, tool in _TOOLS.items():
            if name in results:
                toolbox.permit(role, name)
                vault.check(results[name])
                self._results[name] = tool.summarize(results[name])

    def catalog(self):
        """Only completed checks are advertised. Every request takes exactly {}."""
        return self._deliver("catalog", None, {})

    def for_prompt(self, names=None):
        """Optionally select just the needed facts, once each, in caller order."""
        return self._deliver("prompt", names, {})

    def read(self, name, arguments):
        """Read a cached result by name. This never dispatches to Tools.use."""
        return self._deliver("read", name, arguments)

    def _deliver(self, mode, name, arguments):
        start = time.monotonic()
        entry = {"at": time.time(), "role": self._role, "mode": mode, "ok": False}
        try:
            if mode == "catalog" or (mode == "prompt" and name is None):
                selected = self._results
            elif (mode == "prompt" and type(name) in (tuple, list)
                  and all(type(key) is str and key in self._results for key in name)):
                selected = {key: self._results[key] for key in name}
            elif (mode == "read" and type(name) is str and name in self._results
                  and type(arguments) is dict and not arguments):
                selected = {name: self._results[name]}
            else:
                # Never echo an untrusted tool name or argument into the log or error.
                raise toolbox.NotAllowed("unavailable tool or invalid arguments")
            entry["tools"] = list(selected)
            for key in selected:
                _permit(self._role, key)
            if mode == "catalog":
                message = [{"name": key, "description": _description(key),
                            "input_schema": {"type": "object", "properties": {},
                                             "required": [], "additionalProperties": False}}
                           for key in selected]
            else:
                message = {"version": VERSION, "results": deepcopy(selected)}
            # The set of withheld values can grow after the checks were recorded.
            self._vault.check(message)
            entry["ok"] = True
            return message
        finally:
            entry["seconds"] = round(time.monotonic() - start, 6)
            self._note(entry)

    def _add_views(self, summaries, *, recorded, own_inputs):
        if recorded:
            summaries["check_status"] = model_summaries.check_status(self._results)
            if toolbox.RUN_INPUTS in self._results:
                rows = self._results[toolbox.RUN_INPUTS]["observations"]
                _require(own_inputs is None or not rows or len(rows) == len(own_inputs))
                summaries["outcome_changes"] = model_summaries.outcome_changes(rows)
            if toolbox.COMPARE_CALLS in self._results:
                counts = self._results[toolbox.COMPARE_CALLS]["calls"]
                summaries["comparison_summary"] = model_summaries.comparison_summary(counts)
        _require(summaries.keys() <= _VIEWS.keys())
        for name in summaries:
            _permit(self._role, name)
        self._vault.check(summaries)
        self._results.update(summaries)


class ModelToolRun:
    """Operator-owned history for a single case. Never exposed as a model tool."""

    def __init__(self, *, role, vault, round_limit, note=quiet, r1_contract=None):
        if role != toolbox.BLUE:
            raise toolbox.NotAllowed("no model tool view for this role")
        _require(type(round_limit) is int and round_limit > 0)
        _require(r1_contract is None or type(r1_contract) is R1Contract)
        self._r1 = r1_contract
        self._role = role
        self._vault = vault
        self._limit = round_limit
        self._note = note
        self._history = model_summaries.Submissions()
        self._lock = Lock()

    def preview(self, *, number, source, own_inputs=None):
        """Detect a repeat before spending work. A preview never counts as a submission."""
        return self._snapshot(number, source, own_inputs, None)

    def record(self, *, number, source, results, own_inputs=None):
        """Record one submission after validation, without retaining check results."""
        _require(isinstance(results, dict))
        return self._snapshot(number, source, own_inputs, results)

    def _snapshot(self, number, source, own_inputs, results):
        with self._lock:
            _require(type(number) is int and self._history.last_round < number <= self._limit)
            _require(type(source) is str and source.strip())
            _require(own_inputs is None or
                     (type(own_inputs) is list and len(own_inputs) <= toolbox.MOST_INPUTS))
            view = ModelTools(role=self._role, vault=self._vault, results=results or {}, note=self._note)
            try:
                self._vault.check([source, own_inputs])
                facts, candidate, batch = self._history.describe(number, self._limit, source, own_inputs)
            except (TypeError, ValueError, RecursionError):
                raise InvalidResult("invalid candidate or example") from None
            if self._r1 is not None:
                _permit(self._role, "formal_verification")
                self._vault.check([self._r1.reference_payload.decode("utf-8"), self._r1.reference.prefix])
                facts["formal_verification"] = self._r1.verify(source)
            view._add_views(facts, recorded=results is not None, own_inputs=own_inputs)
            if results is not None:
                self._history.remember(number, candidate, batch)
            return view
