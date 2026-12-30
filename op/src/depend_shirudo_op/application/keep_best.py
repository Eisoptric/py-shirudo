"""The forge's loop with a memory.

The steps of a round are those of ``forge.Forge``. What differs:

  - the blue side improves the best candidate so far, not the last one, and
    a candidate that breaks a check the best one passes is never kept
    (``domain/ledger``);
  - it is told what earlier candidates came to, and what inputs of its own
    did, through the shared tools (``application/tools``). Every text for it
    is checked against what is withheld (``domain/secrecy``);
  - there is no exam. The red side's clean rounds in a row are the last
    test, so they have to test something: a round counts only if it brought
    enough inputs that are new to this candidate and that the harness
    confirmed, exploits that work without the upatch and ordinary inputs
    both. In 11 of the 23 accepted runs of December 2026 the clean rounds
    brought no new ordinary input; the exam did.
"""

from depend_shirudo_op.application import forge
from depend_shirudo_op.application.tools import Tools
from depend_shirudo_op.application.tools import quiet as unrecorded
from depend_shirudo_op.domain import judging, language, toolbox
from depend_shirudo_op.domain.feedback import FIXED_WORDS, for_blue
from depend_shirudo_op.domain.ledger import Ledger, check_of
from depend_shirudo_op.domain.outcome import payload_key
from depend_shirudo_op.domain.secrecy import Vault

# What a clean round has to bring, new to the candidate and confirmed.
EXPLOITS_NEEDED = 3
ORDINARY_NEEDED = 3


class KeepBest(forge.Forge):
    name = "best"

    def __init__(self, *given, note=unrecorded):
        super().__init__(*given)
        self.ledger = Ledger()
        self.rejected = None        # the last candidate, if it was not kept: (source, findings)
        self.own_inputs = []        # what the blue side asked to have run with its candidate
        self.own_results = []
        self.changed_answers = {}
        self.vault = Vault(self._withheld(), self._public())
        self.tools = Tools(self.case, self.language, self.sandbox, self.ledger, self.vault,
                           self._safe_hints, lambda: self.tried, note)

    def also_reported(self):
        if not self.held_at_least_once():
            return {}
        return {"untested": f"a candidate held, but in {self.clean_count} of {self.clean_rounds} "
                            "rounds the red side brought enough that was new to it"}

    # -- what is secret ---------------------------------------------------------

    def _withheld(self):
        return (self.lists.get("benign_held", []) + self.corpus["bypass"]
                + self.corpus["false_positive"])

    def _public(self):
        case = self.case
        return [case.advisory, case.target_source, case.fix_diff, case.reached_by,
                case.blue_view(), FIXED_WORDS]

    def _safe_hints(self):
        """A few words on one input may quote another."""
        return {key: words for key, words in self.hints.items()
                if not self.vault.gives_away(words)}

    # -- the blue side's turn ---------------------------------------------------

    def _write_candidate(self, number):
        if self.patch is not None and self.feedback is None:
            return      # the candidate held last round: it is attacked again
        handover = self._handover() if number > 1 else None
        self.log(f"round {number}: blue " + ("writes a candidate" if handover is None
                 else "improves the best candidate" if handover["best"] else "tries again"))
        if handover is not None:
            self.vault.check(handover)
        answer = self.model.improve(self.case, handover)
        self.patch = answer["patch"]
        self.own_inputs = answer.get("inputs") or []
        self.own_results, self.changed_answers = [], {}
        self.vault.shown([self.patch, self.own_inputs])
        self.clean_count = 0
        self.blind_count = 0

    def _handover(self):
        """What the blue side starts from: the best candidate and what it still
        fails, the one that was not kept and why, and what came before."""
        best = self.ledger.best
        hints = self._safe_hints()
        source, findings = self.rejected or (None, [])
        return {
            "best": best and best.patch,
            "findings": for_blue(best.failures, hints) if best else [],
            "rejected": source, "why_rejected": findings,
            "history": self.tools.use(toolbox.BLUE, toolbox.HISTORY),
            "own_inputs": [dict(row, input=self.own_inputs[row["input"] - 1])
                           for row in self.own_results],
            "changed_answers": self.changed_answers,
            "stuck": self.ledger.stuck,
        }

    # -- the steps that differ --------------------------------------------------

    def _gate(self, number, entry):
        checked = self.tools.use(toolbox.BLUE, toolbox.CHECK_PATCH, source=self.patch)
        if not checked["accepted"]:
            self.feedback = [{"kind": "gate", "payload": None, "detail": checked["why"]}]
            entry["outcome"] = "gate_rejected"
            self.log(f"round {number}: gate rejected it: {checked['why']}")
            return forge.NEXT_ROUND
        entry["shape"] = checked["form"]
        return forge.PASSED

    def _attack(self, blind):
        """The red side's inputs go through the shared tool as well, and it is
        told what the round lacks to count."""
        before = [attempt for entry in self.record if entry.get("patch") == self.patch
                  for attempt in entry.get("red_attempts") or []]
        self.seen_before = {payload_key(attempt["payload"]) for attempt in before}
        tried = self.tools.use(toolbox.RED, toolbox.HISTORY)
        return forge.red_round(
            self.case, self.lists, self.model, _RedRunner(self.tools, self.sandbox), self.patch,
            self.corpus, tried, blind=blind, hints=self.hints,
            wanted={"exploits": EXPLOITS_NEEDED, "ordinary": ORDINARY_NEEDED,
                    "on_this_candidate": before})

    def _why_it_does_not_count(self, entry):
        new = [attempt for attempt in entry["red_attempts"]
               if payload_key(attempt["payload"]) not in self.seen_before]
        exploits = sum(attempt["verdict"] == judging.STOPPED for attempt in new)
        ordinary = sum(attempt["verdict"] == judging.UNCHANGED for attempt in new)
        entry["new_to_it"] = {"exploits": exploits, "ordinary": ordinary}
        if exploits >= EXPLOITS_NEEDED and ordinary >= ORDINARY_NEEDED:
            return None
        return (f"red brought {exploits} new working exploit(s) and {ordinary} new ordinary "
                f"input(s), {EXPLOITS_NEEDED} and {ORDINARY_NEEDED} are needed")

    def _held_for_long_enough(self, number, entry):
        return self._accept(number, entry)

    # -- after a round ----------------------------------------------------------

    def _round_is_over(self, number, entry):
        """Put the candidate in its place, and run what its author asked for."""
        outcome = entry["outcome"]
        if self.feedback is None or self.ending:
            return                      # it held, or nothing comes after this
        self.vault.add(self._withheld())
        if outcome in ("gate_rejected", "install_refused"):
            why = self.feedback[0]["detail"]
            self.ledger.refused(number, why)
            self.rejected = (self.patch, self.feedback)
            return
        failures = entry.get("failures")
        if outcome == "broken_by_red":
            failures = judging.found_by_red(entry["bypasses"], entry["false_positives"])
            self.ledger.broken(number, self.patch, failures, self._checks(neighbours=True))
            kept = True
        else:
            tried_neighbours = outcome == "changes_neighbours"
            kept = self.ledger.judged(number, self.patch, failures,
                                      self._checks(neighbours=tried_neighbours))
        self.rejected = None if kept else (
            self.patch, for_blue(self.ledger.history[-1]["broke"] or failures,
                                 self._safe_hints()))
        self.log(f"round {number}: " + ("the best candidate so far" if kept
                                        else "not kept, the best one stays"))
        self._ask_the_tools(entry)

    def _checks(self, neighbours):
        """Every check this candidate was put to."""
        checks = {check_of(group, payload)
                  for group, payloads in (("exploits", self.lists["exploits"]),
                                          ("benign", self.lists["benign"]),
                                          ("benign_held", self.lists.get("benign_held", [])),
                                          ("bypass", self.corpus["bypass"]),
                                          ("false_positive", self.corpus["false_positive"]))
                  for payload in payloads}
        if neighbours:
            checks |= {check_of(judging.NEIGHBOUR_GROUP, payload)
                       for payload in forge.inputs_of_neighbours(self.neighbours)}
        return checks

    def _ask_the_tools(self, entry):
        """Only for a candidate that failed: its author gets another turn."""
        if self.own_inputs:
            self.own_results = self.tools.use(toolbox.BLUE, toolbox.RUN_INPUTS, source=self.patch,
                                              groups={"own": self.own_inputs})
        if entry["shape"]["form"] == language.COMPARE:
            self.changed_answers = self.tools.use(toolbox.BLUE, toolbox.COMPARE_CALLS,
                                                  source=self.patch)


class _RedRunner:
    """The runner as the red side has it. The fixed release is asked by the
    harness, not by the red side, and goes past the tool."""

    def __init__(self, tools, runner):
        self.tools = tools
        self.runner = runner

    def run(self, case, source, payloads):
        if source is None:
            return self.runner.run(case, None, payloads)
        return self.tools.use(toolbox.RED, toolbox.RUN_INPUTS, source=source, groups=payloads)

