"""The forge: one case in, one candidate upatch out.

Three stages:

  1. Scout. Before any candidate exists, the red model attacks the unpatched
     target. What the harness confirms (exploits that work, ordinary inputs
     that behave the same twice) becomes a hidden corpus.
  2. Black box. Every candidate is replayed against that corpus, then the
     red model probes it without seeing its source.
  3. White box. The red model reads the candidate. Only these rounds count
     towards acceptance, because a published upatch can be read.

A candidate is accepted when it installs, no exploit the forge holds still
works, every ordinary input behaves exactly as before (its own, and those of
neighbouring functions of the same package), nothing hangs, and the red
model has failed to break it for ``clean_rounds`` white-box rounds in a row.

The rules are in the domain layer: ``judging`` decides what failed,
``feedback`` decides what the blue side may be told about it. This module
is the order in which things happen.

Nothing here signs or publishes. The result is a candidate for a person,
or the scan, to act on.
"""

import json
import os
from dataclasses import dataclass

from depend_shirudo_op.application.originals import Originals
from depend_shirudo_op.domain import judging, language
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.domain.feedback import for_blue, safe_hint
from depend_shirudo_op.domain.outcome import died, entered_the_target, held_up_elsewhere
from depend_shirudo_op.domain.outcome import is_exploited, is_ordinary, not_yet_known, payload_key
from depend_shirudo_op.domain.outcome import same_behaviour, same_on_both_releases, survives, works
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import languages

# A white-box round in which the red side tried fewer new payloads than this
# did not really test anything.
IDLE_BELOW = 3

# Why a run that was not accepted ended.
OUT_OF_ROUNDS = "rounds"                        # no candidate held in time
UNTESTED = "untested"                           # one held, but too little was thrown at it
TARGET_INSUFFICIENT = "target_insufficient"     # an exploit never enters the target function


def quiet(line):
    pass


def _all_ordinary(lists):
    return lists["benign"] + lists.get("benign_held", [])


def _keep_hints(answer, hints):
    """Add the red side's few words on each payload to ``hints``, leaving
    out any that quote the payload."""
    for key, words in (answer.get("kinds") or {}).items():
        try:
            hint = safe_hint(json.loads(key), words)
        except ValueError:
            continue
        if hint:
            hints.setdefault(key, hint)


# -- stage 1: scout ------------------------------------------------------------------

def scout(case, lists, model, sandbox, log=quiet):
    """The red model attacks the unpatched target. Returns the hidden corpus:

        bypass          exploit variants that work
        false_positive  ordinary inputs that behave the same on two runs
        hints           a few words on each, for feedback
        out_of_reach    exploits that work without ever entering the target

    With a fixed release to compare against, only what that release settles
    is kept: an input that hangs or crashes the vulnerable release and not
    the fixed one is an exploit like any other. The corpus depends on no
    candidate, so it can be reused.
    """
    answer = model.scout(case)
    tries = {"exploits": not_yet_known(answer.get("exploits", []), lists["exploits"]),
             "benign": not_yet_known(answer.get("benign", []), _all_ordinary(lists))}
    # No candidate: the harness runs everything twice on the unpatched target.
    groups = sandbox.run(case, None, dict(tries, known=lists["exploits"]))["groups"]
    fixed_release = case.reference()
    fixed_groups = sandbox.run(fixed_release, None, tries)["groups"] if fixed_release else {}

    for row in groups.get("known", []):
        shows_it = is_exploited(row["original"]) or died(row["original"])
        if shows_it and not entered_the_target(row["original"]):
            raise ForgeError(f"the case's own exploit {row['payload']!r} never enters "
                             f"{case.target}: the target is not on its path", TARGET_INSUFFICIENT)

    corpus = {"bypass": [], "false_positive": [], "hints": {}, "out_of_reach": []}
    unsettled = 0
    for index, row in enumerate(groups.get("exploits", [])):
        fixed = fixed_groups["exploits"][index]["original"] if fixed_groups.get("exploits") else None
        if died(row["original"]) and died(row["patched"]) and (
                fixed is None or held_up_elsewhere(row["original"]) and survives(fixed)):
            unsettled += 1      # nothing says whether it is this fix that comes back from it
            continue
        works_twice = works(row["original"], fixed) and works(row["patched"], fixed)
        if not works_twice:
            continue
        if fixed is not None and is_exploited(fixed):
            continue      # it works after the fix as well: a different flaw
        if entered_the_target(row["original"]):
            corpus["bypass"].append(row["payload"])
        else:
            corpus["out_of_reach"].append(row["payload"])
    for index, row in enumerate(groups.get("benign", [])):
        stable = is_ordinary(row["original"]) and same_behaviour(row["original"], row["patched"])
        if not stable:
            continue
        if fixed_groups.get("benign") and not same_on_both_releases(
                row["original"], fixed_groups["benign"][index]["original"]):
            continue      # the fix changes it: not an ordinary input
        corpus["false_positive"].append(row["payload"])

    _keep_hints(answer, corpus["hints"])
    kept = {payload_key(payload) for payload in corpus["bypass"] + corpus["false_positive"]}
    corpus["hints"] = {key: hint for key, hint in corpus["hints"].items() if key in kept}

    beyond = ""
    if corpus["out_of_reach"]:
        beyond = f", {len(corpus['out_of_reach'])} never enter the target"
    if unsettled:
        beyond += (f", {unsettled} hang or crash it with nothing to say whether that is "
                   "this vulnerability")
    log(f"scout: {len(corpus['bypass'])} of {len(tries['exploits'])} exploit variant(s) kept"
        f"{beyond}; {len(corpus['false_positive'])} of {len(tries['benign'])} "
        "ordinary input(s) kept")
    return corpus


# -- the red side's turn against one candidate ----------------------------------------

def red_round(case, lists, model, sandbox, patch, corpus, tried=None, blind=False, hints=None,
              **said):
    """Ask the red model for payloads against ``patch`` and run them.

    ``tried`` collects every attempt, so that later rounds do not repeat
    them. With ``blind`` the model is not shown the candidate, only what its
    earlier attempts did. ``hints`` collects its words on each payload;
    ``said`` is anything more the model is told.
    Returns what ``judging.judge_red`` returns.
    """
    tried = [] if tried is None else tried
    answer = model.red(case, patch, corpus, tried=tried, blind=blind, **said)
    _keep_hints(answer, {} if hints is None else hints)
    tries = {
        "red_bypass": not_yet_known(answer.get("bypasses", []), corpus["bypass"],
                                    lists["exploits"]),
        "red_fp": not_yet_known(answer.get("false_positives", []), corpus["false_positive"],
                                _all_ordinary(lists)),
    }
    fixed_release = case.reference()
    on_fixed_release = sandbox.run(fixed_release, None, tries) if fixed_release else None
    verdict = judging.judge_red(sandbox.run(case, patch, tries), on_fixed_release)
    tried.extend(verdict[3])
    return verdict


def exam_round(case, lists, model, sandbox, patch, corpus, hints=None):
    """Inputs from an examiner who never saw ``patch``, run against it.
    Returns what ``judging.judge_red`` returns."""
    answer = model.exam(case, corpus)
    _keep_hints(answer, {} if hints is None else hints)
    tries = {
        "red_bypass": not_yet_known(answer.get("exploits", []), corpus["bypass"],
                                    lists["exploits"]),
        "red_fp": not_yet_known(answer.get("benign", []), corpus["false_positive"],
                                _all_ordinary(lists)),
    }
    fixed_release = case.reference()
    on_fixed_release = sandbox.run(fixed_release, None, tries) if fixed_release else None
    return judging.judge_red(sandbox.run(case, patch, tries), on_fixed_release)


# -- neighbours: other functions of the same package ----------------------------------

@dataclass
class Neighbour:
    """Another case for the same package and version, with the candidate the
    forge accepted for it, if it accepted one."""
    case: Case
    accepted_patch: str = None


def neighbours_of(case, cases_directory):
    """The other cases built for this case's package and version."""
    found = []
    if not os.path.isdir(cases_directory):
        return found
    for name in sorted(os.listdir(cases_directory)):
        directory = os.path.join(cases_directory, name)
        if os.path.abspath(directory) == case.directory:
            continue
        try:
            other = Case(directory)
        except ForgeError:
            continue
        if (other.package, other.version) != (case.package, case.version):
            continue
        if other.target == case.target:
            continue      # the same function: one upatch serves both
        found.append(Neighbour(other, accepted_patch(directory)))
    return found


def _last_report(case_directory):
    """What the forge wrote about a case the last time it ran, or nothing."""
    try:
        with open(os.path.join(case_directory, "out", "report.json"), encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return {}


def accepted_patch(case_directory):
    """The candidate the forge accepted for a case, or None."""
    report = _last_report(case_directory)
    return report.get("patch") if report.get("accepted") else None


def compare_answers(case, lists, patch, found_by_red, sandbox):
    """The accepted candidate beside the original, call by call, on every
    ordinary input known (``infrastructure/compare.py``).

    For the record only. Whether the candidate is accepted was settled by what
    the application sees; this says what changed inside, where the oracle may
    not look: another answer, or an argument left in another state."""
    form = languages.of(case).form(patch)
    own = _all_ordinary(lists)
    ordinary = own + not_yet_known(found_by_red, own)
    try:
        measured = sandbox.run(case, patch, {"benign": ordinary}, compare=True)["comparison"]
    except ForgeError as error:
        measured = {"error": str(error)}
    return dict(measured, form=form["form"], why=form["why"], unread=form["unread"])


def comparison_in_words(comparison):
    if comparison.get("error"):
        return "not compared with the original: " + comparison["error"]
    what = ("only refuses or returns the original's answer"
            if comparison["form"] == language.REFUSE_OR_ORIGINAL else "rewrites part of the function")
    calls = ", ".join(f"{count} {verdict.replace('_', ' ')}"
                      for verdict, count in sorted(comparison["calls"].items()))
    return f"the upatch {what}; calls beside the original: {calls or 'none'}"


def _ordinary_inputs(case):
    """Every ordinary input known for a case: the oracle's own, and those
    the red side found while the case was forged. The second kind are the
    ones a careless guard is most likely to trip over: they were chosen to
    look suspicious and be harmless."""
    try:
        own = _all_ordinary(case.lists())
    except ForgeError:
        own = []
    found_by_red = (_last_report(case.directory).get("corpus") or {}).get("false_positive") or []
    return own + not_yet_known(found_by_red, own)


def inputs_of_neighbours(neighbours):
    return [payload for neighbour in neighbours for payload in _ordinary_inputs(neighbour.case)]


def changed_for_neighbours(case, patch, neighbours, sandbox, hints):
    """Ordinary calls of neighbouring functions that the candidate changes.

    Each neighbour's ordinary inputs are run through the neighbour's own
    oracle, with the candidate loaded on THIS case's target. Returns
    failures as ``judging`` makes them; ``hints`` gets a few words on each.
    """
    failures = []
    for neighbour in neighbours:
        inputs = _ordinary_inputs(neighbour.case)
        if not inputs:
            continue
        try:
            result = sandbox.run(neighbour.case, patch, {"benign": inputs},
                                 patch_target=case.target)
        except ForgeError:
            continue      # the neighbour's case does not run here: it cannot be asked
        if result.get("install_error"):
            continue
        found = judging.judge_neighbours(result["groups"].get("benign", []))
        for failure in found:
            hints[payload_key(failure["payload"])] = f"an ordinary call of {neighbour.case.target}"
        failures += found
    return failures


def conflicts_with_neighbours(case, lists, neighbours, sandbox):
    """Neighbours whose ACCEPTED upatch changes this case's ordinary inputs.

    The other direction of the same problem, and no fault of any candidate
    for this case: the neighbour's upatch was accepted before this case
    existed to object. Returns ``[{"upatch", "target", "changed"}]``.
    """
    inputs = _ordinary_inputs(case) or _all_ordinary(lists)
    conflicts = []
    for neighbour in neighbours:
        if not neighbour.accepted_patch:
            continue
        try:
            result = sandbox.run(case, neighbour.accepted_patch, {"benign": inputs},
                                 patch_target=neighbour.case.target)
        except ForgeError:
            continue
        if result.get("install_error"):
            continue
        changed = judging.judge_neighbours(result["groups"].get("benign", []))
        if changed:
            conflicts.append({"upatch": neighbour.case.id, "target": neighbour.case.target,
                              "changed": len(changed), "example": changed[0]["detail"]})
    return conflicts


# -- stages 2 and 3: the loop -----------------------------------------------------------

# What a step of a round decided.
PASSED = "passed"             # go on to the next step of this round
NEXT_ROUND = "next round"     # the candidate failed, or the round is over
STOP = "stop"                 # the run is over


def refusal_that_arrives_as(wanted, case, patch, payloads, sandbox):
    """``(name, tried)``: the exception that, raised by the target in place of
    a refusal, reaches the application as ``wanted`` for all of ``payloads``;
    or None and the names that were tried. ``wanted`` itself comes first.

    Tried with a stand-in for ``patch`` that refuses every call at once. No
    model is asked; each name costs one short run in the sandbox."""
    tried = []
    speaks = languages.of(case)
    for name in [wanted] + [name for name in speaks.commonly_converted if name != wanted]:
        stand_in = speaks.refuse_everything(patch, name)
        if stand_in is None:
            return None, ()
        try:
            result = sandbox.run(case, stand_in, {"probe": payloads})
        except ForgeError:
            return None, ()             # the candidate itself is judged without this
        if result["install_error"]:
            return None, ()             # a target no such stand-in fits, a generator for one
        tried.append(name)
        rows = [row["patched"] for row in result["groups"]["probe"]]
        if all(_the_caller_sees(row) == wanted and not is_exploited(row) for row in rows):
            return name, ()
    return None, tuple(tried)


def _the_caller_sees(outcome):
    """The exception a call ended in. Code around the target that swallows a
    refusal and raises its own leaves no trace of the refusal in it."""
    return outcome.get("as") if outcome["kind"] == "blocked" else (
        outcome.get("detail") if outcome["kind"] == "raised" else None)


class Forge:
    """One run of the loop for one case. ``run`` is the order; each step is
    a method."""

    name = "last"       # each candidate starts from the last one

    def __init__(self, case, lists, model, sandbox, corpus, hints, neighbours, rounds,
                 clean_rounds, blind_rounds, min_evidence, log):
        self.case = case
        self.language = languages.of(case)
        self.lists = lists
        self.model = model
        self.sandbox = Originals(sandbox)   # what is known of the unpatched target is kept
        self.corpus = corpus                # grows as the red side finds things
        self.hints = hints
        self.neighbours = neighbours
        self.rounds = rounds
        self.clean_rounds = clean_rounds
        self.blind_rounds = blind_rounds
        self.min_evidence = min_evidence
        self.log = log

        self.record = []                    # one entry per round
        self.patch = None                   # the current candidate
        self.feedback = None                # what the blue side is told next
        self.failed_before = set()          # keys of the payloads the last candidate failed
        self.tried = []                     # every red attempt so far
        self.clean_count = 0                # white-box rounds this candidate has held
        self.blind_count = 0                # black-box rounds this candidate has held
        self.performance = None
        self.exam = None                    # the score of the one exam, once it was sat
        self.ending = None                  # (accepted, reason) once the run is over
        self.refusals = {}                  # what was found out about refusing, see below
        self.after_round = quiet            # told the record so far after every round

    # -- the order ----------------------------------------------------------

    def run(self):
        for number in range(1, self.rounds + 1):
            entry = {"round": number}
            self.record.append(entry)
            self._write_candidate(number)
            entry["patch"] = self.patch
            for step in (self._gate, self._known_payloads, self._neighbours, self._red_side):
                decision = step(number, entry)
                if decision != PASSED:
                    break
            self._round_is_over(number, entry)
            self.after_round(self.record)
            if decision == STOP:
                return self.ending
        return (False, None)

    def _round_is_over(self, number, entry):
        """For a loop that draws more from a round than its feedback."""

    # -- the steps of a round ---------------------------------------------------

    def _write_candidate(self, number):
        if self.patch is not None and self.feedback is None:
            return      # the candidate held last round: it is attacked again
        again = " from feedback" if self.feedback else ""
        self.log(f"round {number}: blue writes a candidate{again}")
        self.patch = self.model.blue(self.case, previous=self.patch, feedback=self.feedback)
        self.clean_count = 0
        self.blind_count = 0

    def _gate(self, number, entry):
        try:
            self.language.check(self.patch)
        except language.Rejected as error:
            self.feedback = [{"kind": "gate", "payload": None, "detail": str(error)}]
            entry["outcome"] = "gate_rejected"
            self.log(f"round {number}: gate rejected it: {error}")
            return NEXT_ROUND
        # Recorded, not judged: a upatch that rewrites the answer may be right.
        entry["shape"] = self.language.form(self.patch)
        return PASSED

    def _known_payloads(self, number, entry):
        result = self._run_known(self.patch)
        if result["install_error"]:
            error = result["install_error"]
            self.feedback = [{"kind": "install", "payload": None,
                              "detail": f"{error['category']}: {error['detail']}"}]
            entry["outcome"] = "install_refused"
            self.log(f"round {number}: does not install: {error['detail']}")
            return NEXT_ROUND

        fixed = self._exploits_on_the_fixed_release()
        failures = judging.judge_known(result, fixed)
        self._find_the_right_refusal(failures, fixed)
        if not failures:
            self.performance = result["perf"]
            return PASSED
        for failure in failures:
            if failure["kind"] == judging.STILL_EXPLOITABLE and not failure["reached"]:
                entry.update(outcome=TARGET_INSUFFICIENT, failures=failures)
                self.log(f"round {number}: an exploit works without entering {self.case.target}")
                return self._end(False, TARGET_INSUFFICIENT)
        self._fail(entry, failures, "failed_known")
        self.log(f"round {number}: fails {len(failures)} known check(s)")
        return NEXT_ROUND

    def _run_known(self, patch):
        """``patch`` on everything the forge holds."""
        return self.sandbox.run(self.case, patch, {
            "benign": self.lists["benign"], "benign_held": self.lists.get("benign_held", []),
            "exploits": self.lists["exploits"],
            "bypass": self.corpus["bypass"], "false_positive": self.corpus["false_positive"]})

    def _find_the_right_refusal(self, failures, fixed):
        """For exploits refused in the wrong way: find out by trying which
        exception, raised by the target, reaches the application as the one it
        sees with the fixed release. The author cannot see that from the
        target's source when other code of the package stands in between.

        Nor can it see which of the inputs withheld from it asks for that
        exception. Often it need not know: the others ask for none, and one
        refusal does for all. That is tried too, on the candidate itself."""
        by_wanted = {}
        for failure in failures:
            if failure["kind"] == judging.UNLIKE_THE_FIX:
                by_wanted.setdefault(failure["wanted"], []).append(failure)
        for wanted, group in by_wanted.items():
            payloads = [failure["payload"] for failure in group]
            key = (wanted, tuple(sorted(payload_key(payload) for payload in payloads)))
            if key not in self.refusals:
                self.refusals[key] = refusal_that_arrives_as(wanted, self.case, self.patch,
                                                             payloads, self.sandbox)
                self.log(f"the application is to see {wanted}: "
                         + (f"the target has to raise {self.refusals[key][0]} for that"
                            if self.refusals[key][0] else "found no exception that arrives as it"))
            found, tried = self.refusals[key]
            others = [failure for failure in failures if failure not in group]
            one_for_all = (found and len(by_wanted) == 1
                           and self._holds_with_one_refusal(found, fixed, others))
            for failure in group:
                failure["advice"] = failure["detail"] = judging.how_to_refuse(
                    wanted, failure["seen"], found, tried, one_for_all, bool(others))

    def _holds_with_one_refusal(self, name, fixed, others):
        """If each refusal that names an exception named ``name``, would the
        candidate fail nothing but ``others``, which it fails anyway?"""
        def which(failures):
            return {(failure["kind"], payload_key(failure["payload"])) for failure in failures}

        rewritten = self.language.with_one_refusal(self.patch, name)
        if rewritten is None:
            return False
        try:
            result = self._run_known(rewritten)
            return (not result["install_error"]
                    and which(judging.judge_known(result, fixed)) <= which(others))
        except ForgeError:
            return False                # a hint is not worth the run

    def _exploits_on_the_fixed_release(self):
        """What the fixed release does with every exploit held so far, or
        None without a fixed release to ask."""
        fixed_release = self.case.reference()
        if fixed_release is None:
            return None
        return self.sandbox.without_a_candidate(fixed_release, {
            "exploits": self.lists["exploits"], "bypass": self.corpus["bypass"]})

    def _neighbours(self, number, entry):
        if not self.neighbours:
            return PASSED
        failures = changed_for_neighbours(self.case, self.patch, self.neighbours, self.sandbox,
                                          self.hints)
        if not failures:
            return PASSED
        self._fail(entry, failures, "changes_neighbours")
        self.log(f"round {number}: changes {len(failures)} ordinary call(s) of other functions "
                 "of the package")
        return NEXT_ROUND

    def _red_side(self, number, entry):
        mode = "blackbox" if self.blind_count < self.blind_rounds else "whitebox"
        entry["mode"] = mode
        self.log(f"round {number}: passes all known checks; red attacks ({mode})")
        bypasses, false_positives, rejected, attempts = self._attack(mode == "blackbox")
        entry.update(red_tried=len(attempts), red_rejected=rejected, red_attempts=attempts,
                     bypasses=bypasses, false_positives=false_positives)

        if self._beyond_the_target(attempts):
            entry["outcome"] = TARGET_INSUFFICIENT
            self.log(f"round {number}: red found an exploit that never enters "
                     f"{self.case.target}")
            return self._end(False, TARGET_INSUFFICIENT)

        if bypasses or false_positives:
            self._broken(bypasses, false_positives)
            entry["outcome"] = "broken_by_red"
            self.log(f"round {number}: red found {len(bypasses)} bypass(es), "
                     f"{len(false_positives)} false positive(s)")
            return NEXT_ROUND

        self.feedback = None
        if mode == "blackbox":
            self.blind_count += 1
            entry["outcome"] = "held_blackbox"
            self.log(f"round {number}: held ({entry['red_tried']} black-box attempts)")
            return NEXT_ROUND
        why_not = self._why_it_does_not_count(entry)
        if why_not:
            entry["outcome"] = "red_idle"
            self.log(f"round {number}: {why_not}: the round does not count")
            return NEXT_ROUND
        self.clean_count += 1
        entry["outcome"] = "held"
        self.log(f"round {number}: held ({entry['red_tried']} attempts, "
                 f"{self.clean_count}/{self.clean_rounds} clean rounds)")
        if self.clean_count >= self.clean_rounds:
            return self._held_for_long_enough(number, entry)
        return NEXT_ROUND

    def _attack(self, blind):
        return red_round(self.case, self.lists, self.model, self.sandbox, self.patch, self.corpus,
                         self.tried, blind=blind, hints=self.hints)

    def _why_it_does_not_count(self, entry):
        """A red side that proposes nothing also "fails to break" a candidate."""
        if entry["red_tried"] < IDLE_BELOW and self.evidence() < self.min_evidence:
            return (f"red tried {entry['red_tried']} new payload(s), with {self.evidence()} of "
                    f"{self.min_evidence} test(s) behind this candidate")
        return None

    def _held_for_long_enough(self, number, entry):
        return self._exam(number, entry)

    def _exam(self, number, entry):
        """The last step before acceptance: inputs from an examiner who never
        saw the candidate. One exam per run. The score is kept as it was on
        the first sitting; what the candidate failed joins the hidden corpus,
        so the next candidate has to pass it like any known payload."""
        if self.exam is not None:
            return self._accept(number, entry)
        self.log(f"round {number}: held; it sits the exam")
        bypasses, false_positives, _, attempts = exam_round(
            self.case, self.lists, self.model, self.sandbox, self.patch, self.corpus, self.hints)
        self.exam = judging.exam_score(attempts)
        entry.update(exam=self.exam, exam_attempts=attempts)
        score = (f"stopped {self.exam['stopped']} of {self.exam['exploits']} unseen exploit(s), "
                 f"left {self.exam['unchanged']} of {self.exam['ordinary']} ordinary input(s) alone")

        if self._beyond_the_target(attempts):
            entry["outcome"] = TARGET_INSUFFICIENT
            self.log(f"round {number}: the exam has an exploit that never enters "
                     f"{self.case.target}")
            return self._end(False, TARGET_INSUFFICIENT)
        if bypasses or false_positives:
            self._broken(bypasses, false_positives)
            entry["outcome"] = "failed_exam"
            self.log(f"round {number}: exam failed: {score}")
            return NEXT_ROUND
        self.log(f"round {number}: exam passed: {score}")
        return self._accept(number, entry)

    def _accept(self, number, entry):
        """Every known payload once more, with nothing taken from memory: what
        the rounds before reused was measured, but some time ago."""
        if not self.sandbox.reused:
            return self._end(True, None)
        self.sandbox.forget()
        self.sandbox.reused = 0
        fixed = self._exploits_on_the_fixed_release()
        result = self._run_known(self.patch)
        failures = judging.judge_known(result, fixed)
        if not failures:
            return self._end(True, None)
        self._find_the_right_refusal(failures, fixed)
        self._fail(entry, failures, "failed_known")
        self.log(f"round {number}: fails {len(failures)} known check(s) when all are run again")
        return NEXT_ROUND

    # -- shared -----------------------------------------------------------------

    @staticmethod
    def _beyond_the_target(attempts):
        """True if a confirmed exploit never entered the target function:
        no upatch on it can stop that one."""
        return any(attempt["claim"] == "bypass" and attempt["verdict"] == judging.CONFIRMED
                   and not attempt["reached"] for attempt in attempts)

    def _broken(self, bypasses, false_positives):
        """New findings join the hidden corpus. The blue side gets a count
        and a few words on each, never the payloads."""
        self.corpus["bypass"] += bypasses
        self.corpus["false_positive"] += false_positives
        findings = judging.found_by_red(bypasses, false_positives)
        self.feedback = for_blue(findings, self.hints)
        self.failed_before = {payload_key(finding["payload"]) for finding in findings}

    def _fail(self, entry, failures, outcome):
        self.feedback = for_blue(failures, self.hints, self.failed_before)
        self.failed_before = {payload_key(failure["payload"]) for failure in failures}
        entry.update(outcome=outcome, failures=failures)

    def _end(self, accepted, reason):
        self.ending = (accepted, reason)
        return STOP

    def attempts_on_candidate(self):
        """Red attempts made against the current candidate."""
        return sum(entry.get("red_tried", 0) for entry in self.record
                   if entry.get("patch") == self.patch)

    def evidence(self):
        """How much has been thrown at the current candidate: the exploits
        of the hidden corpus that it stops, and the red attempts against it."""
        return len(self.corpus["bypass"]) + self.attempts_on_candidate()

    def unsettled(self):
        """Red attempts on the current candidate that nobody could judge."""
        return sum(1 for entry in self.record if entry.get("patch") == self.patch
                   for attempt in ((entry.get("red_attempts") or [])
                                   + (entry.get("exam_attempts") or []))
                   if attempt["verdict"] in judging.OPEN_QUESTIONS)

    def also_reported(self):
        return {"exam": self.exam}

    def held_at_least_once(self):
        for entry in self.record:
            if entry.get("patch") == self.patch and entry.get("outcome") in ("held", "red_idle"):
                return True
        return False


def run(case, lists, model, sandbox, *, rounds=10, clean_rounds=2, blind_rounds=1,
        min_evidence=8, samples=None, neighbours=(), log=quiet, after_round=quiet, loop=Forge,
        **more):
    """Run the forge for one case and return its report.

    ``lists`` is ``case.lists()``. ``samples`` is a corpus from an earlier
    ``scout``; without it the scout stage runs first. ``neighbours`` are the
    other cases of the same package (``neighbours_of``).

    In the report, ``reason`` says why a run that was not accepted ended
    (``OUT_OF_ROUNDS``, ``UNTESTED`` or ``TARGET_INSUFFICIENT``), and
    ``conflicts`` lists neighbours whose accepted upatch changes this case's
    ordinary inputs. ``after_round`` is given the rounds so far after each one:
    a run that a model's quota cuts short leaves no report.

    ``loop`` is the order of the rounds: ``Forge``, or a loop made from it
    (``keep_best.KeepBest``), which may take ``more``.
    """
    if samples is None:
        samples = scout(case, lists, model, sandbox, log)
    scouted = {"bypass": list(samples["bypass"]), "false_positive": list(samples["false_positive"])}
    corpus = {"bypass": list(samples["bypass"]), "false_positive": list(samples["false_positive"])}
    forge = loop(case, lists, model, sandbox, corpus, dict(samples.get("hints") or {}),
                 list(neighbours), rounds, clean_rounds, blind_rounds, min_evidence, log, **more)
    forge.after_round = after_round

    def report(accepted, reason, conflicts=()):
        if not accepted and reason is None:
            reason = UNTESTED if forge.held_at_least_once() else OUT_OF_ROUNDS
        return {"accepted": accepted, "patch": forge.patch, "rounds": forge.record,
                "corpus": corpus, "perf": forge.performance,
                "attempts_on_final": forge.attempts_on_candidate(), "samples": scouted,
                "evidence": forge.evidence(), "flow": forge.name,
                **forge.also_reported(), "unsettled": forge.unsettled(),
                "reason": None if accepted else reason,
                "conflicts": list(conflicts)}

    if samples.get("out_of_reach"):
        log(f"{len(samples['out_of_reach'])} confirmed exploit(s) never enter {case.target}: "
            "no upatch on it can stop them")
        return report(False, TARGET_INSUFFICIENT)

    conflicts = conflicts_with_neighbours(case, lists, forge.neighbours, sandbox)
    for conflict in conflicts:
        log(f"the accepted upatch {conflict['upatch']} (on {conflict['target']}) changes "
            f"{conflict['changed']} ordinary input(s) of this case: {conflict['example']}")

    accepted, reason = forge.run()
    return report(accepted, reason, conflicts)
