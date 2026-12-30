"""The loop that keeps the best candidate, its tools and its secrets."""

import json
import os

import pytest

from depend_shirudo_op.application import forge
from depend_shirudo_op.application.keep_best import KeepBest
from depend_shirudo_op.domain import judging, toolbox
from depend_shirudo_op.domain.case import Case
from depend_shirudo_op.domain.ledger import STUCK_AFTER, Ledger, check_of
from depend_shirudo_op.domain.secrecy import Vault
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import sandbox
from depend_shirudo_op.infrastructure.models.base import Model

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
NAIVE = open(os.path.join(FIXTURES, "patches", "naive.upatch.py")).read()
GOOD = open(os.path.join(FIXTURES, "patches", "files-traversal.py")).read()
TOO_BROAD = '''def read_user_file(base_dir, name):
    if ".." in name:
        raise Blocked("dots")
    return original(base_dir, name)
'''
NOTHING = '''def read_user_file(base_dir, name):
    return original(base_dir, name)
'''
NOT_ALLOWED = "import os\n" + NOTHING

FIRST = {"bypasses": ["docs/../../secret.env", "./../secret.env", "docs/./../../secret.env"],
         "false_positives": ["./hello.txt", ".//hello.txt", "docs//guide.txt"]}
SECOND = {"bypasses": [".//../secret.env", "docs/.././../secret.env", "docs//../../secret.env"],
          "false_positives": ["./docs/guide.txt", "./docs//guide.txt", "docs/././guide.txt"]}


@pytest.fixture(scope="module")
def case():
    return Case(os.path.join(FIXTURES, "forge_case"))


@pytest.fixture(scope="module")
def local():
    return sandbox.LocalRunner()


class Sent(Model):
    """The real messages, with scripted answers instead of a model. Has no
    answer for an examiner: asking for one fails the test."""

    def __init__(self, blues, reds, scouted=None):
        super().__init__()
        self.answers = {"blue": list(blues), "red": list(reds)}
        self.scouted = scouted or {"exploits": [], "benign": []}
        self.to_blue, self.to_red = [], []

    def _once(self, system, user, schema):
        properties = schema["properties"]
        if "patch" in properties:
            self.to_blue.append(system + "\n" + user)
            patch = self.answers["blue"].pop(0)
            patch, inputs = patch if isinstance(patch, tuple) else (patch, [])
            return {"rationale": "", "patch": patch, "inputs_json": list(map(json.dumps, inputs))}
        if "bypasses" in properties:
            self.to_red.append(user)
            answer = self.answers["red"].pop(0) if self.answers["red"] else {}
            return {group: _payloads(answer.get(group, []))
                    for group in ("bypasses", "false_positives")}
        assert "Propose the two lists." in user, "somebody asked for an exam"
        return {group: _payloads(some) for group, some in self.scouted.items()}


def _payloads(payloads):
    return [{"payload_json": json.dumps(payload), "kind": "a path"} for payload in payloads]


def go(case, local, model, **options):
    uses = []
    options = {"blind_rounds": 0, "samples": {"bypass": [], "false_positive": []}, **options}
    result = forge.run(case, case.lists(), model, local, loop=KeepBest, note=uses.append,
                       **options)
    return result, uses


def outcomes(result):
    return [entry["outcome"] for entry in result["rounds"]]


# -- the ledger ------------------------------------------------------------------------

def failures_on(group, *payloads):
    kind = judging.STILL_EXPLOITABLE if group == "bypass" else judging.REGRESSION
    return [{"kind": kind, "group": group, "payload": payload, "index": 1} for payload in payloads]


def everything(*pairs):
    return {check_of(group, payload) for group, payload in pairs}


def test_a_candidate_that_breaks_what_was_right_is_not_kept():
    checks = everything(("bypass", "x"), ("bypass", "y"), ("benign", "ok"))
    ledger = Ledger()
    assert ledger.judged(1, "one", failures_on("bypass", "x", "y"), checks)
    assert not ledger.judged(2, "two", failures_on("benign", "ok"), checks)    # fails fewer, but
    assert ledger.best.patch == "one"
    assert [failure["payload"] for failure in ledger.history[-1]["broke"]] == ["ok"]
    assert ledger.judged(3, "three", failures_on("bypass", "y"), checks)
    assert not ledger.judged(4, "four", failures_on("bypass", "y"), checks)     # no better
    assert ledger.best.patch == "three"


def test_unknown_is_not_passed():
    """The first candidate never got as far as the neighbours' calls."""
    ledger = Ledger()
    ledger.judged(1, "one", failures_on("bypass", "x"), everything(("bypass", "x")))
    assert ledger.judged(2, "two", failures_on("neighbour", "n"),
                         everything(("bypass", "x"), ("neighbour", "n")))


def test_the_ledger_says_when_it_goes_in_circles():
    ledger = Ledger()
    ledger.judged(1, "one", failures_on("bypass", "x"), everything(("bypass", "x")))
    for number in range(STUCK_AFTER):
        assert not ledger.stuck
        ledger.refused(number + 2, "gate")
    assert ledger.stuck


# -- the loop --------------------------------------------------------------------------

def test_two_rounds_of_new_attacks_accept_without_an_exam(case, local):
    result, _ = go(case, local, Sent([GOOD], [FIRST, SECOND]))
    assert result["accepted"] and outcomes(result) == ["held", "held"]
    assert [entry["new_to_it"] for entry in result["rounds"]] == [
        {"exploits": 3, "ordinary": 3}] * 2
    assert result["flow"] == "best" and "exam" not in result


def test_the_same_attacks_twice_are_one_round(case, local):
    model = Sent([GOOD], [FIRST, FIRST, SECOND])
    result, _ = go(case, local, model)
    assert result["accepted"] and outcomes(result) == ["held", "red_idle", "held"]
    assert result["rounds"][1]["new_to_it"] == {"exploits": 0, "ordinary": 0}
    # The red side is told what a round needs, and what it has used up.
    assert "at least 3 exploits that work" in model.to_red[0]
    assert "docs/../../secret.env" in model.to_red[1].partition("Used on this candidate:")[2]


def test_a_round_without_ordinary_inputs_does_not_count(case, local):
    """The exam used to look for false alarms; now the red rounds have to."""
    attacks_only = dict(SECOND, false_positives=[])
    result, _ = go(case, local, Sent([GOOD], [FIRST] + [attacks_only] * 3), rounds=4)
    assert not result["accepted"] and result["reason"] == forge.UNTESTED
    assert outcomes(result) == ["held"] + ["red_idle"] * 3
    assert "1 of 2 rounds" in result["untested"]


def test_blue_starts_from_the_best_candidate_not_from_the_last(case, local):
    samples = {"bypass": ["././../secret.env"], "false_positive": ["././hello.txt"]}
    # NOTHING fails two exploits. TOO_BROAD stops both and refuses an ordinary file.
    model = Sent([NOTHING, TOO_BROAD, NOT_ALLOWED, GOOD], [FIRST, SECOND])
    result, _ = go(case, local, model, samples=samples)
    assert result["accepted"] and result["patch"] == GOOD
    assert outcomes(result)[:3] == ["failed_known", "failed_known", "gate_rejected"]
    after_the_broad_one, after_the_gate = model.to_blue[2], model.to_blue[3]
    start = after_the_broad_one.partition("Start from it:")[2].partition("```\n")[0]
    assert "dots" not in start and "return original" in start
    assert "Your last candidate was not kept" in after_the_broad_one
    assert "mended 2 check(s) and broke 1, not kept" in after_the_broad_one
    assert "Start from it:" in after_the_gate and "not run." in after_the_gate


def test_what_red_breaks_stays_the_best_start(case, local):
    model = Sent([NAIVE, GOOD], [{"bypasses": ["././../secret.env"]}, FIRST, SECOND])
    result, _ = go(case, local, model)
    assert outcomes(result)[0] == "broken_by_red" and result["accepted"]
    assert "Start from it:" in model.to_blue[1]
    assert "the red side then broke it" in model.to_blue[1]


# -- the tools and the secrets ---------------------------------------------------------

def test_blue_never_receives_a_withheld_input(case, local):
    """Everything sent to the blue side in a run where all kinds of check fail."""
    scouted = {"exploits": ["././../secret.env", "docs/../docs/../../secret.env"],
               "benign": ["././hello.txt", "docs/.//guide.txt"]}
    own = ["../secret.env", "docs/own-idea.txt"]
    model = Sent([(NOTHING, own), (TOO_BROAD, own), (NAIVE, own), NOT_ALLOWED, GOOD],
                 [FIRST] * 3 + [SECOND] * 3, scouted)
    result, uses = go(case, local, model, samples=None)
    withheld = (scouted["exploits"] + scouted["benign"] + case.lists()["benign_held"]
                + FIRST["bypasses"] + FIRST["false_positives"]
                + SECOND["bypasses"] + SECOND["false_positives"])
    sent = "\n".join(model.to_blue)
    assert len(model.to_blue) == 5 and result["accepted"]
    assert not [payload for payload in withheld if payload in sent]
    for judged_by in ("def exploited", "def setup", "SECRET"):
        assert judged_by not in sent
    # Its own inputs come back with what happened, and no word on what counts.
    assert '"docs/own-idea.txt": without the upatch raised FileNotFoundError' in sent
    assert "took effect" not in sent
    # The record says who used what, and holds no input either.
    assert {(use["role"], use["tool"]) for use in uses} >= {
        ("blue", "check_patch"), ("blue", "run_inputs"), ("blue", "history"),
        ("red", "run_inputs"), ("red", "history")}
    assert not [payload for payload in withheld + own if payload in json.dumps(uses)]


def test_a_leak_stops_the_run(case, local, monkeypatch):
    """Should anything put a withheld input into a text for blue after all."""
    monkeypatch.setattr("depend_shirudo_op.application.keep_best.for_blue", lambda failures, hints: [
        {"kind": "bypass", "payload": None, "detail": failure["payload"]} for failure in failures])
    model = Sent([NAIVE, GOOD], [{"bypasses": ["docs/../../secret.env"]}])
    with pytest.raises(ForgeError) as stopped:
        go(case, local, model)
    assert stopped.value.category == "secret_leaked"
    assert "secret.env" not in str(stopped.value) and len(model.to_blue) == 1


def test_words_on_one_input_may_not_quote_another():
    vault = Vault(withheld=["docs/../../secret.env", {"name": 'a "quoted" word'}],
                  public=["the advisory names /etc/passwd"])
    assert vault.gives_away("like docs/../../secret.env")
    assert vault.gives_away(["x", {"y": 'has a \\"quoted\\" word'}])
    assert not vault.gives_away("an absolute path")
    vault.shown(['my patch tests a "quoted" word'])
    assert not vault.gives_away('a "quoted" word')
    vault.add(["/etc/passwd"])
    assert not vault.gives_away("/etc/passwd")       # it was public already


def test_a_role_has_the_tools_it_is_given_and_no_other():
    for role, tool in ((toolbox.RED, toolbox.CHECK_PATCH), (toolbox.RED, toolbox.COMPARE_CALLS),
                       ("examiner", toolbox.RUN_INPUTS), (toolbox.BLUE, "read_oracle")):
        with pytest.raises(toolbox.NotAllowed):
            toolbox.permit(role, tool)
    seen = [toolbox.as_blue_sees(outcome) for outcome in (
        {"kind": "returned", "exploited": True, "hostile": True}, {"kind": "returned"},
        {"kind": "blocked", "detail": "r", "as": "ValueError"}, {"kind": "raised", "detail": "E"})]
    assert seen == ["returned", "returned", "refused, seen as ValueError", "raised E"]
