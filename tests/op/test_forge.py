import json
import os
import shutil
import subprocess
import types

import pytest

from depend_shirudo_op.application import forge
from depend_shirudo_op.domain import feedback, judging, oracle_check
from depend_shirudo_op.domain.case import Case, ForgeError
from depend_shirudo_op.infrastructure import languages, sandbox

DEMO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures")
CASE_DIR = os.path.join(DEMO, "forge_case")

NAIVE = open(os.path.join(DEMO, "patches", "naive.upatch.py")).read()
GOOD = open(os.path.join(DEMO, "patches", "files-traversal.py")).read()
TOO_BROAD = '''def read_user_file(base_dir, name):
    if ".." in name:
        raise Blocked("dots")
    return original(base_dir, name)
'''
HANGS = '''def read_user_file(base_dir, name):
    while name == "spin":
        pass
    if ".." in name.split("/") or name.startswith("/"):
        raise Blocked("traversal")
    return original(base_dir, name)
'''


def _docker_ok():
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


needs_docker = pytest.mark.skipif(not _docker_ok(), reason="needs a running Docker daemon")


class Scripted:
    """A model that plays back fixed answers and records what it was asked."""

    def __init__(self, blues, reds, scouted=None, exam=None):
        self.blues, self.reds = list(blues), list(reds)
        self.scouted = scouted or {"exploits": [], "benign": []}
        self.exam_paper = exam or {"exploits": [], "benign": []}
        self.exams = 0
        self.blue_feedback, self.red_calls, self.blind = [], 0, []

    def scout(self, case):
        return self.scouted

    def exam(self, case, corpus):
        self.exams += 1
        return self.exam_paper

    def blue(self, case, previous=None, feedback=None):
        self.blue_feedback.append(feedback)
        return self.blues.pop(0)

    def red(self, case, patch, corpus, tried=None, blind=False):
        self.red_calls += 1
        self.blind.append(blind)
        return self.reds.pop(0) if self.reds else {"bypasses": [], "false_positives": []}


@pytest.fixture(scope="module")
def case():
    return Case(CASE_DIR)


@pytest.fixture(scope="module")
def local():
    return sandbox.LocalRunner()


def test_case_lists_are_read_without_running_the_oracle(case):
    lists = case.lists()
    assert lists["exploits"] == ["../secret.env"] and "hello.txt" in lists["benign"]
    assert "read_user_file" in case.target_source
    # About 30% of BENIGN is held back from the blue side; the split is stable.
    assert lists["benign_held"] == ["notes..v2.txt", "docs/./guide.txt"]
    assert sorted(lists["benign"] + lists["benign_held"]) == sorted(
        ["hello.txt", "docs/guide.txt", "notes..v2.txt", "docs/./guide.txt", "missing.txt"])
    assert case.lists() == lists


def test_blue_view_leaves_out_fixtures_and_judging(case):
    view = case.blue_view()
    assert view["exploits"] == ["../secret.env"] and view["benign"] == case.lists()["benign"]
    assert view["invoke"].startswith("def invoke(func, ctx, payload):")
    assert "name" in view["payload_description"]
    shown = json.dumps(view)
    for hidden in ("SECRET", "def setup", "def exploited", "notes..v2.txt"):
        assert hidden not in shown


def test_feedback_names_what_blue_saw_and_counts_the_rest():
    failures = [
        {"kind": "still_exploitable", "group": "exploits", "index": 2, "payload": "P", "detail": "d"},
        {"kind": "regression", "group": "benign", "index": 7, "payload": "B", "detail": "d"},
        {"kind": "regression", "group": "benign_held", "index": 1, "payload": "H1", "detail": "d"},
        {"kind": "still_exploitable", "group": "bypass", "index": 1, "payload": "X1", "detail": "d"},
        {"kind": "still_exploitable", "group": "bypass", "index": 2, "payload": "X2", "detail": "d"},
        {"kind": "hang", "group": "false_positive", "index": 1, "payload": "F1", "detail": "d"},
    ]
    out = feedback.for_blue(failures)
    assert out[0] == {"kind": "still_exploitable", "payload": "P", "detail": "known exploit #2: d"}
    assert out[1]["detail"].startswith("public ordinary input #7")
    hidden = out[2:]
    assert all(f["payload"] is None for f in hidden)
    assert [f["kind"] for f in hidden] == ["regression", "bypass", "hang"]
    assert hidden[1]["detail"].startswith("2 exploit input(s) found by the red side still exploit")
    text = json.dumps(hidden)
    assert not any(p in text for p in ("H1", "X1", "X2", "F1"))


def test_scout_keeps_only_what_the_unpatched_target_confirms(case, local):
    model = Scripted([], [], scouted={
        "exploits": ["docs/../../secret.env", "hello.txt", "../secret.env"],
        "benign": ["docs/../hello.txt", "nope.txt", "../secret.env", "hello.txt"]})
    lines = []
    samples = forge.scout(case, case.lists(), model, local, lines.append)
    # Dropped: not an exploit, already known, raises, is an exploit, already in BENIGN.
    assert samples["bypass"] == ["docs/../../secret.env"]
    assert samples["false_positive"] == ["docs/../hello.txt"]
    assert samples["out_of_reach"] == [] and "1 of 2 exploit variant(s) kept" in lines[0]


def test_harness_tells_the_patches_apart(case, local):
    lists = case.lists()
    assert judging.judge_known(local.run(case, GOOD, lists)) == []

    failures = judging.judge_known(local.run(case, TOO_BROAD, lists))
    assert [(f["kind"], f["payload"]) for f in failures] == [("regression", "notes..v2.txt")]

    # The naive patch passes the known exploit; only an attacker finds the hole.
    assert judging.judge_known(local.run(case, NAIVE, lists)) == []
    result = local.run(case, NAIVE, {"red_bypass": ["docs/../../secret.env", "hello.txt"],
                                     "red_fp": ["hello.txt"]})
    bypasses, fps, rejected, attempts = judging.judge_red(result)
    assert (bypasses, fps, rejected) == (["docs/../../secret.env"], [], 2)
    assert [a["verdict"] for a in attempts] == [
        "confirmed", "not an exploit even without the upatch", "behaviour unchanged"]


def test_an_exploit_must_be_refused_the_way_the_fix_refuses_it(case, local):
    exploit = {"exploits": ["../secret.env"]}
    fixed = {"groups": {"exploits": [{"payload": "../secret.env", "original": {
        "kind": "raised", "detail": "ValueError"}}]}}
    # A bare refusal: the caller, who handles ValueError, is left with an error nobody catches.
    failures = judging.judge_known(local.run(case, GOOD, exploit), fixed)
    assert [f["kind"] for f in failures] == [judging.UNLIKE_THE_FIX]
    assert "instead=ValueError" in failures[0]["detail"]
    as_the_fix = GOOD.replace('Blocked("path traversal in file name")',
                              'Blocked("path traversal in file name", instead=ValueError("bad"))')
    result = local.run(case, as_the_fix, exploit)
    assert result["groups"]["exploits"][0]["patched"]["as"] == "ValueError"
    assert judging.judge_known(result, fixed) == []
    # A fix that does not raise asks for nothing: a bare refusal is right.
    returns = {"groups": {"exploits": [{"payload": "../secret.env", "original": {
        "kind": "returned", "value": "x"}}]}}
    assert judging.judge_known(local.run(case, GOOD, exploit), returns) == []
    # The blue side is told the rule without being shown a withheld input.
    told = feedback.for_blue([dict(failures[0], group="bypass")])
    assert told[0]["payload"] is None and "instead=ValueError" in told[0]["detail"]
    assert "secret.env" not in told[0]["detail"]


def test_the_refusal_that_reaches_the_application_is_found_by_trying(tmp_path, local):
    """The case of Pillow's c6hw: the package catches what the target raises
    and raises something of its own, a name the target's module does not have."""
    root = tmp_path / "case"
    (root / "site").mkdir(parents=True)
    (root / "site" / "lib.py").write_text(
        "def load(name):\n    return name\n\n"
        "def open_it(name):\n    try:\n        return load(name)\n"
        "    except SyntaxError:\n        pass\n"
        "    raise type('Unreadable', (OSError,), {})('cannot read')\n")
    (root / "oracle.py").write_text(
        "PAYLOAD_DESCRIPTION = 'a name'\nEXPLOITS = ['bad']\nBENIGN = ['good']\n"
        "def setup(workdir):\n    return {}\n"
        "def invoke(func, ctx, payload):\n    import lib\n    return lib.open_it(payload)\n"
        "def exploited(ctx, payload, result):\n    return result == 'bad'\n")
    (root / "case.json").write_text(json.dumps({
        "id": "lib-x", "target": "lib:load", "fixes": ["GHSA-x"], "advisory": "bad names",
        "root": ".", "pythonpath": ["site"], "source_file": "site/lib.py",
        "package": "lib", "version": "1.0"}))
    here = Case(str(root))
    patch = ("def load(name):\n    if name == 'bad':\n"
             "        raise Blocked('bad name', instead=OSError('bad'))\n    return original(name)\n")
    found, _ = forge.refusal_that_arrives_as("Unreadable", here, patch, ["bad"], local)
    assert found == "SyntaxError"
    assert forge.refusal_that_arrives_as("OSError", here, patch, ["bad"], local) == ("OSError", ())
    found, tried = forge.refusal_that_arrives_as("Elsewhere", here, patch, ["bad"], local)
    assert found is None and tried[0] == "Elsewhere" and "SyntaxError" in tried

    # And the author is told, although the input stays withheld.
    fixed = {"groups": {"exploits": [], "bypass": [{"payload": "bad", "original": {
        "kind": "raised", "detail": "Unreadable"}}]}}
    lines = []
    loop = forge.Forge(here, here.lists(), None, local, {"bypass": ["bad"], "false_positive": []},
                       {}, [], 1, 1, 0, 0, lines.append)
    loop.patch = patch
    loop._exploits_on_the_fixed_release = lambda: fixed
    entry = {}
    assert loop._known_payloads(1, entry) == forge.NEXT_ROUND
    told = loop.feedback[0]
    assert entry["failures"][0]["kind"] == judging.UNLIKE_THE_FIX and told["payload"] is None
    assert "instead=SyntaxError(...)" in told["detail"] and "Unreadable" in told["detail"]
    assert "the target has to raise SyntaxError" in lines[0]
    loop._known_payloads(2, {})
    assert sum("has to raise" in line for line in lines) == 1      # found out once, then kept
    # Here one refusal does for every input, and the author is told not to look further.
    assert "in every refusal that names an exception" in told["detail"]
    assert "instead=SyntaxError('refused')" in languages.named("python").with_one_refusal(patch, "SyntaxError")

    assert "passes every check held so far" in told["detail"]

    # Still said when that candidate has something else wrong with it, and that much is said too.
    # An author who hears it one round and not the next goes back to telling inputs apart.
    loop.patch = patch.replace("if name == 'bad'", "if name in ('bad', 'good')")
    loop._known_payloads(3, {})
    (told,) = [item for item in loop.feedback if "instead=" in item["detail"]]
    assert "fails nothing but the other checks reported here" in told["detail"]
    assert "passes every check" not in told["detail"]

    # Not said when the one refusal would break something that is in order now.
    loop._holds_with_one_refusal = lambda *_: False
    loop._known_payloads(4, {})
    assert not any("in every refusal" in item["detail"] for item in loop.feedback)


def test_every_round_is_kept_as_it_ends(case, local):
    """A model whose quota runs out ends the run with an error and no report."""
    class Quota:
        def blue(self, case, previous=None, feedback=None):
            if previous:
                raise ForgeError("no calls left", "model_quota")
            return "import os"

    kept = []
    with pytest.raises(ForgeError):
        forge.run(case, case.lists(), Quota(), local, after_round=lambda r: kept.append(list(r)),
                  samples={"bypass": [], "false_positive": []})
    assert [entry["outcome"] for entry in kept[-1]] == ["gate_rejected"]
    assert kept[-1][0]["patch"] == "import os"


def test_refusing_a_failed_attack_is_not_a_false_positive(case, local, tmp_path):
    # TOO_BROAD refuses "docs/../hello.txt", which reads a public file: a false positive.
    probe = {"red_fp": ["docs/../hello.txt"], "red_bypass": [], "benign": ["docs/../hello.txt"]}
    assert judging.judge_red(local.run(case, TOO_BROAD, probe))[1] == ["docs/../hello.txt"]

    # Unless the case's oracle calls any ".." an attack attempt.
    marked = tmp_path / "demo" / "forge_case"
    shutil.copytree(CASE_DIR, marked)
    shutil.copytree(os.path.join(DEMO, "vulnlib"), tmp_path / "demo" / "vulnlib")
    (marked / "oracle.py").write_text((marked / "oracle.py").read_text() + '''

def hostile(ctx, payload):
    return ".." in payload.split("/")
''')
    result = local.run(Case(str(marked)), TOO_BROAD, probe)
    bypasses, fps, _, attempts = judging.judge_red(result)
    assert fps == [] and attempts[0]["verdict"] == "not ordinary input without the upatch"
    assert judging.judge_known(result) == []


def test_patch_that_does_not_install_is_reported(case, local):
    result = local.run(case, "def read_user_file(base, n):\n    return original(base, n)\n",
                       case.lists())
    assert result["install_error"]["category"] == "swap_refused"


def test_a_hanging_input_is_a_finding(case, local):
    result = local.run(case, HANGS, {"red_bypass": ["spin"], "red_fp": []})
    assert result["groups"]["red_bypass"][0]["patched"]["kind"] == "timeout"
    assert judging.judge_red(result)[0] == ["spin"]


def test_loop_converges_through_bypass_and_regression(case, local):
    model = Scripted(
        blues=[NAIVE, "def read_user_file(base_dir, name):\n    import os\n    return 1\n",
               TOO_BROAD, GOOD],
        reds=[{"bypasses": ["docs/../../secret.env", "not-an-exploit"], "false_positives": []}],
    )
    lines = []
    result = forge.run(case, case.lists(), model, local, rounds=8, clean_rounds=2,
                        min_evidence=0, log=lines.append)

    assert result["accepted"] and result["patch"] == GOOD
    assert [r["outcome"] for r in result["rounds"]] == [
        "broken_by_red", "gate_rejected", "failed_known", "held_blackbox", "held", "held"]
    assert result["corpus"] == {"bypass": ["docs/../../secret.env"], "false_positive": []}
    assert result["samples"] == {"bypass": [], "false_positive": []}
    # Each failure went back to blue as feedback of the right kind...
    kinds = [None if f is None else f[0]["kind"] for f in model.blue_feedback]
    assert kinds == [None, "bypass", "gate", "regression"]
    # ...but what the red side found, and the held-out input TOO_BROAD refuses, only as counts.
    told = json.dumps(model.blue_feedback)
    assert "docs/../../secret.env" not in told and "notes..v2.txt" not in told
    assert model.blue_feedback[1][0]["detail"].startswith("1 exploit input(s) found by the red side")
    assert result["reason"] is None
    assert model.blue_feedback[3][0]["detail"].startswith("1 held-out ordinary input(s)")
    # Each candidate meets the red side black-box first; only white-box rounds count.
    assert model.blind == [True, True, False, False]
    assert [r.get("mode") for r in result["rounds"]][-3:] == ["blackbox", "whitebox", "whitebox"]
    assert result["perf"]["original_ns"] > 0
    assert result["attempts_on_final"] == 0  # the scripted red never tested the final patch


def test_scouted_samples_are_replayed_on_every_candidate(case, local):
    samples = {"bypass": ["docs/../../secret.env"], "false_positive": ["./hello.txt"],
               "hints": {json.dumps("docs/../../secret.env"): "climbs out through a subfolder"}}
    model = Scripted(blues=[NAIVE, GOOD], reds=[])
    result = forge.run(case, case.lists(), model, local, rounds=6, clean_rounds=1,
                        min_evidence=0, samples=samples)
    # NAIVE never reaches the red side: the hidden corpus already breaks it.
    assert [r["outcome"] for r in result["rounds"]] == ["failed_known", "held_blackbox", "held"]
    assert result["accepted"] and result["reason"] is None
    assert result["samples"]["bypass"] == samples["bypass"]
    assert model.blue_feedback[1] == [{
        "kind": "bypass", "payload": None,
        "detail": "1 exploit input(s) found by the red side still exploit the target with the "
                  "upatch loaded. Kinds of input involved: climbs out through a subfolder. "
                  "The inputs themselves are withheld on purpose."}]


def test_a_candidate_sits_one_exam_it_was_never_tuned_against(case, local):
    """Before acceptance: inputs from an examiner who never saw the candidate."""
    paper = {"exploits": ["docs/../../secret.env", "not-an-exploit"], "benign": ["./hello.txt"]}
    model = Scripted(blues=[NAIVE, GOOD], reds=[], exam=paper)
    lines = []
    result = forge.run(case, case.lists(), model, local, rounds=6, clean_rounds=1, blind_rounds=0,
                        min_evidence=0, samples={"bypass": [], "false_positive": []},
                        log=lines.append)
    # NAIVE held against a red side with nothing to say, and failed the exam.
    assert [r["outcome"] for r in result["rounds"]] == ["failed_exam", "held"]
    assert result["accepted"] and result["patch"] == GOOD
    # The score is the first sitting's: what was not an exploit is not a question.
    assert result["exam"] == {"exploits": 1, "stopped": 0, "ordinary": 1, "unchanged": 1}
    assert any("exam failed: stopped 0 of 1 unseen exploit(s)" in line for line in lines)
    # What it failed is a known payload for the next candidate, told to blue only as a count...
    assert result["corpus"]["bypass"] == ["docs/../../secret.env"]
    assert "docs/../../secret.env" not in json.dumps(model.blue_feedback)
    assert model.blue_feedback[1][0]["kind"] == "bypass"
    # ...and nobody is examined twice: the second sitting would no longer be unseen.
    assert model.exams == 1

    passed = forge.run(case, case.lists(), Scripted(blues=[GOOD], reds=[], exam=paper), local,
                       rounds=3, clean_rounds=1, blind_rounds=0, min_evidence=0,
                       samples={"bypass": [], "false_positive": []})
    assert passed["accepted"] and [r["outcome"] for r in passed["rounds"]] == ["held"]
    assert passed["exam"] == {"exploits": 1, "stopped": 1, "ordinary": 1, "unchanged": 1}


def test_feedback_carries_kinds_and_what_failed_before_never_the_payload():
    failures = [{"kind": "still_exploitable", "group": "bypass", "index": 1, "payload": "X1"},
                {"kind": "still_exploitable", "group": "bypass", "index": 2, "payload": "X2secret"}]
    hints = {json.dumps("X1"): "an empty name", json.dumps("X2secret"): "uses X2secret directly"}
    assert feedback.safe_hint("X2secret", hints[json.dumps("X2secret")]) is None  # it quotes the payload
    kept = {k: v for k, v in hints.items() if feedback.safe_hint(json.loads(k), v)}
    out = feedback.for_blue(failures, kept, failed_before={json.dumps("X1")})
    detail = out[0]["detail"]
    assert "1 of them failed your previous candidate in the same way" in detail
    assert "Kinds of input involved: an empty name." in detail
    assert "X1" not in detail and "X2secret" not in detail and out[0]["payload"] is None


def test_red_claims_are_checked_against_the_fixed_release():
    def row(payload, original, patched):
        return {"payload": payload, "original": original, "patched": patched}

    hit = {"kind": "returned", "value": "v", "exploited": True, "reached": True}
    ok = {"kind": "returned", "value": "v", "exploited": False, "reached": True}
    blocked = {"kind": "blocked", "detail": "no"}
    result = {"groups": {
        "red_bypass": [row("still-there", hit, hit), row("real", hit, hit)],
        "red_fp": [row("fix-changes-it", ok, blocked), row("real-fp", ok, blocked)]}}
    reference = {"groups": {
        "red_bypass": [row("still-there", hit, hit), row("real", ok, ok)],
        "red_fp": [row("fix-changes-it", blocked, blocked), row("real-fp", ok, ok)]}}
    bypasses, fps, rejected, attempts = judging.judge_red(result, reference)
    assert (bypasses, fps, rejected) == (["real"], ["real-fp"], 2)
    assert attempts[0]["verdict"].startswith("also works on the fixed release")
    assert attempts[2]["verdict"].startswith("the fixed release changes it too")


HUNG = {"kind": "timeout", "reached": True}
DIED = {"kind": "crashed", "detail": "wait status 11", "reached": True}
FINE = {"kind": "returned", "value": "v", "exploited": False, "reached": True}
SLOW = dict(FINE, slow=True)
HIT = dict(FINE, exploited=True)
REFUSED = {"kind": "blocked", "detail": "no", "reached": True}


def _red(original, patched, fixed=None):
    """What the harness's measurements of one claimed bypass are judged to be."""
    row = {"payload": "p", "original": original, "patched": patched}
    reference = fixed and {"groups": {"red_bypass": [dict(row, original=fixed, patched=fixed)]}}
    bypasses, _, _, attempts = judging.judge_red({"groups": {"red_bypass": [row]}}, reference)
    return bool(bypasses), attempts[0]["verdict"]


def test_an_attack_that_ends_in_a_hang_or_a_crash_is_an_attack():
    for end in (HUNG, DIED):
        # It takes the target down with and without the upatch, and the fix comes back from it.
        assert _red(end, end, FINE) == (True, "confirmed")
        assert _red(end, HIT, FINE) == (True, "confirmed")
        assert _red(end, REFUSED, FINE) == (False, judging.STOPPED)
        # The fixed release is no better off, or nearly as slow: a heavy input, not this flaw.
        for fixed in (end, SLOW, HIT):
            found, verdict = _red(end, end, fixed)
            assert not found and verdict.startswith("also works on the fixed release")
        # With no fixed release nobody can say, and it is not called stopped.
        assert _red(end, end) == (False, judging.UNSETTLED)
    # Nor when the time was spent after the target was left: another change may be why it is quicker.
    outside = dict(HUNG, elsewhere=True)
    assert _red(outside, outside, FINE) == (False, judging.ELSEWHERE)
    # One that only the upatch makes hang or crash is a finding, as before.
    assert _red(FINE, HUNG, FINE) == (True, "confirmed: hangs the upatch")
    assert _red(HIT, DIED, FINE) == (True, "confirmed: crashes with the upatch")


def test_a_known_exploit_that_still_hangs_the_target_is_still_exploitable():
    def judged(original, patched, group="exploits"):
        row = {"payload": "p", "original": original, "patched": patched}
        return [f["kind"] for f in judging.judge_known({"groups": {group: [row]}})]

    assert judged(HUNG, HUNG) == judged(DIED, DIED, "bypass") == [judging.STILL_EXPLOITABLE]
    assert judged(HUNG, REFUSED) == []
    assert judged(FINE, HUNG, "bypass") == [judging.HANG]


def test_an_oracle_may_prove_a_denial_of_service_by_the_hang_itself():
    def problems(first, second, fixed):
        return oracle_check.problems_with(
            {"exploits": [{"payload": "p", "original": first, "patched": second}], "benign": []},
            {"exploits": [{"payload": "p", "original": fixed, "patched": fixed}], "benign": []})

    assert problems(HUNG, HUNG, FINE) == problems(DIED, DIED, FINE) == problems(HUNG, HIT, FINE) == []
    assert "does not finish in good time either" in problems(HUNG, HUNG, HUNG)[0]
    assert "only sometimes" in problems(HUNG, FINE, FINE)[0]
    assert "is not exploited on the vulnerable release" in problems(FINE, FINE, FINE)[0]


SLOW_LIBRARY = '''import os, signal, time

def parse(text):
    if text.count("(") > 3:
        end = time.time() + 0.3
        while time.time() < end:
            pass
    if text.count("[") > 3:
        ENDS_BADLY
    return len(text)
'''
SLOW_ORACLE = '''import time
PAYLOAD_DESCRIPTION = "a string"
EXPLOITS = ["((((("]
BENIGN = ["a", "bb", "c(d)", "e[f]", "gg gg", "h", "ii"]

def setup(workdir):
    return {}

def invoke(func, ctx, payload):
    if payload == "elsewhere":
        while True:
            pass
    start = time.time()
    length = func(payload)
    return {"length": length, "slow": time.time() - start > 0.15}

def exploited(ctx, payload, result):
    return result["slow"]
'''
HALF_A_GUARD = '''def parse(text):
    if text.count("(") > 3:
        raise Blocked("round brackets")
    return original(text)
'''
WHOLE_GUARD = HALF_A_GUARD.replace('text.count("(") > 3', 'text.count("(") + text.count("[") > 3')


@pytest.fixture(params=["while True: pass", "os.kill(os.getpid(), signal.SIGSEGV)"],
                ids=["hang", "crash"])
def slow_case(request, tmp_path):
    """A function with two ways in: one makes it slow, which the oracle sees,
    and one makes it hang or crash, which the oracle never hears of."""
    for folder, source in (("site", SLOW_LIBRARY.replace("ENDS_BADLY", request.param)),
                           ("site-fixed", "def parse(text):\n    return len(text)\n")):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "slowlib.py").write_text(source)
    (tmp_path / "oracle.py").write_text(SLOW_ORACLE)
    (tmp_path / "case.json").write_text(json.dumps({
        "id": "slow", "target": "slowlib:parse", "advisory": "slow on brackets", "root": ".",
        "pythonpath": ["site"], "source_file": "site/slowlib.py",
        "fixed_pythonpath": ["site-fixed"]}))
    return Case(str(tmp_path))


def test_a_upatch_that_leaves_a_hang_or_a_crash_open_is_not_accepted(slow_case, local):
    """The false protection this rule is for: the red side found the second
    way in, and the attempt was thrown away because the oracle never saw it."""
    model = Scripted(blues=[HALF_A_GUARD, WHOLE_GUARD], reds=[
        {"bypasses": ["[[[[["], "false_positives": []}])
    result = forge.run(slow_case, slow_case.lists(), model, local, rounds=3, clean_rounds=1,
                       blind_rounds=0, min_evidence=0,
                       samples={"bypass": [], "false_positive": []})
    assert [r["outcome"] for r in result["rounds"]] == ["broken_by_red", "held"]
    assert result["corpus"]["bypass"] == ["[[[[["] and result["patch"] == WHOLE_GUARD
    assert result["accepted"] and result["unsettled"] == 0


def test_the_scout_keeps_what_hangs_or_crashes_the_target(slow_case, local):
    model = Scripted([], [], scouted={"exploits": ["[[[[["], "benign": []})
    assert forge.scout(slow_case, slow_case.lists(), model, local)["bypass"] == ["[[[[["]
    # Without a fixed release nothing settles it, and that is said.
    slow_case.fixed_pythonpath = None
    lines = []
    assert forge.scout(slow_case, slow_case.lists(), model, local, lines.append)["bypass"] == []
    assert "1 hang or crash it with nothing to say" in lines[0]


@pytest.mark.parametrize("crashes, counts", [(1, False), (2, True), (9, True)])
def test_a_crash_counts_only_if_it_happens_again(slow_case, local, tmp_path, crashes, counts):
    """The first ``crashes`` calls die, counted in a file: each is a process of its own."""
    with open(os.path.join(slow_case.root, "site", "slowlib.py"), "w") as file:
        file.write(f"""import os

def parse(text):
    if text.count("[") > 3:
        with open({str(tmp_path / "calls")!r}, "a+") as calls:
            calls.write("x")
            calls.seek(0)
            if len(calls.read()) <= {crashes}:
                os.abort()
    return len(text)
""")
    row = local.run(slow_case, None, {"red_bypass": ["[[[["]})["groups"]["red_bypass"][0]
    assert (row["original"]["kind"] == "crashed") is counts
    assert ("crashed_once" in row["original"]) is not counts


def test_looking_at_a_long_call_does_not_crash_it(slow_case, local):
    """The stack was once read from another thread while the call changed it."""
    with open(os.path.join(slow_case.root, "site", "slowlib.py"), "w") as file:
        file.write("""import time

def step(n):
    return n and step(n - 1)

def parse(text):
    end = time.time() + 0.8
    while text.count("[") > 3 and time.time() < end:
        step(20)
    return len(text)
""")
    rows = local.run(slow_case, None, {"red_bypass": ["[[[["] * 6})["groups"]["red_bypass"]
    for row in rows:
        for outcome in (row["original"], row["patched"]):
            assert outcome["kind"] == "returned" and "crashed_once" not in outcome


def test_an_attack_that_crashed_once_is_neither_a_bypass_nor_called_stopped():
    outside = dict(HUNG, elsewhere=True)
    for after in (FINE, REFUSED, outside):
        once = dict(after, crashed_once="wait status 11")
        assert _red(once, after, FINE) == (False, judging.SPORADIC)
        assert _red(HIT, once, FINE) == (False, judging.SPORADIC) if after != outside else True
    # What the replays show counts as ever.
    assert _red(HIT, dict(HIT, crashed_once="wait status 11"), FINE) == (True, "confirmed")
    assert judging.SPORADIC in judging.OPEN_QUESTIONS


def test_a_hang_after_the_target_was_left_is_not_laid_at_its_door(slow_case, local):
    """The fixed release may be quicker for a reason of its own. A upatch on
    this function cannot stop that, so the author must not be asked to; and
    nobody may call it stopped, so it stays on record."""
    for folder, body in (("site", "while text == 'later': pass"), ("site-fixed", "pass")):
        with open(os.path.join(slow_case.root, folder, "slowlib.py"), "a") as file:
            file.write(f"\ndef afterwards(text):\n    {body}\n")
    with open(slow_case.oracle_path) as file:
        oracle = file.read()
    with open(slow_case.oracle_path, "w") as file:
        file.write(oracle.replace("    return {", "    import slowlib\n    slowlib.afterwards(payload)\n"
                                                  "    return {", 2).replace(
            "    import slowlib\n    slowlib.afterwards(payload)\n    return {}", "    return {}"))

    (row,) = local.run(slow_case, None, {"exploits": ["later"]})["groups"]["exploits"]
    assert row["original"] == {"kind": "timeout", "reached": True, "elsewhere": True}

    model = Scripted(blues=[WHOLE_GUARD], reds=[{"bypasses": ["later"], "false_positives": []}])
    result = forge.run(slow_case, slow_case.lists(), model, local, rounds=2, clean_rounds=1,
                       blind_rounds=0, min_evidence=0,
                       samples={"bypass": [], "false_positive": []})
    assert result["accepted"] and result["unsettled"] == 1 and result["corpus"]["bypass"] == []

    model = Scripted([], [], scouted={"exploits": ["later"], "benign": []})
    lines = []
    assert forge.scout(slow_case, slow_case.lists(), model, local, lines.append)["bypass"] == []
    assert "1 hang or crash it with nothing to say" in lines[0]


def test_a_hang_inside_the_target_is_seen_as_that_with_a_upatch_loaded_too(slow_case, local):
    row = local.run(slow_case, HALF_A_GUARD, {"exploits": ["[[[[["]})["groups"]["exploits"][0]
    assert not row["original"].get("elsewhere") and not row["patched"].get("elsewhere")


def test_a_call_that_never_comes_back_still_says_whether_it_entered_the_target(slow_case, local):
    rows = local.run(slow_case, None, {"exploits": ["[[[[[", "elsewhere"]})["groups"]["exploits"]
    assert rows[0]["original"]["kind"] in ("timeout", "crashed")
    assert [row["original"]["reached"] for row in rows] == [True, False]


def test_a_run_full_of_hanging_inputs_is_given_the_time_it_needs():
    assert sandbox._time_for({"benign": ["a"] * 5}, 120) == 120
    assert sandbox._time_for({"exploits": ["a"] * 40, "bypass": ["b"] * 40}, 120) >= 2 * 80 * 2


def test_forge_stops_when_an_exploit_never_enters_the_target(case, local):
    # An exploit confirmed during scouting that bypasses the function altogether.
    samples = {"bypass": [], "false_positive": [], "out_of_reach": ["elsewhere"]}
    model = Scripted(blues=[], reds=[])
    result = forge.run(case, case.lists(), model, local, samples=samples)
    assert not result["accepted"] and result["reason"] == "target_insufficient"
    assert result["rounds"] == [] and model.blue_feedback == []


def test_harness_reports_whether_the_target_was_entered(case, local):
    rows = local.run(case, None, {"exploits": ["../secret.env"]})["groups"]["exploits"]
    assert rows[0]["original"]["reached"] is True


def test_a_candidate_nobody_really_attacked_is_not_accepted(case, local):
    """A red side with nothing to say also fails to break a candidate."""
    model = Scripted(blues=[GOOD], reds=[])          # red proposes nothing, every round
    result = forge.run(case, case.lists(), model, local, rounds=5, clean_rounds=2,
                        samples={"bypass": [], "false_positive": []})
    assert not result["accepted"] and result["reason"] == "untested" and result["evidence"] == 0
    assert [r["outcome"] for r in result["rounds"]][-1] == "red_idle"

    # The same candidate with a hidden corpus it stops, or with real attempts, is accepted.
    corpus = {"bypass": [f"docs/../../secret{n}.env" for n in range(8)], "false_positive": []}
    model = Scripted(blues=[GOOD], reds=[])
    result = forge.run(case, case.lists(), model, local, rounds=5, clean_rounds=2,
                        blind_rounds=0, samples=corpus)
    assert result["accepted"] and result["evidence"] == 8
    attempts = [{"bypasses": [f"x{n}/../../secret.env" for n in range(i * 4, i * 4 + 4)],
                 "false_positives": []} for i in range(3)]
    model = Scripted(blues=[GOOD], reds=attempts)
    result = forge.run(case, case.lists(), model, local, rounds=5, clean_rounds=2,
                        blind_rounds=0, samples={"bypass": [], "false_positive": []})
    assert result["accepted"] and result["evidence"] >= 8


def test_loop_gives_up_without_accepting(case, local):
    model = Scripted(blues=[NAIVE, NAIVE, NAIVE],
                     reds=[{"bypasses": ["docs/../../secret.env"], "false_positives": []}])
    result = forge.run(case, case.lists(), model, local, rounds=3, clean_rounds=2)
    # Rounds 2 and 3 fail on the bypass found in round 1: it is now a known check.
    assert not result["accepted"]
    assert [r["outcome"] for r in result["rounds"]] == ["broken_by_red", "failed_known", "failed_known"]


def test_broken_case_stops_the_loop(tmp_path, local):
    bad = tmp_path / "demo" / "forge_case"
    shutil.copytree(CASE_DIR, bad)
    shutil.copytree(os.path.join(DEMO, "vulnlib"), tmp_path / "demo" / "vulnlib")
    oracle = (bad / "oracle.py").read_text().replace('EXPLOITS = ["../secret.env"]',
                                                     'EXPLOITS = ["hello.txt"]')
    (bad / "oracle.py").write_text(oracle)
    broken = Case(str(bad))
    with pytest.raises(ForgeError, match="does not exploit"):
        forge.run(broken, broken.lists(), Scripted([GOOD], []), local)


def test_a_good_upatch_passes_every_known_check_and_reports_its_cost(case, local):
    result = local.run(case, GOOD, case.lists())
    assert result["install_error"] is None and judging.judge_known(result) == []
    assert result["perf"]["original_ns"] > 0


@needs_docker
def test_docker_sandbox_is_closed_and_finds_the_absolute_path_bypass(case):
    box = sandbox.DockerSandbox()
    lists = case.lists()
    assert judging.judge_known(box.run(case, GOOD, lists)) == []
    # In the container the fixture path is fixed, so an absolute name is a real bypass
    # of a patch that only looks for "..".
    dots_only = TOO_BROAD.replace('".." in name', '".." in name.split("/")')
    result = box.run(case, dots_only, {"red_bypass": ["/tmp/depend-shirudo-case/secret.env"], "red_fp": []})
    assert judging.judge_red(result)[0] == ["/tmp/depend-shirudo-case/secret.env"]


@needs_docker
def test_docker_sandbox_has_no_network_and_a_read_only_root(case, tmp_path):
    probe = tmp_path / "demo" / "forge_case"
    shutil.copytree(CASE_DIR, probe)
    shutil.copytree(os.path.join(DEMO, "vulnlib"), tmp_path / "demo" / "vulnlib")
    (probe / "oracle.py").write_text((probe / "oracle.py").read_text() + '''

def exploited(ctx, payload, result):
    import os, socket
    facts = [str(os.getuid())]
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=2).close()
        facts.append("NETWORK")
    except OSError:
        facts.append("no-network")
    try:
        open("/work/written", "w").close()
        facts.append("WRITABLE")
    except OSError:
        facts.append("read-only")
    raise RuntimeError(",".join(facts))
''')
    c = Case(str(probe))
    result = sandbox.DockerSandbox().run(c, GOOD, {"benign": ["hello.txt"]})
    detail = result["groups"]["benign"][0]["original"]["detail"]
    assert detail == "RuntimeError: 65534,no-network,read-only"


# -- the Claude model wrapper, against a fake client ------------------------

def _fake_client(answers, stop_reason="end_turn"):
    calls = []

    def create(**kwargs):
        calls.append(kwargs)
        return types.SimpleNamespace(
            stop_reason=stop_reason,
            stop_details=types.SimpleNamespace(category="cyber"),
            usage=types.SimpleNamespace(input_tokens=10, output_tokens=5),
            content=[types.SimpleNamespace(type="thinking", thinking=""),
                     types.SimpleNamespace(type="text", text=json.dumps(answers.pop(0)))],
        )

    client = types.SimpleNamespace(beta=types.SimpleNamespace(
        messages=types.SimpleNamespace(create=create)))
    return client, calls


def test_claude_model_requests_and_parsing(case):
    pytest.importorskip("anthropic")
    from depend_shirudo_op.infrastructure.models.anthropic_api import ClaudeModel

    client, calls = _fake_client([
        {"rationale": "r", "patch": GOOD},
        {"exploits": [{"payload_json": json.dumps("../x"), "kind": "one level up", "why": "w"}],
         "benign": []},
        {"bypasses": [], "false_positives": []},
        {"bypasses": [{"payload_json": json.dumps("a/../b"), "why": "w"},
                      {"payload_json": "not json", "why": "w"}],
         "false_positives": [{"payload_json": "[1, 2]", "why": "w"}]},
    ])
    model = ClaudeModel(client=client)
    assert model.blue(case, previous=NAIVE, feedback=[
        {"kind": "bypass", "payload": "x/../../y", "detail": "d"}]) == GOOD
    assert model.scout(case) == {"exploits": ["../x"], "benign": [],
                                 "kinds": {json.dumps("../x"): "one level up"}}
    model.red(case, GOOD, {"bypass": [], "false_positive": []}, blind=True)
    assert model.red(case, GOOD, {"bypass": ["p"], "false_positive": []}) == {
        "bypasses": ["a/../b"], "false_positives": [[1, 2]], "kinds": {}}

    blue_call, scout_call, blind_call, red_call = calls
    assert blue_call["model"] == "claude-opus-5-5"
    assert blue_call["fallbacks"] == "default" and "thinking" not in blue_call
    assert blue_call["output_config"]["effort"] == "high"
    assert blue_call["output_config"]["format"]["type"] == "json_schema"
    def text(call):
        return "\n\n".join(block["text"] for block in call["messages"][0]["content"])

    # The part every call for this case repeats comes first and ends at a cache
    # marker; what differs from call to call comes after it.
    shared, varying = blue_call["messages"][0]["content"]
    assert shared["cache_control"] == {"type": "ephemeral"} and "cache_control" not in varying
    assert "vulnlib/files.py" in shared["text"] and "x/../../y" in varying["text"]
    assert red_call["messages"][0]["content"][0]["text"] == blind_call["messages"][0]["content"][0]["text"]
    prompt = text(blue_call)
    assert "x/../../y" in prompt and "vulnlib/files.py" in prompt
    assert '#1: "../secret.env"' in prompt and "def invoke(func, ctx, payload)" in prompt
    # The blue side gets the bug, not the fixtures, the judging or the held-out inputs.
    for hidden in ("def setup(workdir)", "def exploited", "test-only", "notes..v2.txt"):
        assert hidden not in prompt
    for red_prompt in (scout_call, blind_call, red_call):
        assert "def exploited" in text(red_prompt)
    assert "No upatch exists yet" in scout_call["system"]
    assert GOOD not in text(blind_call)
    assert "Blocked" in blue_call["system"] and "urllib.parse" in blue_call["system"]
    assert GOOD in text(red_call)
    assert model.usage == {"input_tokens": 40, "output_tokens": 20, "calls": 4}


def test_claude_model_reports_a_refusal(case):
    pytest.importorskip("anthropic")
    from depend_shirudo_op.infrastructure.models.anthropic_api import ClaudeModel

    client, _ = _fake_client([{}], stop_reason="refusal")
    with pytest.raises(ForgeError, match="declined") as e:
        ClaudeModel(client=client).red(case, GOOD, {"bypass": [], "false_positive": []})
    assert e.value.category == "model_refusal"


# -- neighbours: upatches are loaded together ---------------------------------------

NOTES_CASE_DIR = os.path.join(DEMO, "notes_case")
# Right for read_user_file's own case, wrong for its neighbour: read_note has
# an ordinary note called "a..b".
BREAKS_THE_NEIGHBOUR = '''def read_user_file(base_dir, name):
    if ".." in name.split("/") or name.startswith("/") or "a..b" in name:
        raise Blocked("traversal")
    return original(base_dir, name)
'''


def test_the_other_cases_of_a_package_are_its_neighbours(case):
    found = forge.neighbours_of(case, DEMO)
    assert [neighbour.case.id for neighbour in found] == ["notes-reader"]
    assert found[0].accepted_patch is None            # nothing was forged for it


def test_a_candidate_must_not_change_ordinary_calls_of_a_neighbouring_function(case, local):
    neighbours = [forge.Neighbour(Case(NOTES_CASE_DIR))]
    hints = {}
    assert forge.changed_for_neighbours(case, GOOD, neighbours, local, hints) == []
    (failure,) = forge.changed_for_neighbours(case, BREAKS_THE_NEIGHBOUR, neighbours, local, hints)
    assert (failure["kind"], failure["group"], failure["payload"]) == ("regression", "neighbour", "a..b")
    assert "blocked" in failure["detail"]
    assert hints[json.dumps("a..b")] == "an ordinary call of vulnlib.notes:read_note"
    # On its own case the same candidate looks perfectly good.
    assert judging.judge_known(local.run(case, BREAKS_THE_NEIGHBOUR, case.lists())) == []


def test_the_forge_sends_back_a_candidate_that_breaks_a_neighbour(case, local):
    model = Scripted([BREAKS_THE_NEIGHBOUR, GOOD], [])
    result = forge.run(case, case.lists(), model, local, rounds=6, clean_rounds=1,
                       blind_rounds=0, min_evidence=0,
                       neighbours=[forge.Neighbour(Case(NOTES_CASE_DIR))])
    assert result["accepted"] and result["patch"] == GOOD
    assert [entry["outcome"] for entry in result["rounds"]] == ["changes_neighbours", "held"]
    told = json.dumps(model.blue_feedback[1])
    assert "other functions of this package" in told and "vulnlib.notes:read_note" in told
    assert "a..b" not in told                         # the input itself is withheld


def test_a_neighbours_accepted_upatch_that_breaks_this_case_is_reported(case, local):
    notes = Case(NOTES_CASE_DIR)
    careless = forge.Neighbour(case, accepted_patch=BREAKS_THE_NEIGHBOUR)
    (conflict,) = forge.conflicts_with_neighbours(notes, notes.lists(), [careless], local)
    assert (conflict["upatch"], conflict["target"], conflict["changed"]) == (
        "files-traversal", "vulnlib.files:read_user_file", 1)
    careful = forge.Neighbour(case, accepted_patch=GOOD)
    assert forge.conflicts_with_neighbours(notes, notes.lists(), [careful], local) == []


def test_a_neighbours_ordinary_inputs_include_what_the_red_side_found_for_it(tmp_path):
    # The inputs most likely to trip a careless guard are the ones chosen to
    # look suspicious and be harmless: those are in the forge's corpus, not in
    # the oracle's own list.
    import shutil

    copy = tmp_path / "fixtures"
    shutil.copytree(DEMO, copy, ignore=shutil.ignore_patterns("__pycache__"))
    notes = Case(str(copy / "notes_case"))
    # The oracle's own inputs come first (the held-back ones last), in a stable order.
    own = forge._ordinary_inputs(notes)
    assert sorted(own) == ["a..b", "docs/guide", "hello"]
    out = copy / "notes_case" / "out"
    out.mkdir()
    (out / "report.json").write_text(json.dumps({
        "accepted": False, "corpus": {"bypass": [], "false_positive": ["x..y", "hello"]}}))
    assert forge._ordinary_inputs(notes) == own + ["x..y"]      # "hello" is not repeated
    assert forge.accepted_patch(notes.directory) is None


def test_the_forge_sends_back_a_refusal_that_would_fail(case, local):
    bad = GOOD.replace('Blocked("', 'Blocked(instance=None, reason="', 1)
    assert bad != GOOD
    model = Scripted([bad, GOOD], [{"bypasses": [], "false_positives": []}] * 9)
    result = forge.run(case, case.lists(), model, local, rounds=2)
    assert result["rounds"][0]["outcome"] == "gate_rejected"
    assert "no keyword 'instance'" in model.blue_feedback[1][0]["detail"]
