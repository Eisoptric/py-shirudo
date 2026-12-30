"""The forge with a language that is not Python.

``Rules`` is a toy. A function is a line of text, a upatch is a list of words
to refuse, and nothing is imported, forked or installed. If the forge runs a
case of it from start to end, what it needs of a language is what
``domain/language.py`` says and no more.
"""

import types

import pytest

from depend_shirudo_op.application import forge
from depend_shirudo_op.application.keep_best import KeepBest
from depend_shirudo_op.domain.language import COMPARE, REFUSE_OR_ORIGINAL, Language, Rejected
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_op.infrastructure import languages


class RulesCase:
    """What the forge reads of a case. The flaw: a line with ``;`` runs."""

    language = "rules"
    id, target, package, version = "rules-1", "shell:run", "shell", "1"
    directory, pythonpath = "/nowhere", ()
    advisory, target_source, fix_diff, reached_by = "a separator starts a command", "run", None, []

    def lists(self):
        return {"benign": ["list files", "say hi"], "benign_held": ["print the report"],
                "exploits": ["list ; drop"]}

    def blue_view(self):
        return {"payload_description": "a line", "invoke": "run <line>",
                "benign": self.lists()["benign"], "exploits": self.lists()["exploits"]}

    def reference(self):
        return None


class RulesRunner:
    name = "in-this-process"

    def run(self, case, source, payloads, patch_target=None, compare=False):
        def call(line, refused):
            if any(word in line for word in refused):
                return {"kind": "blocked", "detail": "refused", "reached": True}
            return {"kind": "returned", "value": line, "exploited": ";" in line, "reached": True}

        words = source.split()[1:] if source else ()
        if compare:
            return {"comparison": {"calls": {"same": sum(map(len, payloads.values()))}}}
        return {"install_error": None, "perf": None, "groups": {
            group: [{"payload": line, "original": call(line, ()), "patched": call(line, words)}
                    for line in some] for group, some in payloads.items()}}


class Rules(Language):
    name = "rules"

    def runner(self, options):
        return RulesRunner()

    def check(self, source):
        if not source.startswith("refuse "):
            raise Rejected("a upatch starts with 'refuse'")

    def form(self, source):
        form = COMPARE if "rewrite" in source else REFUSE_OR_ORIGINAL
        return {"form": form, "why": [], "unread": []}


@pytest.fixture
def rules(monkeypatch):
    monkeypatch.setitem(languages.KNOWN, "rules", Rules)
    return RulesCase()


def scripted(blues, reds):
    blues, reds = list(blues), list(reds)
    return types.SimpleNamespace(
        blue=lambda case, previous=None, feedback=None: blues.pop(0),
        improve=lambda case, handover=None: {"patch": blues.pop(0), "inputs": ["my own line"]},
        red=lambda *a, **k: reds.pop(0),
        exam=lambda case, corpus: {"exploits": ["x ; y"], "benign": ["x y"]})


def attacks(name):
    return {"bypasses": [f"{name} {n} ; drop" for n in range(3)],
            "false_positives": [f"{name} {n} times" for n in range(3)]}


@pytest.mark.parametrize("loop", [forge.Forge, KeepBest])
def test_another_language_runs_through_the_whole_forge(rules, loop):
    model = scripted(["block everything", "refuse drop", "refuse ;"],
                     [{"bypasses": ["list ; erase"], "false_positives": []},
                      attacks("first"), attacks("second")])
    result = forge.run(rules, rules.lists(), model, Rules().runner(None), loop=loop,
                       blind_rounds=0, samples={"bypass": [], "false_positive": []})
    assert result["accepted"] and result["patch"] == "refuse ;"
    assert [entry["outcome"] for entry in result["rounds"]] == [
        "gate_rejected", "broken_by_red", "held", "held"]
    compared = forge.compare_answers(rules, rules.lists(), result["patch"], [],
                                     Rules().runner(None))
    assert compared["form"] == REFUSE_OR_ORIGINAL and compared["calls"] == {"same": 3}


def test_a_language_nobody_wrote_an_adapter_for_is_refused():
    with pytest.raises(ForgeError) as error:
        languages.named("cobol")
    assert error.value.category == "language_unknown"
