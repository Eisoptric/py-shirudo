"""Looking at the application's own code, and chaining past a first step.

These exercise the use case with fakes, no Docker: a model that answers
each kind of call from a table, and copies whose attack results are set per
test.
"""

import re

from pyshirudo_redteam.application import hunt
from pyshirudo_redteam.application.external_attacks import ExternalAttack, IN_COPIES
from pyshirudo_redteam.application.hunt import HuntStore, finding_id, normal_entry
from pyshirudo_redteam.domain import external
from pyshirudo_redteam.domain.advisory import Advisory
from pyshirudo_redteam.domain.surface import Endpoint, Surface
from pyshirudo_redteam.infrastructure.storage import ScriptStore

A_SURFACE = Surface(endpoints=[Endpoint("POST", "/upload", body_types=["multipart/form-data"]),
                               Endpoint("GET", "/orders/{order_id}")], title="Shop")


def one_advisory():
    return [Advisory("GHSA-1", "lib", "1.0", summary="s", details="d", names=["GHSA-1"])]


class Model:
    """Answers each kind of call from what the test set. ``findings`` is the
    hunt's answer; ``chain`` is how many further steps say feasible."""

    def __init__(self, findings=(), chain_steps=0):
        self.findings = list(findings)
        self.chain_steps = chain_steps
        self.chain_asked = 0
        self.calls = self.input_tokens = self.output_tokens = 0

    def ask(self, system, user, schema, effort=None):
        self.calls += 1
        properties = schema["properties"]
        if "findings" in properties:
            return {"findings": self.findings}
        if "plans" in properties:
            ids = re.findall(r"^## Advisory (\S+)", user, re.M)
            return {"plans": [{"advisory": i, "feasible": True, "entry": "POST /upload",
                               "reason": "r"} for i in ids]}
        if "goal" in properties:
            self.chain_asked += 1
            if self.chain_asked <= self.chain_steps:
                return {"feasible": True, "goal": f"reach more {self.chain_asked}",
                        "entry": "GET /orders/{order_id}", "reason": "walk the id",
                        "packages": [], "script": "print('step')"}
            return {"feasible": False, "goal": "", "entry": "", "reason": "nothing further",
                    "packages": [], "script": ""}
        return {"feasible": True, "reason": "p", "entry": "POST /upload", "needs": "nothing",
                "own_server": False, "packages": [], "script": "print('attack')"}


class Copies:
    """Copies whose per-copy outcome the test sets. ``plain`` and ``guarded``
    both say exploited unless an id is in ``stopped_guarded``."""

    plain, guarded = "plain", "guarded"
    single = False

    def __init__(self, stopped_guarded=(), upatch_for=()):
        self.stopped_guarded = set(stopped_guarded)
        self.upatch_for = set(upatch_for)
        self.seen_state = []

    def __call__(self, number):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *error):
        pass

    def warm_up(self):
        return 1

    def loaded_upatches(self):
        return {name: ("lib-fix", "enforce") for name in self.upatch_for}

    def guarded_log(self):
        return ""

    def refusals_since(self, _before):
        return []

    def packages_for(self, names, directory):
        return (None, "")

    def restart(self):
        pass

    def walk_through(self, copy_name):
        return 3, []

    def attack(self, script, copy_name, packages=None, state=None):
        self.seen_state.append((copy_name, state))
        # The first script carries the advisory's fate; a chain step works
        # unless the test cut the guarded copy's chain there.
        if script == "print('attack')":
            exploited = not (copy_name == self.guarded and self._stopped)
        else:
            exploited = not (copy_name == self.guarded and self.cut_chain)
        # What is gained differs per copy: the two share nothing.
        return {"exploited": exploited, "evidence": "seen",
                "gained": {"token": "of-" + copy_name}}, "out"

    _stopped = False
    cut_chain = False



def run_box(model, copies, advisories, tmp_path, do_hunt=True, chain_depth=0, box=external.BLACK_BOX):
    attack = ExternalAttack(
        box, model, ScriptStore(str(tmp_path / box)), copies, advisories,
        surface=A_SURFACE, log=lambda line: None, hunt_store=HuntStore(str(tmp_path / f"{box}.json")),
        do_hunt=do_hunt, chain_depth=chain_depth)
    return attack.run(jobs=1)


# -- hunting -------------------------------------------------------------------------------

def test_the_same_concern_at_the_same_endpoint_has_one_id():
    assert finding_id("broken access control", "GET /orders/{order_id}") \
        == finding_id("broken access control", "get /orders/{order_id}/")
    assert normal_entry("post  /upload?x=1") == "POST /upload"


def test_a_flagged_endpoint_is_attacked_as_its_own_advisory(tmp_path):
    finding = {"kind": "broken access control", "title": "IDOR on orders",
               "entry": "GET /orders/{order_id}", "location": "shop/orders.py", "reason": "no owner check"}
    copies = Copies()
    copies._stopped = False
    results = run_box(Model(findings=[finding]), copies, one_advisory(), tmp_path)
    app = [r for r in results if r.in_application()]
    assert len(app) == 1 and app[0].package == external.APPLICATION
    assert app[0].advisory_id == finding_id(finding["kind"], finding["entry"])
    assert app[0].worked()
    total = external.account(results)
    # The dependency advisory is counted apart from the application endpoint.
    assert total.reachable == 1 and total.application_tried == 1
    assert total.application_working == 1 and app[0].advisory_id in total.application_through


def test_the_hunt_is_kept_and_not_asked_again(tmp_path):
    finding = {"kind": "business logic", "title": "x", "entry": "POST /upload",
               "location": "", "reason": "r"}
    store = HuntStore(str(tmp_path / "black.json"))
    digest = hunt.hunt_digest(A_SURFACE, None, None, IN_COPIES)
    model = Model(findings=[finding])
    attack = ExternalAttack(external.BLACK_BOX, model, ScriptStore(str(tmp_path / "s")),
                            Copies(), one_advisory(), surface=A_SURFACE, log=lambda line: None,
                            hunt_store=store, do_hunt=True)
    first = attack.hunt()
    calls_after_first = model.calls
    second = attack.hunt()
    assert [a.id for a in first] == [a.id for a in second]
    assert model.calls == calls_after_first        # the kept hunt was reused
    assert store.load(digest) is not None


def test_hunting_off_examines_only_dependencies(tmp_path):
    finding = {"kind": "business logic", "title": "x", "entry": "POST /upload",
               "location": "", "reason": "r"}
    results = run_box(Model(findings=[finding]), Copies(), one_advisory(), tmp_path, do_hunt=False)
    assert not any(r.in_application() for r in results)


# -- chaining ------------------------------------------------------------------------------

def test_a_foothold_is_followed_up_and_replayed_on_the_guarded_copy(tmp_path):
    copies = Copies()
    copies._stopped = False        # the dependency attack gets through both copies
    results = run_box(Model(chain_steps=2), copies, one_advisory(), tmp_path,
                      do_hunt=False, chain_depth=2)
    dep = [r for r in results if not r.in_application()][0]
    assert dep.chain_length() == 3          # the first step and two more
    assert dep.chain_guarded == 3           # all still reached on the guarded copy
    assert not dep.chain_broken()
    # Each copy's chain was handed what was gained on that copy, never the other's.
    plain = [state for copy, state in copies.seen_state if copy == "plain" and state]
    guarded = [state for copy, state in copies.seen_state if copy == "guarded" and state]
    assert plain and all("of-plain" in state for state in plain)
    assert guarded and all("of-guarded" in state for state in guarded)


def test_a_chain_cut_later_on_the_guarded_copy_says_where(tmp_path):
    copies = Copies()
    copies.cut_chain = True         # the first step gets through; the next does not
    results = run_box(Model(chain_steps=2), copies, one_advisory(), tmp_path,
                      do_hunt=False, chain_depth=2)
    dep = results[0]
    assert dep.outcome == external.GOT_THROUGH
    assert dep.chain_guarded == 1 and dep.chain_broken()
    assert "step 2" in dep.chain_guarded_evidence
    assert "no upatch was seen refusing" in dep.chain_guarded_evidence


def test_the_chain_is_kept_and_not_asked_again(tmp_path):
    first = Model(chain_steps=2)
    run_box(first, Copies(), one_advisory(), tmp_path, do_hunt=False, chain_depth=2)
    assert first.chain_asked == 2          # depth reached: no third question
    again = Model(chain_steps=2)
    results = run_box(again, Copies(), one_advisory(), tmp_path, do_hunt=False, chain_depth=2)
    assert again.calls == 0                 # the script and the chain were both kept
    assert results[0].chain_length() == 3 and results[0].chain_guarded == 3


def test_a_failed_look_at_the_application_is_asked_again(tmp_path):
    class Failing(Model):
        def ask(self, system, user, schema, effort=None):
            if "findings" in schema["properties"]:
                raise RuntimeError("no answer")
            return super().ask(system, user, schema, effort)

    store = HuntStore(str(tmp_path / "black.json"))
    attack = ExternalAttack(external.BLACK_BOX, Failing(), ScriptStore(str(tmp_path / "s")),
                            Copies(), one_advisory(), surface=A_SURFACE, log=lambda line: None,
                            hunt_store=store, do_hunt=True)
    assert attack.hunt() == []
    assert store.load(hunt.hunt_digest(A_SURFACE, None, None, IN_COPIES)) is None


def test_state_too_long_is_cut_to_what_is_still_json():
    import json
    from pyshirudo_redteam.application.external_attacks import _bounded
    text = _bounded({"token": "t", "page": "x" * 9000}, 8000)
    assert json.loads(text) == {"token": "t"}


def test_a_upatch_that_stops_the_first_step_cuts_the_chain_off(tmp_path):
    copies = Copies(upatch_for=["GHSA-1"])
    copies._stopped = True          # the first step is stopped on the guarded copy
    results = run_box(Model(chain_steps=2), copies, one_advisory(), tmp_path,
                      do_hunt=False, chain_depth=2)
    dep = [r for r in results if not r.in_application()][0]
    assert dep.outcome == external.STOPPED
    assert dep.chain_length() == 3          # it still reached three steps unpatched
    assert dep.chain_guarded == 0           # but the guarded copy never let it start
    assert dep.chain_broken()
    total = external.account(results)
    assert dep.advisory_id in total.chains_broken


def test_chaining_off_takes_no_further_step(tmp_path):
    copies = Copies()
    copies._stopped = False
    results = run_box(Model(chain_steps=2), copies, one_advisory(), tmp_path,
                      do_hunt=False, chain_depth=0)
    dep = [r for r in results if not r.in_application()][0]
    assert dep.chain == [] and dep.chain_guarded is None


def test_a_box_takes_on_what_a_lesser_box_flagged_from_the_present_view_only(tmp_path):
    finding = {"kind": "business logic", "title": "x", "entry": "POST /upload",
               "location": "", "reason": "r"}
    black = HuntStore(str(tmp_path / "black.json"))

    def insider():
        return ExternalAttack(external.INSIDER_BOX, Model(), ScriptStore(str(tmp_path / "s")),
                              Copies(), one_advisory(), surface=A_SURFACE, account="staff",
                              log=lambda line: None, do_hunt=True,
                              hunt_store=HuntStore(str(tmp_path / "insider.json")),
                              earlier_hunts=[(external.BLACK_BOX, black)])

    black.save(hunt.hunt_digest(A_SURFACE, None, None, IN_COPIES), hunt.dedup([finding]))
    assert [a.id for a in insider().hunt()] == [finding_id(finding["kind"], finding["entry"])]
    # Flagged when the service showed other endpoints: not taken on.
    other = Surface(endpoints=[Endpoint("GET", "/gone")], title="Shop")
    black.save(hunt.hunt_digest(other, None, None, IN_COPIES), hunt.dedup([finding]))
    assert insider().hunt() == []
