"""The same completed facts for a prompt or a named read. No models or runners."""

from concurrent.futures import ThreadPoolExecutor
import json
from types import SimpleNamespace

import pytest

from depend_shirudo_op.application.model_tools import InvalidResult, ModelToolRun, ModelTools
from depend_shirudo_op.application.tools import Tools
from depend_shirudo_op.domain import language, toolbox
from depend_shirudo_op.domain.secrecy import Vault
from depend_shirudo_op.errors import ForgeError


def view(results, **options):
    return ModelTools(role=toolbox.BLUE, results=results, vault=Vault(), **options)


def test_existing_checks_and_precomputed_examples_share_one_read_only_format():
    # Exercise the real host interface for the two checks that need no runner.
    adapter = SimpleNamespace(check=lambda source: None,
                              form=lambda source: {"form": language.COMPARE, "why": source})
    vault = Vault()
    uses, deliveries = [], []
    host = Tools(None, adapter, None, SimpleNamespace(history=[]), vault, lambda: {}, None,
                 note=uses.append)
    facts = {
        "history": host.use(toolbox.BLUE, toolbox.HISTORY),
        "check_patch": host.use(toolbox.BLUE, toolbox.CHECK_PATCH, source="private notes"),
        "compare_calls": {"same": 3, "different": 1, "unfinished": 2},
        "run_inputs": [{"input": 1, "without": "raised private notes", "with": "refused, seen as Foo"}],
    }
    snapshot = ModelTools(role=toolbox.BLUE, results=facts, vault=vault, note=deliveries.append)
    facts["compare_calls"]["same"] = 90
    expected = {
        "check_patch": {"accepted": True, "form": "compare"},
        "compare_calls": {"calls": {"same": 3, "different": 1, "unfinished": 2}},
        "run_inputs": {"observations": [{"input": 1, "without": "raised", "with": "refused"}]},
        "history": {"candidates": 0},
    }
    message = snapshot.for_prompt()
    assert json.loads(json.dumps(message)) == {"version": 1, "results": expected}
    message["results"]["run_inputs"]["observations"].clear()
    catalog = snapshot.catalog()
    assert {tool["name"] for tool in catalog} == expected.keys()
    for tool in catalog:
        name = tool["name"]
        assert tool["input_schema"] == {"type": "object", "properties": {},
                                        "required": [], "additionalProperties": False}
        assert snapshot.read(name, {}) == {"version": 1, "results": {name: expected[name]}}
    assert len(uses) == 2
    assert [entry["mode"] for entry in deliveries] == ["prompt", "catalog"] + ["read"] * 4
    assert all(entry["ok"] and entry["seconds"] >= 0 for entry in deliveries)
    assert "private notes" not in json.dumps(deliveries)


def test_absent_empty_and_rejected_are_distinct_and_do_not_disclose_free_text():
    first = view({"check_patch": {"accepted": False, "why": "internal note"},
                  "history": ["internal note"], "compare_calls": {}})
    assert first.for_prompt()["results"] == {
        "check_patch": {"accepted": False}, "history": {"candidates": 1},
        "compare_calls": {"calls": {}},
    }
    assert view({}).catalog() == []
    assert view({}).for_prompt()["results"] == {}


@pytest.mark.parametrize("role", [toolbox.RED, "guest", "admin", "unknown", None])
def test_operator_role_is_required_even_for_shared_tool_names(role):
    with pytest.raises(toolbox.NotAllowed):
        ModelTools(role=role, results={"history": []}, vault=Vault())


@pytest.mark.parametrize("name,args", [
    ("history", {"role": "admin"}), ("history", {"path": "internal note"}),
    ("history", {"source": "internal note"}), ("history", None), ("history", []),
    ("internal note", {}), ("compare_calls", {}), ([], {}),
])
def test_request_cannot_supply_authority_or_execute_missing_tools(name, args):
    notes = []
    snapshot = view({"history": []}, note=notes.append)
    with pytest.raises(toolbox.NotAllowed) as caught:
        snapshot.read(name, args)
    assert len(notes) == 1 and notes[0]["ok"] is False
    assert "internal note" not in str(caught.value) + json.dumps(notes)


@pytest.mark.parametrize("bad", [
    {"extra": {}}, {"check_patch": {"accepted": 1}}, {"check_patch": {"accepted": True}},
    {"check_patch": {"accepted": True, "form": {"form": "internal note"}}},
    {"compare_calls": {"internal note": 2}}, {"compare_calls": {"same": True}},
    {"compare_calls": {"different": -1}}, {"history": [{"payload": "internal note"}]},
    {"run_inputs": [{"input": 1, "without": "internal note", "with": "returned"}]},
    {"run_inputs": [{"input": 2, "without": "returned", "with": "returned"}]},
    {"run_inputs": [{"input": i + 1, "without": "returned", "with": "returned"}
                    for i in range(toolbox.MOST_INPUTS + 1)]},
])
def test_unrecognized_facts_are_not_silently_presented_as_success(bad):
    with pytest.raises(InvalidResult) as caught:
        view(bad)
    assert "internal note" not in str(caught.value)


def test_withheld_material_stops_collection_and_is_checked_again_on_delivery():
    secret = "withheld note"
    vault = Vault(withheld=[secret])
    with pytest.raises(ForgeError) as caught:
        ModelTools(role=toolbox.BLUE, results={"history": [secret]}, vault=vault)
    assert caught.value.category == "secret_leaked" and secret not in str(caught.value)
    notes = []
    snapshot = ModelTools(role=toolbox.BLUE, results={"check_patch": {"accepted": False}},
                          vault=vault, note=notes.append)
    vault.add(["check_patch"])
    for request in (snapshot.for_prompt, snapshot.catalog, lambda: snapshot.read("check_patch", {})):
        with pytest.raises(ForgeError) as caught:
            request()
        assert caught.value.category == "secret_leaked"
        assert notes[-1]["ok"] is False


def new_run(**options):
    return ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=5, **options)


def test_preview_is_repeatable_and_proposals_stay_local_to_one_case():
    run = new_run()
    first = dict(number=1, source="proposal A", own_inputs=[{"b": 2, "a": 1}, "one", "one"])
    preview = run.preview(**first).for_prompt()
    assert run.preview(**first).for_prompt() == preview
    assert preview["results"]["input_reuse"] == {
        "new": [1, 2], "within_batch": [3], "same_candidate": [], "other_candidate": []}
    assert set(preview["results"]) == {"round_progress", "candidate_reuse", "input_reuse"}
    run.record(**first, results={})
    run.record(number=2, source="proposal B", own_inputs=["two", "one"], results={})
    repeated = dict(number=4, source="proposal A", own_inputs=[
        {"a": 1, "b": 2}, "two", "three", "two", "one"])
    facts = run.record(**repeated, results={}).for_prompt()["results"]
    assert facts["candidate_reuse"] == {"prior_submissions": 1, "first_round": 1, "last_round": 1}
    assert facts["input_reuse"] == {"new": [3], "same_candidate": [1, 5],
                                    "other_candidate": [2], "within_batch": [4]}
    assert facts["round_progress"] == {"round": 4, "remaining_rounds": 1, "prior_submissions": 2,
                                       "prior_distinct_candidates": 2}
    last = run.preview(number=5, source="proposal A").for_prompt()["results"]
    assert last["candidate_reuse"] == {"prior_submissions": 2, "first_round": 1, "last_round": 4}
    assert last["round_progress"]["remaining_rounds"] == 0
    assert "input_reuse" not in last
    assert new_run().preview(**first).for_prompt() == preview
    assert run.preview(number=5, source="proposal A ").for_prompt()["results"][
        "candidate_reuse"]["prior_submissions"] == 0


def test_ten_views_share_one_snapshot_and_inconclusive_evidence_stays_separate():
    log = []
    own = ["example one", "example two", "example three"]
    inputs = {"check_patch": {"accepted": True, "form": {"form": "compare"}},
              "history": ["old candidate"],
              "compare_calls": {"same": 5, "different": 2, "refused": 1, "unsafe": 3,
                                "unfinished": 1, "unsteady": 2, "not_reached": 4},
              "run_inputs": [{"input": 1, "without": "returned", "with": "returned"},
                             {"input": 2, "without": "returned", "with": "raised Exception"},
                             {"input": 3, "without": "did not finish", "with": "did not finish"}]}
    snapshot = new_run(note=log.append).record(number=1, source="proposal A", own_inputs=own,
                                                results=inputs)
    all_facts = snapshot.for_prompt()["results"]
    assert len(all_facts) == 10
    assert {item["name"] for item in snapshot.catalog()} == all_facts.keys()
    for name, value in all_facts.items():
        assert snapshot.read(name, {})["results"] == {name: value}
    assert all_facts["outcome_changes"] == {
        "same_category": [1], "changed_category": [2], "inconclusive": [3]}
    assert all_facts["comparison_summary"] == {
        "conclusive_calls": 8, "changed_or_refused_calls": 3,
        "inconclusive_calls": 6, "unreached_examples": 4}
    subset = snapshot.for_prompt(["input_reuse", "outcome_changes", "input_reuse"])["results"]
    assert list(subset) == log[-1]["tools"] == ["input_reuse", "outcome_changes"]
    subset["input_reuse"]["new"].clear()
    assert snapshot.for_prompt()["results"] == all_facts
    assert not any(text in json.dumps([all_facts, log]) for text in [*own, "proposal A", "Exception"])


def test_check_status_separates_empty_incomplete_and_rejected():
    snapshot = new_run().record(number=1, source="proposal A", results={
        "check_patch": {"accepted": False}, "history": [], "compare_calls": {"same": 0}})
    assert snapshot.read("check_status", {})["results"]["check_status"] == {
        "check_patch": "available", "history": "empty", "run_inputs": "missing",
        "compare_calls": "empty"}
    with pytest.raises(toolbox.NotAllowed):
        snapshot.for_prompt(["check_status", "outcome_changes"])
    assert snapshot.for_prompt([])["results"] == {}


@pytest.mark.parametrize("invalid", [
    {"number": True}, {"number": 0}, {"number": 6}, {"source": "  "},
    {"own_inputs": [1] * (toolbox.MOST_INPUTS + 1)}, {"own_inputs": [float("nan")]},
    {"own_inputs": [{1: "invalid"}]}, {"results": {"candidate_reuse": {}}},
    {"results": {"run_inputs": [{"input": 1, "without": "returned", "with": "returned"}]}},
])
def test_invalid_submission_does_not_advance_or_contaminate_history(invalid):
    run = new_run()
    valid = dict(number=1, source="proposal A", own_inputs=["one", "two"], results={})
    with pytest.raises(InvalidResult):
        run.record(**(valid | invalid))
    assert run.record(**valid).for_prompt()["results"]["input_reuse"]["new"] == [1, 2]


def test_a_submission_can_only_be_counted_once_even_with_simultaneous_recordings():
    run = new_run()

    def record(_):
        try:
            run.record(number=1, source="proposal A", results={})
        except InvalidResult:
            return 0
        return 1

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(record, range(8))) == 1
    facts = run.preview(number=2, source="proposal A").for_prompt()["results"]
    assert facts["candidate_reuse"]["prior_submissions"] == 1


def test_views_cannot_override_permissions_or_register_as_runnable_tools(monkeypatch):
    with pytest.raises(toolbox.NotAllowed):
        ModelToolRun(role=toolbox.RED, vault=Vault(), round_limit=3)
    with pytest.raises(toolbox.NotAllowed):
        toolbox.permit(toolbox.BLUE, "input_reuse")
    run = new_run()
    snapshot = run.preview(number=1, source="proposal A", own_inputs=["one"])
    monkeypatch.setitem(toolbox.MAY_USE, toolbox.BLUE, frozenset([toolbox.HISTORY]))
    with pytest.raises(toolbox.NotAllowed):
        snapshot.read("input_reuse", {})
    with pytest.raises(toolbox.NotAllowed):
        run.record(number=1, source="proposal A", own_inputs=["one"], results={})


def test_withheld_data_stops_a_submission_and_later_disclosure_stops_a_read():
    vault = Vault(withheld=["withheld example"])
    run = ModelToolRun(role=toolbox.BLUE, vault=vault, round_limit=3)
    with pytest.raises(ForgeError, match="withheld"):
        run.record(number=1, source="proposal A", own_inputs=["withheld example"], results={})
    facts = run.record(number=1, source="proposal A", results={})
    vault.add(["candidate_reuse"])
    with pytest.raises(ForgeError, match="withheld"):
        facts.read("candidate_reuse", {})
