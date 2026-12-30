"""Formal R1 obligations and independent offline checks against the Python slot."""

from itertools import product
import json

import pytest

from depend_shirudo.domain.guard_slot import GuardBlocked, GuardSlot
from depend_shirudo_op.application.model_tools import InvalidResult, ModelToolRun
from depend_shirudo_op.domain import toolbox
from depend_shirudo_op.domain.r1_verification import R1Contract
from depend_shirudo_op.domain.secrecy import Vault
from depend_shirudo_op.errors import ForgeError
from depend_shirudo_spec.adapter import policy_bytes
from depend_shirudo_spec.errors import TreeError


def contract(before, mode):
    return R1Contract(reference_mode=before[0], reference_payload=policy_bytes(*before[1:]),
                      candidate_mode=mode)


def source(limit, prefix):
    return policy_bytes(limit, prefix).decode()


def test_prefix_longer_than_allowed_size_is_redundant():
    report = contract(("enforce", 1, "AA"), "enforce").verify(source(1, "AB"))
    assert set(report["properties"].values()) == {"proved"}
    assert report["differences"] == {}


def test_different_observations_can_still_preserve_every_call():
    report = contract(("off", 0, "-"), "observe").verify(source(4096, "A"))
    assert report["properties"] == {"same_decisions": "counterexample",
                                    "same_original_calls": "proved",
                                    "preserves_original_calls": "proved"}
    assert report["differences"]["same_decisions"] == {"before": "pass", "after": "would_block"}


def test_strict_limit_and_case_sensitive_prefixes_are_distinguishable():
    check = contract(("enforce", 4096, "Example"), "enforce")
    for proposal in (source(4095, "Example"), source(4096, "example")):
        report = check.verify(proposal)
        assert set(report["properties"].values()) == {"counterexample"}
        assert report["differences"]["preserves_original_calls"] == {"before": "pass", "after": "blocked"}


@pytest.mark.parametrize("proposal", [
    "unsupported source", "{}", source(0, "-"), " " * 513, "\ud800",
    '{"op":"guard","limit":true,"prefix":"A"}',
    '{"op":"guard","limit":1,"limit":2,"prefix":"A"}',
    '{"op":"guard","limit":1,"prefix":"A","extra":true}',
])
def test_out_of_scope_or_bad_proposal_cannot_receive_a_proof(proposal):
    report = contract(("enforce", 2, "A"), "enforce").verify(proposal)
    assert set(report["properties"].values()) == {"unknown"}
    assert report["classes_checked"] == 0 and not report["differences"]


def test_invalid_reference_is_an_operator_configuration_error():
    with pytest.raises(TreeError):
        contract(("off", 7, "Demo"), "observe")
    with pytest.raises(TreeError):
        contract(("unknown", 7, "Demo"), "observe")
    with pytest.raises(ValueError):
        contract(("off", 0, "-"), "unknown")


def _runtime(rule, labels):
    events = []
    slot = GuardSlot(on_decision=events.append)
    slot.apply(1, *rule)
    observed = []
    for label in labels:
        calls = []
        try:
            slot.call(label, lambda: calls.append(1))
        except GuardBlocked:
            pass
        observed.append((events[-1].decision, len(calls)))
    return observed


def test_all_small_rule_pairs_against_real_slot_decisions_and_invocations():
    # Here every prefix is at most two characters and both limits at most three.
    # This finite set realizes all relevant classes, plus multibyte examples.
    labels = ["".join(chars) for n in range(5) for chars in product("AB.", repeat=n)]
    labels.extend(["é", "星", "🌟", "A星", "Aé", "星空"])
    rules = [("off", 0, "-"), *product(("observe", "enforce"), (1, 2, 3), ("A", "AA", "AB", "B"))]
    observations = {rule: _runtime(rule, labels) for rule in rules}
    for first, second in product(rules, repeat=2):
        report = contract(first, second[0]).verify(source(*second[1:]))
        pairs = list(zip(observations[first], observations[second]))
        holds = {
            "same_decisions": all(a[0] == b[0] for a, b in pairs),
            "same_original_calls": all(a[1] == b[1] for a, b in pairs),
            "preserves_original_calls": all(a[1] <= b[1] for a, b in pairs),
        }
        assert report["properties"] == {
            name: "proved" if ok else "counterexample" for name, ok in holds.items()
        }, (first, second)
        assert 1 <= report["classes_checked"] <= 9
        for change in report["differences"].values():
            assert (change["before"], change["after"]) in {(a[0], b[0]) for a, b in pairs}


def test_operator_binds_proof_to_exact_source_without_disclosing_inputs_or_caching_a_decision():
    log = []
    check = contract(("enforce", 4, "ExamplePrivate"), "enforce")
    run = ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=2, note=log.append, r1_contract=check)
    name = "formal_verification"
    proposal = source(4, "ExamplePrivate")
    preview = run.preview(number=1, source=proposal)
    assert name in {entry["name"] for entry in preview.catalog()}
    result = preview.read(name, {})["results"][name]
    assert set(result["properties"].values()) == {"proved"}
    with pytest.raises(InvalidResult):
        run.record(number=1, source=proposal, results={name: result})
    current = run.record(number=1, source=source(3, "ExamplePrivate"), results={})
    changed = current.for_prompt([name])["results"][name]
    assert changed["properties"]["same_decisions"] == "counterexample"
    assert "ExamplePrivate" not in json.dumps([log, result, changed])
    with pytest.raises(toolbox.NotAllowed):
        current.read(name, {"source": proposal})
    ordinary = ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=2)
    with pytest.raises(toolbox.NotAllowed):
        ordinary.preview(number=1, source=proposal).read(name, {})


def test_reference_must_be_public_and_permission_is_rechecked(monkeypatch):
    check = R1Contract(reference_mode="observe", candidate_mode="observe",
                       reference_payload=b'{"op":"guard","limit":2,"prefix":"Private\\u0041"}')
    hidden = ModelToolRun(role=toolbox.BLUE, vault=Vault(withheld=["PrivateA"]),
                          round_limit=1, r1_contract=check)
    with pytest.raises(ForgeError, match="withheld"):
        hidden.preview(number=1, source=source(5, "B"))
    run = ModelToolRun(role=toolbox.BLUE, vault=Vault(), round_limit=1, r1_contract=check)
    preview = run.preview(number=1, source=source(5, "B"))
    monkeypatch.setitem(toolbox.MAY_USE, toolbox.BLUE, frozenset([toolbox.HISTORY]))
    with pytest.raises(toolbox.NotAllowed):
        preview.read("formal_verification", {})
