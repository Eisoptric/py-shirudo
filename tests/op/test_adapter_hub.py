"""Exercise the single Operator with two independent temporary test enrollments."""

import base64
import hashlib
import json
from types import SimpleNamespace

import pytest

from depend_shirudo_op.application import adapters
from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TreeError, TrustError


NODE = "payment"
PYTHON = "recommendation"
BINDINGS = {
    NODE: dict(service=NODE, runtime="node", build_sha256="a" * 64, target="product.label"),
    PYTHON: dict(service=PYTHON, runtime="cpython", build_sha256="b" * 64, target="product.label"),
}
TOKENS = {NODE: "n" * 32, PYTHON: "p" * 32}
GUARD = adapter.policy_bytes(6, "Demo")
OTHER = adapter.policy_bytes(8, "Example")
OFF = adapter.policy_bytes(0, "-")


class FakeVerifier:
    """A test fixture may authorize exact bytes. No test creates a signature."""

    def __init__(self):
        self.accepted = set()

    def verify(self, document, signature):
        if document not in self.accepted or signature != b"fixture-only":
            raise TrustError("fixture does not approve this document")
        return "fixture"


class Setup:
    def __init__(self, path, monkeypatch):
        self.hub = adapters.AdapterHub(path)
        self.now = 1000
        self.counter = 0
        self.verifier = FakeVerifier()
        self.enrollments = self.hub.root / "enrollments"
        self.enrollments.mkdir(parents=True)
        for name, binding in BINDINGS.items():
            enrollment = dict(build_sha256=binding["build_sha256"], target=binding["target"],
                              report_token_sha256=hashlib.sha256(TOKENS[name].encode()).hexdigest())
            (self.enrollments / (name + ".json")).write_text(json.dumps(enrollment))

        def trusted(directory):
            assert directory == self.hub.root / "trusted"
            return self.verifier

        monkeypatch.setattr(adapters.MLDSAVerifier, "from_dir", staticmethod(trusted))
        monkeypatch.setattr(adapters, "time", SimpleNamespace(time=lambda: self.now))

    def envelope(self, service=NODE, generation=1, mode="observe", payload=GUARD, **binding):
        document = adapter.manifest_bytes(**(BINDINGS[service] | binding), generation=generation,
                                          mode=mode, payload=payload)
        self.verifier.accepted.add(document)
        fields = dict(manifest=document, signature=b"fixture-only", payload=payload)
        return json.dumps({k: base64.b64encode(v).decode() for k, v in fields.items()}).encode()

    def report(self, service=NODE, **fields):
        self.counter += 1
        doc = dict(**BINDINGS[service], schema=2, generation=1, mode="observe", instance="one",
                   boot_id="start", seq=self.counter, payload_sha256=hashlib.sha256(GUARD).hexdigest(),
                   calls=0, would_block=0, faults=0, synthetic=False, packages=[])
        return doc | fields

    def acknowledge(self, service=NODE, **fields):
        self.hub.accept(service, self.report(service, **fields))

    def queue(self, service=NODE):
        observe = self.envelope(service)
        enforce = self.envelope(service, 2, "enforce")
        assert self.hub.publish(service, observe) == "published"
        assert self.hub.publish(service, enforce) == "pending"
        return observe, enforce

    def row(self, service=NODE, targets=()):
        rows = self.hub.view(targets, self.now)["services"]
        return next(r for r in rows if r["service"] == service)

    def observe_for_900_seconds(self, *services, calls, **fields):
        start = self.now
        for elapsed in range(0, 901, 45):
            self.now = start + elapsed
            for service in services:
                self.acknowledge(service, calls=calls, **fields)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    return Setup(tmp_path, monkeypatch)


def test_method_enrollment_preserves_the_published_body_during_observation(setup):
    s = setup
    path = s.enrollments/(NODE+".json")
    first = adapter.method_bytes(1)
    proposal = s.envelope(payload=first, format=adapter.METHOD_FORMAT)
    with pytest.raises(TreeError):
        s.hub.publish(NODE, proposal)
    path.write_text(json.dumps(json.loads(path.read_text()) | {"format": adapter.METHOD_FORMAT}))
    assert s.hub.publish(NODE, proposal) == "published"
    with pytest.raises(TreeError):
        s.hub.publish(NODE, s.envelope(generation=2))
    with pytest.raises(ValueError):
        s.hub.publish(NODE, s.envelope(generation=2, payload=adapter.method_bytes(2, 1),
                                       format=adapter.METHOD_FORMAT))
    assert s.hub.read(NODE) == proposal
    with pytest.raises(ValueError):
        s.hub.publish(NODE, s.envelope(generation=2, mode="enforce", payload=adapter.method_bytes(2),
                                       format=adapter.METHOD_FORMAT))
    assert s.hub.publish(NODE, s.envelope(generation=2, mode="enforce", payload=first,
                                         format=adapter.METHOD_FORMAT)) == "pending"
    s.observe_for_900_seconds(NODE, calls=300, payload_sha256=hashlib.sha256(first).hexdigest())
    s.hub.advance()
    assert s.row()["method_variant"] == 1
    with pytest.raises(ValueError):
        s.hub.publish(NODE, s.envelope(generation=3, payload=adapter.method_bytes(2),
                                       format=adapter.METHOD_FORMAT))
    assert s.hub.publish(NODE, s.envelope(generation=3, payload=adapter.method_bytes(2, 1),
                                         format=adapter.METHOD_FORMAT)) == "published"
    assert s.row()["method_variant"] == 1 and s.row()["method_candidate"] == 2


def test_old_lab_result_does_not_claim_method_replacement(setup):
    row = dict(runtime="node", verified=True, checks=44)
    def recorded():
        setup.hub.lab.path.write_text(json.dumps(dict(schema=1, finished=setup.now, results=[row])))
        return next(r for r in setup.hub.lab.view()[1] if r["runtime"] == "node")
    assert recorded()["method_checks"] == 0
    row.update(checks=79, method_checks=35)
    assert recorded()["method_checks"] == 35
    row.update(verified=False)
    assert recorded()["method_checks"] == 0


def test_observe_queue_restart_advance_confirm_and_withdraw(setup, tmp_path):
    s = setup
    observe, enforce = s.queue()
    initial = s.row()
    assert initial["pending"] and not initial["live_verified"] and initial["desired_generation"] == 1
    assert s.hub.read(NODE) == observe
    s.observe_for_900_seconds(NODE, calls=299)
    s.hub.advance()
    assert s.hub.read(NODE) == observe
    assert s.row()["calls"] == 299
    s.acknowledge(calls=300)
    s.hub = adapters.AdapterHub(tmp_path)
    s.hub.advance()
    assert s.hub.read(NODE) == enforce
    row = s.row()
    assert (row["generation"], row["desired_generation"]) == (1, 2)
    assert not row["pending"] and not row["live_verified"]
    s.acknowledge(generation=2, mode="enforce")
    row = s.row()
    assert row["live_verified"] and row["mode"] == "enforce" and row["installed"] == 1
    s.now += 61
    assert not s.row()["live_verified"]
    withdrawal = s.envelope(NODE, 3, "off", OFF)
    assert s.hub.publish(NODE, withdrawal) == "published"
    s.acknowledge(generation=3, mode="off", payload_sha256=hashlib.sha256(OFF).hexdigest())
    row = s.row()
    assert row["mode"] == "off" and not row["installed"] and not row["live_verified"]
    with pytest.raises(TreeError):
        s.hub.publish(NODE, enforce)
    assert s.hub.read(NODE) == withdrawal


def test_no_early_enforcement_and_no_enforcement_without_prior_approval(setup):
    s = setup
    observe, enforce = s.queue()
    python = s.envelope(PYTHON)
    assert s.hub.publish(PYTHON, python) == "published"
    start = s.now
    for elapsed in [*range(0, 900, 45), 899]:
        s.now = start + elapsed
        for name in BINDINGS:
            s.acknowledge(name, calls=300)
    s.hub.advance()
    assert s.hub.read(NODE) == observe
    s.now += 1
    s.hub.advance()
    assert s.hub.read(NODE) == enforce and s.hub.read(PYTHON) == python
    assert s.hub.publish(PYTHON, s.envelope(PYTHON, 2, "enforce")) == "published"


def test_two_services_do_not_pool_counts_or_override_v1(setup, tmp_path):
    s = setup
    legacy = tmp_path / "tree" / "tree.json"
    legacy.parent.mkdir()
    legacy.write_bytes(b"legacy sentinel")
    targets = [dict(service="otel-recommendation", online=True)]
    before = json.dumps(targets)
    assert s.row(PYTHON, targets)["online"] == 1
    assert not s.row(PYTHON, targets)["live_verified"]
    node, queued = s.queue()
    python, _ = s.queue(PYTHON)
    s.observe_for_900_seconds(NODE, PYTHON, calls=150)
    s.hub.advance()
    assert s.hub.read(NODE) == node and s.hub.read(PYTHON) == python
    assert s.row(PYTHON, targets)["instances"] == 1
    s.acknowledge(NODE, calls=300)
    s.hub.advance()
    assert s.hub.read(NODE) == queued and s.hub.read(PYTHON) == python
    assert s.row(PYTHON)["pending"] and s.row(PYTHON)["calls"] == 150
    assert json.dumps(targets) == before and legacy.read_bytes() == b"legacy sentinel"
    view = s.hub.view(targets, s.now)
    assert (view["minimum_calls"], view["minimum_seconds"]) == (300, 900)
    assert len(view["services"]) == 17 and len(view["runtimes"]) == 10


def test_service_credentials_do_not_cross_bindings(setup):
    s = setup
    token = "Bearer " + TOKENS[NODE]
    assert s.hub.authorized(NODE, token)
    assert not s.hub.authorized(PYTHON, token)
    assert not s.hub.authorized(NODE, TOKENS[NODE])
    assert not s.hub.authorized("unknown", token)
    assert not s.hub.authorized("ad", token)
    assert s.hub.read("ad") is None
    (s.enrollments / "payment.json").write_text("{}")
    assert not s.hub.authorized(NODE, token)


@pytest.mark.parametrize("change", [
    dict(service=PYTHON), dict(runtime="cpython"), dict(target="wrong"),
    dict(build_sha256="c" * 64), dict(mode="enforce"), dict(generation=2),
    dict(payload_sha256="c" * 64), dict(calls=True), dict(seq=0),
])
def test_rejected_acknowledgment_cannot_change_evidence(setup, change):
    s = setup
    s.queue()
    s.acknowledge(calls=5)
    before = s.row()
    with pytest.raises(ValueError):
        s.hub.accept(NODE, s.report(calls=6) | change)
    assert s.row() == before


def test_only_current_reports_and_revisions_are_accepted(setup):
    s = setup
    with pytest.raises(ValueError):
        s.acknowledge()
    with pytest.raises(ValueError):
        s.acknowledge(generation=0, mode="off")
    doc = s.report(generation=0, mode="off", payload_sha256="0"*64)
    s.hub.accept(NODE, doc)
    assert not s.row()["live_verified"]
    observe, _ = s.queue()
    doc = s.report(calls=7)
    s.hub.accept(NODE, doc)
    with pytest.raises(ValueError):
        s.hub.accept(NODE, doc)
    with pytest.raises(TreeError):
        s.hub.publish(NODE, observe)
    replacement = s.envelope(generation=2, payload=OTHER)
    s.hub.publish(NODE, replacement)
    assert not s.row()["pending"] and not s.row()["live_verified"]
    with pytest.raises(ValueError):
        s.acknowledge(calls=300)
    s.hub.advance()
    assert s.hub.read(NODE) == replacement


def test_publications_must_match_enrollment_and_approved_observation(setup):
    s = setup
    with pytest.raises(ValueError):
        s.hub.publish(NODE, s.envelope(NODE, 1, "enforce"))
    observe, _ = s.queue()
    for wrong in (s.envelope(PYTHON, 2), s.envelope(generation=2, runtime="jvm"),
                  s.envelope(generation=2, target="other"), s.envelope(generation=2, build_sha256="b"*64)):
        with pytest.raises(TreeError):
            s.hub.publish(NODE, wrong)
    for wrong in (s.envelope(NODE, 2, "enforce", OTHER), s.envelope(NODE, 3, "enforce")):
        with pytest.raises(ValueError):
            s.hub.publish(NODE, wrong)
    assert s.hub.read(NODE) == observe and s.row()["pending"]


@pytest.mark.parametrize("field", ["faults", "would_block"])
def test_hold_blocks_pending_and_immediate_enforcement(setup, field):
    s = setup
    observe, enforce = s.queue()
    s.observe_for_900_seconds(NODE, calls=300, **{field: 1})
    assert s.hub.publish(NODE, enforce) == "pending"
    s.hub.advance()
    assert s.hub.read(NODE) == observe and s.row()["held"]
    assert not s.row()["live_verified"]
    assert s.hub.publish(NODE, s.envelope(NODE, 2, "off", OFF)) == "published"
    assert not s.row()["pending"]


def test_synthetic_reports_and_legacy_targets_are_not_v2_receipts(setup):
    s = setup
    observe, _ = s.queue(PYTHON)
    s.observe_for_900_seconds(PYTHON, calls=300, synthetic=True)
    s.hub.advance()
    assert s.hub.read(PYTHON) == observe
    row = s.row(PYTHON, [dict(service="otel-recommendation", online=True)])
    assert row["online"] == 1 and row["installed"] == 0
    assert not row["live_verified"] and not row["calls"]


def test_pending_reverified_at_promotion_and_active_reverified_at_read(setup):
    s = setup
    observe, enforce = s.queue()
    s.observe_for_900_seconds(NODE, calls=300)
    s.verifier.accepted.remove(adapter.decode_envelope(enforce)[0])
    s.hub.advance()
    assert s.hub.read(NODE) == observe
    assert s.row()["pending"]
    s.verifier.accepted.clear()
    with pytest.raises(TrustError):
        s.hub.read(NODE)
    with pytest.raises(TrustError):
        s.acknowledge(calls=301)
    assert s.row()["held"] and not s.row()["live_verified"]


def test_invalid_envelopes_leave_the_active_and_pending_files_untouched(setup):
    s = setup
    observe, enforce = s.queue()
    for raw in (b"{}", b"not json", json.dumps(dict(json.loads(enforce), signature="YQ==")).encode()):
        with pytest.raises((TrustError, TreeError)):
            s.hub.publish(NODE, raw)
    assert s.hub.read(NODE) == observe
    assert (s.hub.root / "feeds/payment.pending").read_bytes() == enforce


@pytest.mark.parametrize("bad_ledger", [
    b"not JSON", b'{"schema":2}', b'{"schema":2,"slots":[],"groups":[]}',
])
def test_corrupt_service_data_does_not_prevent_another_promotion(setup, bad_ledger):
    s = setup
    # The recommendation service is checked before payment.
    old, _ = s.queue(PYTHON)
    _, queued = s.queue(NODE)
    s.observe_for_900_seconds(PYTHON, NODE, calls=300)
    (s.hub.root / "reports/v2-recommendation.json").write_bytes(bad_ledger)
    s.hub.advance()
    assert s.hub.read(PYTHON) == old and s.hub.read(NODE) == queued
    assert s.row(PYTHON)["held"] and not s.row(PYTHON)["live_verified"]


@pytest.mark.parametrize("change", [
    dict(target="other"), dict(build_sha256="b" * 64), dict(payload=OTHER),
])
def test_positive_status_requires_exact_content_and_scope(setup, change):
    s = setup
    s.hub.publish(NODE, s.envelope())
    s.acknowledge()
    assert s.row()["live_verified"]
    # Restore a different (genuine) feed from disk without a matching receipt.
    enrollment_path = s.enrollments / "payment.json"
    enrollment = json.loads(enrollment_path.read_bytes())
    enrollment.update({k: v for k, v in change.items() if k in enrollment})
    enrollment_path.write_text(json.dumps(enrollment))
    (s.hub.root / "feeds/payment.json").write_bytes(s.envelope(**change))
    assert not s.row()["live_verified"]


def test_legacy_evidence_and_lab_checks_do_not_confirm_deployment(setup):
    s = setup
    row = dict(runtime="cpython", verified=True, checks=10)
    s.hub.lab.path.write_text(json.dumps(dict(schema=1, finished=s.now, results=[row])))
    s.hub.publish(PYTHON, s.envelope(PYTHON))
    legacy = [dict(service="otel-recommendation", online=True)]
    before = s.row(PYTHON, legacy)
    assert before["verified"] and before["online"] == 1 and not before["live_verified"]
    s.acknowledge(PYTHON)
    assert s.row(PYTHON, legacy)["live_verified"]


def test_storage_failure_preserves_active_feed_and_pending_approval(setup, monkeypatch):
    s = setup
    active, approval = s.queue()
    s.observe_for_900_seconds(NODE, calls=300)

    def unavailable(*args):
        raise OSError("test storage unavailable")

    with monkeypatch.context() as m:
        m.setattr(adapters.os, "replace", unavailable)
        s.hub.advance()
    assert s.hub.read(NODE) == active and s.row()["pending"]
    s.hub.advance()
    assert s.hub.read(NODE) == approval and not s.row()["pending"]


def test_lagging_replica_cannot_confirm_an_entire_rollout(setup):
    s = setup
    s.hub.publish(NODE, s.envelope())
    for instance in ("first", "second"):
        s.acknowledge(instance=instance)
    assert s.row()["live_verified"]
    s.hub.publish(NODE, s.envelope(generation=2, payload=OTHER))
    new = dict(generation=2, payload_sha256=hashlib.sha256(OTHER).hexdigest())
    s.acknowledge(instance="first", **new)
    row = s.row()
    assert row["installed"] == row["online"] == 2
    assert row["generation"] is None and not row["live_verified"]
    s.acknowledge(instance="second", **new)
    assert s.row()["live_verified"]
