"""Portable guard wire contract with an in-memory verification double only."""

import base64
from dataclasses import FrozenInstanceError
import hashlib
import json

import pytest

from depend_shirudo_spec import adapter, trust
from depend_shirudo_spec.errors import TreeError, TrustError

SLOT = dict(service="recommendation", runtime="cpython", build_sha256="a" * 64, target="demo.label")
GUARD = adapter.policy_bytes(6, "Demo")
TOMBSTONE = adapter.policy_bytes(0, "-")
TAG = b"test-only"


class Expect:
    def __init__(self, document):
        self.document = document
        self.calls = 0

    def verify(self, document, signature):
        self.calls += 1
        if document != self.document or signature != TAG:
            raise TrustError("rejected by test double")
        return "test-signer"


def manifest(payload=GUARD, **changes):
    opts = dict(**SLOT, generation=2, mode="observe")
    return adapter.manifest_bytes(**(opts | changes), payload=payload)


def verify(document, payload=GUARD, **changes):
    return adapter.verify_update(document, TAG, payload, Expect(document), **(SLOT | changes))


@pytest.mark.parametrize("runtime", sorted(adapter.RUNTIMES))
def test_signed_scope_round_trip(runtime):
    scope = dict(SLOT, runtime=runtime)
    document = manifest(runtime=runtime)
    assert document == manifest(runtime=runtime)
    update = verify(document, runtime=runtime, previous_generation=1)
    assert update == adapter.VerifiedUpdate(
        **scope, mode="observe", generation=2, limit=6, prefix="Demo",
        payload_sha256=hashlib.sha256(GUARD).hexdigest())
    with pytest.raises(FrozenInstanceError):
        update.mode = "off"


def test_enforce_then_withdraw_and_restore_at_a_higher_generation():
    assert GUARD == b'{"limit":6,"op":"guard","prefix":"Demo"}'
    assert TOMBSTONE == b'{"op":"withdraw"}'
    guard = verify(manifest(mode="enforce"))
    removed = verify(manifest(TOMBSTONE, generation=3, mode="off"), TOMBSTONE,
                     previous_generation=guard.generation)
    assert (removed.generation, removed.mode, removed.limit, removed.prefix) == (3, "off", 0, "-")
    restored = verify(manifest(generation=4, mode="enforce"), previous_generation=removed.generation)
    assert restored.payload_sha256 == guard.payload_sha256
    assert restored.payload_sha256 != removed.payload_sha256


def test_verify_exact_bytes_before_decoding():
    doc = b"  " + manifest() + b"\n"
    verifier = Expect(doc)
    assert adapter.verify_update(doc, TAG, GUARD, verifier, **SLOT).generation == 2
    assert verifier.calls == 1
    with pytest.raises(TrustError):
        adapter.verify_update(doc.strip(), TAG, GUARD, verifier, **SLOT)
    with pytest.raises(TrustError):
        adapter.verify_update(b"not JSON", TAG, GUARD, verifier, **SLOT)
    assert verifier.calls == 3


@pytest.mark.parametrize("signature", [None, b"", "test-only", b"other", b"x" * 65537])
def test_requires_valid_detached_signature(signature):
    doc = manifest()
    with pytest.raises(TrustError):
        adapter.verify_update(doc, signature, GUARD, Expect(doc), **SLOT)


@pytest.mark.parametrize("verifier", [None, trust.UnsignedVerifier(), trust.RejectAll()])
def test_requires_trusted_verifier(verifier):
    with pytest.raises(TrustError):
        adapter.verify_update(manifest(), TAG, GUARD, verifier, **SLOT)


@pytest.mark.parametrize("field,other", [
    ("service", "payment"), ("runtime", "node"), ("build_sha256", "b" * 64),
    ("target", "demo.other"),
])
def test_every_slot_dimension_is_bound(field, other):
    with pytest.raises(TreeError) as exc:
        verify(manifest(), **{field: other})
    assert exc.value.category == "adapter_scope_mismatch"


@pytest.mark.parametrize("floor", [2, 3, adapter.MAX_GENERATION])
def test_no_repeat_or_rollback(floor):
    with pytest.raises(TreeError) as exc:
        verify(manifest(), previous_generation=floor)
    assert exc.value.category == "tree_rollback"


@pytest.mark.parametrize("floor", [-1, True, 0.0, None, adapter.MAX_GENERATION + 1])
def test_floor_must_be_a_valid_counter(floor):
    with pytest.raises(TreeError):
        verify(manifest(), previous_generation=floor)


@pytest.mark.parametrize("change", [
    dict(generation=0), dict(generation=2.0), dict(generation=True), dict(generation=2147483648),
    dict(mode="off"), dict(mode="other"), dict(runtime="python"), dict(runtime=[]),
    dict(target=""), dict(service="a/b"), dict(service="bad\n"), dict(build_sha256="A" * 64),
])
def test_invalid_manifest_fields_are_rejected_on_both_sides(change):
    with pytest.raises(TreeError):
        manifest(**change)
    with pytest.raises(TreeError):
        verify(json.dumps(json.loads(manifest()) | change).encode())


@pytest.mark.parametrize("limit,prefix", [
    (True, "Demo"), (False, "-"), (-1, "Demo"), (0, "Demo"), (4097, "Demo"),
    (1.0, "Demo"), (6, "Demo\n"), (1, "測"), (1, "9"), (1, "-"), (1, "A" * 17),
])
def test_invalid_policy_fields(limit, prefix):
    with pytest.raises(TreeError):
        adapter.policy_bytes(limit, prefix)


def test_policy_boundaries():
    for limit, prefix in [(1, "a"), (4096, "Z" * 16)]:
        payload = adapter.policy_bytes(limit, prefix)
        result = verify(manifest(payload, generation=adapter.MAX_GENERATION), payload)
        assert (result.limit, result.prefix) == (limit, prefix)


@pytest.mark.parametrize("doc", [
    b"[]", b"\xff", b"{", b"x" * 4097, b"[" * 1600 + b"]" * 1600,
    manifest().replace(b'"schema":2', b'"schema":2.0'),
    manifest().replace(b'"schema":2', b'"schema":2,"schema":2'),
    manifest().replace(b'"schema":2', b'"schema":1'),
    manifest().replace(b'"schema":2', b'"schema":2,"extra":null'),
    manifest().replace(adapter.FORMAT.encode(), b"other"),
])
def test_strict_manifest_parsing(doc):
    with pytest.raises(TreeError):
        verify(doc)


def test_payload_is_bound_by_exact_bytes():
    with pytest.raises(TreeError) as exc:
        verify(manifest(), GUARD + b"\n")
    assert exc.value.category == "payload_mismatch"


@pytest.mark.parametrize("mode,payload", [
    ("observe", TOMBSTONE), ("enforce", TOMBSTONE),
    ("off", GUARD), ("off", b'{"op":"withdraw","limit":0}'),
    ("enforce", b'{"op":"guard","limit":true,"prefix":"Demo"}'),
    ("observe", b'{"op":"guard","limit":6,"limit":6,"prefix":"Demo"}'),
    ("observe", b'{"op":"guard","limit":6,"prefix":"Demo","extra":1}'),
    ("observe", b'{"op":"guard","limit":0,"prefix":"-"}'),
    ("observe", b"[]"), ("observe", b" " * 513), ("observe", b""),
])
def test_bad_policy_is_rejected_even_when_digest_matches(mode, payload):
    with pytest.raises(TreeError):
        manifest(payload, mode=mode)
    doc = dict(json.loads(manifest()), mode=mode, payload_sha256=hashlib.sha256(payload).hexdigest())
    with pytest.raises(TreeError):
        verify(json.dumps(doc).encode(), payload)


def envelope(**changes):
    values = {"manifest": manifest(), "signature": TAG, "payload": GUARD}
    encoded = {name: base64.b64encode(value).decode("ascii") for name, value in values.items()}
    return json.dumps(encoded | changes).encode()


def test_full_envelope_preserves_bytes_and_order():
    doc, signature, payload = adapter.decode_envelope(envelope())
    assert (doc, signature, payload) == (manifest(), TAG, GUARD)
    verified = adapter.verify_update(doc, signature, payload, Expect(manifest()), **SLOT)
    assert verified == verify(manifest())


def test_envelope_can_hold_all_three_maxima():
    values = {"manifest": b"m" * adapter.MAX_DOCUMENT_BYTES,
              "signature": b"\xff" * adapter.MAX_SIGNATURE_BYTES,
              "payload": b"p" * adapter.MAX_PAYLOAD_BYTES}
    raw = envelope(**{k: base64.b64encode(v).decode("ascii") for k, v in values.items()})
    assert adapter.decode_envelope(raw) == tuple(values.values())


@pytest.mark.parametrize("raw", [
    b"", None, b"{}", b"[]", b"\xff", b" " * (adapter.MAX_ENVELOPE_BYTES + 1),
    envelope().replace(b'{"manifest":', b'{"manifest":"YQ==","manifest":'),
    envelope(extra="YQ=="), envelope(manifest=""), envelope(payload=None),
    envelope(signature=1), envelope(signature=[]), envelope(manifest="abc!"),
    envelope(signature="非"), envelope(signature="YQ==\n"), envelope(payload="YQ"),
    envelope(payload="YR=="), envelope(signature="YQ==="),
    envelope(manifest=base64.b64encode(b"x" * (adapter.MAX_DOCUMENT_BYTES + 1)).decode()),
    envelope(signature=base64.b64encode(b"x" * (adapter.MAX_SIGNATURE_BYTES + 1)).decode()),
    envelope(payload=base64.b64encode(b"x" * (adapter.MAX_PAYLOAD_BYTES + 1)).decode()),
], ids=lambda value: f"size-{len(value)}" if value is not None else "none")
def test_envelope_is_bounded_and_strict(raw):
    with pytest.raises(TreeError):
        adapter.decode_envelope(raw)
