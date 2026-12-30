"""Only local method bodies, synthetic calls and in-memory approvals."""

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event

import pytest

from depend_shirudo.application.guard_feed import GuardFeed
from depend_shirudo.application.method_port import MethodReceipt, NativeMethodPort
from depend_shirudo.domain.method_slot import MethodSlot
from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TreeError, TrustError


SCOPE = dict(service="example", target="price.unit", build_sha256="c"*64)


class Fixture:
    def __init__(self):
        self.approved = set()

    def verify(self, doc, sig):
        if sig != b"fixture" or doc not in self.approved:
            raise TrustError("unapproved test document")

    def envelope(self, gen, mode, variant, previous=0, runtime="cpython"):
        payload = adapter.method_bytes(variant, previous)
        document = adapter.manifest_bytes(**SCOPE, runtime=runtime, format=adapter.METHOD_FORMAT,
                                          generation=gen, mode=mode, payload=payload)
        self.approved.add(document)
        fields = dict(manifest=document, signature=b"fixture", payload=payload)
        return json.dumps({k: base64.b64encode(v).decode() for k, v in fields.items()}).encode()


def test_real_inflight_call_never_rebinds_and_does_not_hold_writer_lock():
    started, finish = Event(), Event()
    calls = []

    class Order:
        def _original(self, value, *, tax):
            started.set()
            assert finish.wait(4)
            calls.append("base")
            return value + tax

        def _updated(self, value, *, tax):
            calls.append("new")
            return value * 2 + tax

        unit = MethodSlot(_original, _updated)

    existing = Order().unit
    with ThreadPoolExecutor(2) as pool:
        old = pool.submit(existing, 7, tax=1)
        assert started.wait(2)
        try:
            pool.submit(Order.unit.apply, 1, "enforce", 1).result(timeout=2)
            assert existing(7, tax=1) == 15
        finally:
            finish.set()
        assert old.result(timeout=2) == 8
    assert calls == ["new", "base"]


def test_pinned_coroutine_keeps_generation_and_preserves_exception():
    failures = []
    error = ValueError("local exception")

    async def old(value):
        return value

    async def new(value):
        failures.append(value)
        raise error

    slot = MethodSlot(old, new, observe=lambda variant, value: True)
    events, fixture = [], Fixture()
    feed = GuardFeed(slot, fixture, **SCOPE, on_method_event=events.append)
    feed.apply(fixture.envelope(1, "observe", 1))
    pending = slot(7)
    feed.apply(fixture.envelope(2, "enforce", 1))
    assert asyncio.run(pending) == 7
    with pytest.raises(ValueError) as caught:
        asyncio.run(slot(8))
    assert caught.value is error and failures == [8]
    assert [(e.generation, e.decision) for e in events] == [(1, "pass"), (2, "fault")]


def test_unknown_implementation_and_failed_checkpoint_leave_live_method_untouched(tmp_path, monkeypatch):
    fixture = Fixture()
    service = MethodSlot(lambda x: x, lambda x: 2*x)
    feed = GuardFeed(service, fixture, **SCOPE, state_dir=tmp_path)
    feed.apply(fixture.envelope(1, "observe", 1))
    good = service.pin()
    with pytest.raises(ValueError):
        feed.apply(fixture.envelope(2, "enforce", 2))
    with pytest.raises(ValueError):
        feed.apply(fixture.envelope(2, "observe", 1, previous=3))
    with pytest.raises(TreeError):
        feed.apply(fixture.envelope(1, "off", 0))
    with pytest.raises(TreeError):
        feed.apply(fixture.envelope(2, "observe", 1, runtime="node"))

    def fail(*args):
        raise OSError("storage error")

    monkeypatch.setattr("depend_shirudo.application.guard_feed._save", fail)
    with pytest.raises(OSError):
        feed.apply(fixture.envelope(2, "enforce", 1))
    assert service.pin() is good and service(5) == 5
    assert feed.current().generation == 1


def test_native_receipt_must_match_before_checkpoint_and_after_restart(tmp_path):
    fixture = Fixture()
    actual, installs = [MethodReceipt()], []
    port = NativeMethodPort("go", installs.append, lambda: actual[0])
    feed = GuardFeed(port, fixture, **SCOPE, runtime="go", state_dir=tmp_path)
    envelope = fixture.envelope(8, "observe", 2, 1, runtime="go")
    with pytest.raises(TreeError):
        feed.receive(envelope)
    assert feed.current() is None and not (tmp_path/"method-m1.json").exists()
    actual[0] = MethodReceipt(8, "observe", 2, 0)
    with pytest.raises(TreeError):
        feed.receive(envelope)
    actual[0] = MethodReceipt(8, "observe", 2, 1)
    assert feed.receive(envelope).active == 1
    assert feed.receive(envelope) is None and len(installs) == 1

    def recover(update):
        actual[0] = MethodReceipt(update.generation, update.mode, update.variant, update.active)

    actual[0] = MethodReceipt()
    restored = NativeMethodPort("go", recover, lambda: actual[0])
    fresh = GuardFeed(restored, fixture, **SCOPE, runtime="go", state_dir=tmp_path)
    assert restored.receipt(fresh.current()) == MethodReceipt(8, "observe", 2, 1)


@pytest.mark.parametrize("bad", [True, -1, 65536, 1.0, "1", None])
def test_variant_is_a_bounded_integer(bad):
    with pytest.raises(TreeError):
        adapter.method_bytes(bad)
    with pytest.raises(TreeError):
        adapter.method_bytes(1, previous=bad)


def test_m1_is_opt_in_and_not_interchangeable_with_a_guard():
    fixture = Fixture()
    raw = adapter.decode_envelope(fixture.envelope(1, "observe", 1))
    with pytest.raises(TreeError):
        adapter.verify_update(*raw, fixture, **SCOPE, runtime="cpython")
    for payload in [b'{"op":"method","variant":1,"previous":0,"extra":true}',
                    adapter.policy_bytes(2, "Example"), adapter.method_bytes(0)]:
        with pytest.raises(TreeError):
            adapter.manifest_bytes(**SCOPE, runtime="cpython", generation=1, mode="observe",
                                   payload=payload, format=adapter.METHOD_FORMAT)
