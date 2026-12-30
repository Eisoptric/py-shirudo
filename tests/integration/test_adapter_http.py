"""A single loopback Operator and an embedded Python service. No signing, scan or external traffic."""

import base64
import hashlib
from http.server import ThreadingHTTPServer
import json
import threading
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest

from depend_shirudo.application.guard_client import GuardClient
from depend_shirudo.domain.guard_slot import GuardBlocked
from depend_shirudo.domain.method_slot import MethodSlot
from depend_shirudo_op.application import adapters
from depend_shirudo_op.interface.service.http import handler
from depend_shirudo_spec import adapter, transport
from depend_shirudo_spec.errors import TrustError


class Fixture:
    """Only the exact in-memory documents made by this test are recognized."""
    def __init__(self):
        self.allowed = set()

    def verify(self, doc, sig):
        if doc not in self.allowed or sig != b"approval fixture":
            raise TrustError("fixture mismatch")
        return "local fixture"


@pytest.fixture
def cycle(tmp_path, monkeypatch):
    hub = adapters.AdapterHub(tmp_path)
    service = "recommendation"
    binding = dict(service=service, build_sha256="c"*64, target="test.label")
    report_token = "R"*48
    path = hub.root / "enrollments"
    path.mkdir(parents=True)
    (path / (service+".json")).write_text(json.dumps(dict(
        target=binding["target"], build_sha256=binding["build_sha256"],
        report_token_sha256=hashlib.sha256(report_token.encode()).hexdigest())))
    verifier = Fixture()
    clock = SimpleNamespace(time=lambda: clock.now, now=1000.0)
    monkeypatch.setattr(adapters, "time", clock)
    monkeypatch.setattr(adapters.MLDSAVerifier, "from_dir", lambda _: verifier)
    op = SimpleNamespace(adapters=hub, admin_token="T"*32)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(op))
    base = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05})
    thread.start()

    def client(*, synthetic=False, method_slot=None):
        return GuardClient(endpoint=base, token=report_token, **binding, instance="test1",
                           method_slot=method_slot,
                           verifier=verifier, state_dir=tmp_path/"client", synthetic=synthetic,
                           packages=[{"ecosystem":"pypi", "name":"example","version":"1"}])

    def publish(generation, mode, prefix="Red", *, variant=None, previous=0):
        payload = adapter.policy_bytes(0, "-") if mode=="off" else adapter.policy_bytes(12, prefix)
        if variant is not None:
            payload = adapter.method_bytes(variant, previous)
        doc = adapter.manifest_bytes(generation=generation, mode=mode, payload=payload,
                                     format=adapter.FORMAT if variant is None else adapter.METHOD_FORMAT,
                                     **binding, runtime="cpython")
        verifier.allowed.add(doc)
        fields = dict(manifest=doc, signature=b"approval fixture", payload=payload)
        body = json.dumps({k:base64.b64encode(v).decode() for k,v in fields.items()}).encode()
        req = urllib.request.Request(base+"/api/adapters/feeds/"+service, data=body,
                                     headers={"Authorization":"Bearer "+op.admin_token,
                                              "X-Depend-Shirudo":"dashboard"})
        with transport.send(req, timeout=5) as resp:
            return json.load(resp)["state"]

    def summary():
        return next(s for s in hub.view([], clock.now)["services"] if s["service"]==service)

    try:
        yield SimpleNamespace(client=client, publish=publish, summary=summary, clock=clock, hub=hub,
                              enrollment=path/(service+".json"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_one_operator_to_verified_slot_and_back(cycle):
    demo = cycle.client()
    assert demo.sync() == 0
    assert cycle.summary()["online"] == 1
    assert cycle.publish(1, "observe") == "published"
    assert demo.sync() == 1
    assert cycle.summary()["live_verified"]
    assert cycle.publish(2, "enforce") == "pending"
    for _ in range(300):
        assert demo.slot.call("Blue", str, 7) == "7"
    for _ in range(20):
        cycle.hub.advance()
        assert demo.sync() == 1
        cycle.clock.now += 45
    assert cycle.summary()["pending"] and cycle.summary()["calls"] == 300
    cycle.hub.advance()
    assert demo.sync() == 2
    pinned = demo.slot.pin()
    with pytest.raises(GuardBlocked):
        demo.slot.call("Red", str, 7)
    assert cycle.publish(3, "observe", "Blue") == "published"
    assert demo.sync() == 3
    with pytest.raises(GuardBlocked):
        pinned.call("Red", str, 7)
    assert demo.slot.call("Blue", str, 7) == "7"
    demo.sync()
    assert cycle.summary()["held"]
    assert cycle.publish(4, "off") == "published"
    assert demo.sync() == 4 and not cycle.summary()["installed"]
    restarted = cycle.client()
    assert restarted.sync() == 4 and restarted.slot.call("Red", str, 7) == "7"


def test_method_http_same_bound_reference_observe_promote_replace_restore(cycle):
    path = cycle.enrollment
    path.write_text(json.dumps(json.loads(path.read_text()) | {"format": adapter.METHOD_FORMAT}))
    calls = []

    class Bill:
        def price(self, value):
            calls.append(1)
            return value

        unit = MethodSlot(price, lambda self, value: 2*value, lambda self, value: 3*value,
                          observe=lambda index, owner, value: value >= 0)

        def total(self):
            return self.unit(7)

    instance = Bill()
    total, unit = instance.total, instance.unit
    demo = cycle.client(method_slot=Bill.unit)
    assert demo.sync() == 0 and total() == 7
    for number, variant in [(1, 1), (3, 2)]:
        previous = variant - 1
        assert cycle.publish(number, "observe", variant=variant, previous=previous) == "published"
        assert demo.sync() == number
        assert cycle.publish(number+1, "enforce", variant=variant, previous=previous) == "pending"
        for _ in range(299):
            assert total() == 7 * variant
        for _ in range(20):
            cycle.clock.now += 45
            assert demo.sync() == number
        cycle.hub.advance()
        assert demo.sync() == number and cycle.summary()["pending"]
        old = Bill.unit.pin()
        assert unit(7) == 7 * variant
        demo.sync()
        assert cycle.summary()["calls"] == 300
        cycle.hub.advance()
        assert demo.sync() == number+1
        assert total() == unit(7) == 7 * (variant+1)
        assert cycle.summary()["method_variant"] == variant
        assert old.implementation(instance, 7) == 7 * variant
    assert len(calls) == 302
    assert cycle.publish(5, "observe", variant=1, previous=2) == "published"
    assert demo.sync() == 5 and total() == 21
    restarted = cycle.client(method_slot=MethodSlot(lambda n: n, lambda n: 2*n, lambda n: 3*n))
    assert restarted.slot(7) == 21
    assert cycle.publish(6, "off", variant=0) == "published"
    assert restarted.sync() == 6 and restarted.slot(7) == 7


def test_unchecked_method_observation_holds_without_double_execution(cycle):
    path = cycle.enrollment
    path.write_text(json.dumps(json.loads(path.read_text()) | {"format": adapter.METHOD_FORMAT}))
    client = cycle.client(method_slot=MethodSlot(lambda n: n, lambda n: 1/0))
    cycle.publish(1, "observe", variant=1)
    client.sync()
    assert client.slot(7) == 7
    client.sync()
    assert cycle.summary()["held"]
    with pytest.raises(ValueError):
        client.slot.apply(2, "enforce", 1)


def test_method_feed_advances_between_fetch_and_receipt(cycle, monkeypatch):
    path = cycle.enrollment
    path.write_text(json.dumps(json.loads(path.read_text()) | {"format": adapter.METHOD_FORMAT}))
    demo = cycle.client(method_slot=MethodSlot(lambda n: n, lambda n: 2*n, observe=lambda *_: True))
    cycle.publish(1, "observe", variant=1)
    assert demo.sync() == 1
    assert cycle.publish(2, "enforce", variant=1) == "pending"
    for _ in range(20):
        for _ in range(15):
            assert demo.slot(7) == 7
        cycle.clock.now += 45
        assert demo.sync() == 1
    received = []
    accept = cycle.hub.accept

    def switch_before_receipt(name, doc):
        received.append((doc["generation"], doc["calls"]))
        if len(received) == 1:
            cycle.hub.advance()
        return accept(name, doc)

    monkeypatch.setattr(cycle.hub, "accept", switch_before_receipt)
    assert demo.sync() == 2
    assert received == [(1, 300), (2, 0)]
    assert demo.reconciled_reports == 1
    assert demo.slot(7) == 14 and cycle.summary()["live_verified"]


def test_invalid_receipt_does_not_retry_the_same_publication(cycle, monkeypatch):
    demo = cycle.client()
    cycle.publish(1, "observe")
    assert demo.sync() == 1
    attempts = []

    def reject(name, doc):
        attempts.append(doc["generation"])
        raise ValueError("invalid counter")

    monkeypatch.setattr(cycle.hub, "accept", reject)
    with pytest.raises(urllib.error.HTTPError) as rejected:
        demo.sync()
    assert rejected.value.code == 400 and attempts == [1]
    assert demo.reconciled_reports == 0
    assert demo.slot.pin().generation == 1


def test_invalid_label_records_a_fault_without_changing_observed_call(cycle):
    client = cycle.client()
    cycle.publish(1, "observe")
    client.sync()
    value = object()
    assert client.slot.call(None, lambda: value) is value
    client.sync()
    assert cycle.summary()["held"]


def test_synthetic_lane_never_enables_live_traffic(cycle):
    demo = cycle.client(synthetic=True)
    cycle.publish(1, "observe")
    assert demo.sync() == 1
    assert cycle.publish(2, "enforce") == "pending"
    for _ in range(22):
        for _ in range(20):
            demo.slot.call("Blue", str, 7)
        cycle.clock.now += 45
        assert demo.sync() == 1
        cycle.hub.advance()
    assert cycle.summary()["pending"] and not cycle.summary()["live_verified"]

