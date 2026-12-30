"""A container health worker and its application are independent report scopes."""
import base64
import hashlib
import json
from types import SimpleNamespace

import pytest

from depend_shirudo_op.application import adapters
from depend_shirudo_op.domain.adapter_catalog import HEALTH, HEALTH_TARGET, RUNTIME
from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TrustError


class FixtureKey:
    def __init__(self):
        self.keys = {"fixture": b"local-test"}
        self.allowed = set()
        self.checked = 0

    def verify(self, raw, signature):
        self.checked += 1
        if raw not in self.allowed or signature != b"test" or self.keys["fixture"] != b"local-test":
            raise TrustError("not a test document")

    def update(self, gen, mode, variant=1):
        body = adapter.method_bytes(variant)
        doc = adapter.manifest_bytes(**SCOPE, generation=gen, mode=mode, payload=body,
                                     format=adapter.METHOD_FORMAT)
        self.allowed.add(doc)
        fields=dict(manifest=doc,signature=b"test",payload=body)
        return json.dumps({k:base64.b64encode(v).decode() for k,v in fields.items()}).encode()


SERVICE = "health-payment"
SCOPE = dict(target=HEALTH_TARGET, service=SERVICE, build_sha256="a"*64, runtime="go")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    hub=adapters.AdapterHub(tmp_path)
    d=hub.root/"enrollments"
    d.mkdir(parents=True)
    cfg=dict(build_sha256=SCOPE["build_sha256"],target=HEALTH_TARGET,format=adapter.METHOD_FORMAT,
             report_token_sha256=hashlib.sha256(b"test"*10).hexdigest())
    (d/(SERVICE+".json")).write_text(json.dumps(cfg))
    key,clock=FixtureKey(),SimpleNamespace(now=1000.0)
    def verifier(directory):
        assert directory==hub.root/"health-trusted"
        return key
    monkeypatch.setattr(adapters.MLDSAVerifier,"from_dir",staticmethod(verifier))
    monkeypatch.setattr(adapters,"time",SimpleNamespace(time=lambda: clock.now))
    return hub,key,clock


def test_health_never_confirms_business_or_changes_package_reporting(setup):
    hub,key,clock=setup
    assert len(HEALTH)==len(RUNTIME)==17 and set(HEALTH).isdisjoint(RUNTIME)
    assert hub.publish(SERVICE,key.update(1,"observe"))=="published"
    assert hub.publish(SERVICE,key.update(2,"enforce"))=="pending"
    def report(gen,mode,calls):
        doc=dict(**SCOPE, schema=2, generation=gen, mode=mode, instance="local", boot_id="start",
                 payload_sha256=hashlib.sha256(adapter.method_bytes(0 if mode=="off" else 1)).hexdigest(),
                 seq=int(clock.now*10)+gen, calls=calls, would_block=0, faults=0, synthetic=False, packages=[])
        hub.accept(SERVICE,doc)
    def row():
        return next(r for r in hub.view([],clock.now)["services"] if r["service"]=="payment")
    assert not row()["health_method"]["confirmed"]
    for n in range(21):
        clock.now=1000+45*n
        report(1,"observe",15*n)
        if n<20:
            hub.advance()
            assert row()["health_method"]["pending"]
    assert row()["health_method"]["calls"]==300
    hub.advance()
    assert not row()["health_method"]["confirmed"]
    report(2,"enforce",1)
    app=row()
    assert app["health_method"]["confirmed"] and app["health_method"]["active"]==1
    assert not app["live_verified"] and not app["online"] and not app["installed"]
    assert app["runtime"]=="node" and not app["inventory_only"]
    assert hub.publish(SERVICE,key.update(3,"off",0))=="published"
    report(3,"off",1)
    assert row()["health_method"]["active"]==0
    clock.now+=61
    assert not row()["health_method"]["confirmed"]


def test_health_binding_is_fixed_and_verified_cache_follows_configured_public_keys(setup):
    hub,key,_=setup
    raw=key.update(1,"observe")
    hub.publish(SERVICE,raw)
    assert hub.read(SERVICE)==raw
    count=key.checked
    assert hub.read(SERVICE)==raw and key.checked==count
    key.keys["fixture"]=b"changed"
    with pytest.raises(TrustError):
        hub.read(SERVICE)
    path=hub.root/"enrollments"/(SERVICE+".json")
    cfg=json.loads(path.read_bytes())
    for change in (dict(target="payment.charge"),dict(format=adapter.FORMAT)):
        path.write_text(json.dumps(cfg | change))
        with pytest.raises(ValueError):
            hub.read(SERVICE)
    assert not hub.authorized("health-unknown", "Bearer "+"test"*10)
