"""Opt-in local test. Ten actual fixture processes, one temporary Operator.

All traffic and service bindings are synthetic. We exercise the promotion
logic in a temporary data directory with a simulated clock and a verifier
double. Nothing is signed or sent to an existing installation.
"""

import base64
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
import threading
import time
from types import SimpleNamespace

import pytest

from adapters import rehearse
from depend_shirudo.application.guard_client import GuardClient
from depend_shirudo.application.method_port import MethodReceipt, NativeMethodPort
from depend_shirudo_op.application import adapters
from depend_shirudo_op.domain.adapter_catalog import RUNTIME
from depend_shirudo_op.interface.service.http import handler
from depend_shirudo_spec import adapter
from depend_shirudo_spec.errors import TrustError


class LocalFixture:
    """The method endpoint is the child we started, never an external host."""

    def __init__(self, runtime, runner, deadline):
        self.runner = runner
        self.runtime = runtime
        self.deadline = deadline
        self.generation = self.variant = self.active = self.calls = 0
        self.mode = "off"

    def expect(self, command, answer):
        rehearse.exchange([self.runner], command, answer, self.deadline)
        assert not self.runner.error, (self.runtime, command, self.runner.error)

    def install(self, revision):
        assert revision.runtime == self.runtime
        self.expect(f"MSET {revision.generation} {revision.mode} {revision.variant} {revision.previous}",
                    f"OK {revision.generation}")
        self.generation, self.mode = revision.generation, revision.mode
        self.variant, self.active = revision.variant, revision.active
        self.calls = 0

    def receipt(self):
        self.expect("MSTATE", f"METHOD {self.generation} {self.mode} {self.variant} {self.active}")
        self.expect("MGET", f"VALUE {7 * (self.active + 1)}")
        return MethodReceipt(self.generation, self.mode, self.variant, self.active, self.calls)


class Approval:
    def __init__(self):
        self.approved = set()

    def verify(self, document, signature):
        if document not in self.approved or signature != b"fixture":
            raise TrustError("unapproved test input")

    def envelope(self, scope, generation, mode, variant):
        payload = adapter.method_bytes(variant)
        document = adapter.manifest_bytes(**scope, format=adapter.METHOD_FORMAT,
                                          generation=generation, mode=mode, payload=payload)
        self.approved.add(document)
        data = dict(manifest=document, signature=b"fixture", payload=payload)
        return json.dumps({k: base64.b64encode(v).decode() for k, v in data.items()}).encode()


@pytest.mark.skipif(os.getenv("DEPEND_SHIRUDO_TEST_METHODS") != "1", reason="requires all local runtimes")
def test_ten_method_slots_one_operator(tmp_path, monkeypatch):
    hub = adapters.AdapterHub(tmp_path)
    directory = hub.root / "enrollments"
    directory.mkdir(parents=True)
    clock = SimpleNamespace(now=1000, time=lambda: clock.now)
    approval = Approval()
    monkeypatch.setattr(adapters, "time", clock)
    monkeypatch.setattr(adapters.MLDSAVerifier, "from_dir", lambda _: approval)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(SimpleNamespace(adapters=hub)))
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05})
    worker.start()
    clients = {}
    participants = [rehearse.Runner(name) for name in rehearse.RUNTIMES]
    deadline = time.monotonic() + 240
    try:
        for at in range(0, len(participants), 3):
            group = participants[at:at+3]
            for runner in group:
                runner.start()
            rehearse.exchange(group, "MGET", "VALUE 7", deadline, 90)
            assert all(not r.error for r in group), group
        for runner in participants:
            runtime = "cpython" if runner.name == "python" else runner.name
            name = next(service for service, rt in RUNTIME.items() if rt == runtime)
            host = LocalFixture(runtime, runner, deadline)
            port = NativeMethodPort(runtime, host.install, host.receipt)
            binding = dict(build_sha256="a"*64, target="fixture.unit")
            token = "tmp_" + "x"*40 + name
            enrollment = dict(**binding, format=adapter.METHOD_FORMAT,
                              report_token_sha256=hashlib.sha256(token.encode()).hexdigest())
            (directory / (name+".json")).write_text(json.dumps(enrollment))
            scope = dict(service=name, runtime=runtime, **binding)
            # This is the isolated test Operator's only evidence store.
            client = GuardClient(endpoint=f"http://127.0.0.1:{server.server_port}",
                                 token=token, service=name, instance="local", verifier=approval,
                                 state_dir=tmp_path/name, method_slot=port, synthetic=False, **binding)
            clients[name] = (client, host, scope)
            assert client.sync() == 0
            assert hub.publish(name, approval.envelope(scope, 1, "observe", 1)) == "published"
            assert client.sync() == 1
            assert hub.publish(name, approval.envelope(scope, 2, "enforce", 1)) == "pending"
        assert len(clients) == len(adapter.RUNTIMES)
        for _ in range(20):
            for _ in range(15):
                rehearse.exchange(participants, "MGET", "VALUE 7", deadline)
                assert all(not p.error for p in participants)
            clock.now += 45
            for client, host, _ in clients.values():
                host.calls += 15
                assert client.sync() == 1
            hub.advance()
        for client, host, _ in clients.values():
            assert client.sync() == 2
            host.expect("MPIN", "HELD 2")
        rows = hub.view([], clock.now)["services"]
        assert {r["service"] for r in rows if r["live_verified"]} == clients.keys()
        for name, (client, host, scope) in clients.items():
            assert hub.publish(name, approval.envelope(scope, 3, "off", 0)) == "published"
            assert client.sync() == 3
            host.expect("MEND", "VALUE 14")
            print(host.runtime, "original -> observe -> replace -> withdraw; old call retained")
        rehearse.exchange(participants, "QUIT", "BYE", deadline)
        assert all(not p.error and p.process.wait(timeout=10) == 0 for p in participants)
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
        rehearse.close(participants)
