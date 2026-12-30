"""Local proof using a generated gRPC client, the real handler and an in-memory catalog."""

from concurrent.futures import ThreadPoolExecutor
import json
import logging
import os
from pathlib import Path
import tempfile
from threading import Event, Lock

import grpc
from opentelemetry import metrics, trace

import demo_pb2
import demo_pb2_grpc
import recommendation_server as app
from recommendation_guard import _GuardedRecommendations, SERVICE, TARGET, register_verified
from depend_shirudo.domain.guard_slot import GuardSlot
from depend_shirudo.domain.method_slot import MethodSlot
from functools import wraps
from depend_shirudo_spec.trust import RejectAll


class LocalCatalog:
    """The only product data source used during this run."""

    def __init__(self):
        self.started = Event()
        self.resume = Event()
        self.pause_next = False
        self.calls = 0
        self.lock = Lock()

    def ListProducts(self, request):
        with self.lock:
            self.calls += 1
            pause = self.pause_next
            self.pause_next = False
        if pause:
            self.started.set()
            if not self.resume.wait(10):
                raise AssertionError("pending call did not resume")
        response = demo_pb2.ListProductsResponse()
        for name in ("Alpha", "Beta", "Gamma"):
            response.products.add(id=name)
        return response


def exercise(client, catalog, slot, decisions):
    pid = os.getpid()
    rpc = client.ListRecommendations
    alpha = demo_pb2.ListRecommendationsRequest(product_ids=["Alpha"])
    beta = demo_pb2.ListRecommendationsRequest(product_ids=["Beta"])
    encoded = alpha.SerializeToString()
    successes = refusals = 0

    def passed(response, expected):
        nonlocal successes
        assert len(response.product_ids) == len(expected) and set(response.product_ids) == expected
        successes += 1

    def refused(request):
        nonlocal refusals
        before = catalog.calls
        try:
            rpc(request, timeout=5)
        except grpc.RpcError as exc:
            assert exc.code() == grpc.StatusCode.INVALID_ARGUMENT
        else:
            raise AssertionError("expected refusal")
        assert before == catalog.calls
        refusals += 1

    others = {"Beta", "Gamma"}
    passed(rpc(alpha, timeout=5), others)
    slot.apply(1, "observe", 64, "Alpha")
    passed(rpc(alpha, timeout=5), others)
    slot.apply(2, "enforce", 64, "Beta")
    refused(beta)
    catalog.pause_next = True
    pending = rpc.future(alpha, timeout=10)
    try:
        assert catalog.started.wait(5)
        slot.apply(3, "enforce", 64, "Alpha")
        refused(alpha)
        passed(rpc(beta, timeout=5), {"Alpha", "Gamma"})
    finally:
        catalog.resume.set()
    passed(pending.result(timeout=5), others)
    slot.apply(4, "off", 0, "-")
    passed(rpc(alpha, timeout=5), others)

    assert [(d.generation, d.decision) for d in decisions] == [
        (0, "pass"), (1, "would_block"), (2, "blocked"), (2, "pass"),
        (3, "blocked"), (3, "pass"), (4, "pass"),
    ]
    assert alpha.SerializeToString() == encoded
    assert catalog.calls == successes == 5 and refusals == 2
    assert pid == os.getpid()
    return {"service": SERVICE, "target": TARGET, "transport": "grpc-unix",
            "pid_before": pid, "pid_after": os.getpid(), "calls": len(decisions),
            "catalog_calls": catalog.calls, "successful": successes, "blocked": refusals,
            "would_block": 1, "inflight_preserved": True, "withdrawal": True,
            "scope": "isolated typed fixture, local catalog, no real signatures"}


def main():
    if not __debug__:
        raise RuntimeError("this fixture needs assertions enabled")
    # Populate the same application-owned collaborators as the upstream main
    # function, without enabling exporters, flagd or a remote catalog.
    catalog = LocalCatalog()
    app.product_catalog_stub = catalog
    app.tracer = trace.get_tracer(SERVICE)
    app.rec_svc_metrics = app.init_metrics(metrics.get_meter(SERVICE))
    app.logger = logging.getLogger(SERVICE)
    app.logger.addHandler(logging.NullHandler())
    app.logger.propagate = False
    service = app.RecommendationService()
    original = service.ListRecommendations

    @wraps(original)
    def one_recommendation(request, context):
        return demo_pb2.ListRecommendationsResponse(product_ids=["Beta"])

    # The upstream service is composed once, before gRPC captures its entry.
    method = MethodSlot(original, one_recommendation)
    service.ListRecommendations = method
    decisions = []
    slot = GuardSlot(on_decision=decisions.append)

    with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=4) as workers:
        server = grpc.server(workers)
        root = Path(temp)
        # The production entry point must never register an unsigned fallback.
        try:
            register_verified(server, service, verifier=RejectAll(), build_sha256="1" * 64,
                              state_dir=root/"state", source=root/"absent.json")
        except RuntimeError as exc:
            assert "no verified recommendation policy" in str(exc)
        else:
            raise AssertionError("registration without a verified policy")
        demo_pb2_grpc.add_RecommendationServiceServicer_to_server(
            _GuardedRecommendations(service, slot), server)
        address = "unix:" + str(root/"recommendation.sock")
        assert server.add_insecure_port(address) != 0
        server.start()
        try:
            with grpc.insecure_channel(address) as channel:
                client = demo_pb2_grpc.RecommendationServiceStub(channel)
                output = exercise(client, catalog, slot, decisions)
                request = demo_pb2.ListRecommendationsRequest(product_ids=["Alpha"])
                rpc = client.ListRecommendations
                method.apply(1, "observe", 1)
                assert set(rpc(request, timeout=5).product_ids) == {"Beta", "Gamma"}
                before = catalog.calls
                method.apply(2, "enforce", 1)
                assert list(rpc(request, timeout=5).product_ids) == ["Beta"]
                assert catalog.calls == before
                method.apply(3, "off", 0)
                assert set(rpc(request, timeout=5).product_ids) == {"Beta", "Gamma"}
                assert catalog.calls == before + 1
                output["method"] = dict(calls=3, replaced=True, restored=True, same_pid=os.getpid() == output["pid_before"])
        finally:
            server.stop(0).wait(timeout=5)
        print(json.dumps(output, sort_keys=True))


if __name__ == "__main__":
    main()
