"""Explicit service registration for the OpenTelemetry Demo recommendation RPC."""

import demo_pb2_grpc
import grpc

from depend_shirudo.application.guard_feed import GuardFeed
from depend_shirudo.domain.guard_slot import GuardBlocked, GuardSlot

SERVICE = "recommendation"
TARGET = "oteldemo.RecommendationService:ListRecommendations"


class _GuardedRecommendations:
    """Keep one gRPC method reference across all subsequent guard revisions."""

    def __init__(self, service, slot):
        self._original = service.ListRecommendations
        self._slot = slot

    def ListRecommendations(self, request, context):
        guard = self._slot.pin()
        # Match the service's input projection. Do not include the user's identity.
        label = "".join(request.product_ids)
        entered = False

        def invoke():
            nonlocal entered
            entered = True
            return self._original(request, context)

        try:
            return guard.call(label, invoke)
        except GuardBlocked:
            if entered:
                raise  # honor a downstream guard's own error contract
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "product selection rejected")


def register_verified(server, service, *, verifier, build_sha256, state_dir, source,
                      on_decision=None):
    """Register once after verifying the initial envelope or restoring a valid checkpoint.

    Use the returned feed.refresh(source) in the application's existing update
    loop. Health RPCs continue using the original service registration.
    """
    slot = GuardSlot(on_decision=on_decision)
    feed = GuardFeed(slot, verifier, service=SERVICE, build_sha256=build_sha256,
                     target=TARGET, state_dir=state_dir)
    feed.refresh(source)
    if slot.pin().generation == 0:
        raise RuntimeError("no verified recommendation policy is available")
    demo_pb2_grpc.add_RecommendationServiceServicer_to_server(
        _GuardedRecommendations(service, slot), server)
    return feed
