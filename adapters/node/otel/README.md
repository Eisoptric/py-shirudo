# OpenTelemetry 2.2.0 payment handler conformance

Run `adapters/node/otel/run.sh` from the repository root with Docker and the local `ghcr.io/open-telemetry/demo:2.2.0-payment` image. It does not pull, build or modify images, invoke a live service or start a gRPC listener.

The script resolves the local tag once. Both containers use the same immutable image ID with networking disabled, a read-only root and a single read-only adapter mount. The first reads the [original handler declaration](https://github.com/open-telemetry/opentelemetry-demo/blob/2.2.0/src/payment/index.js) and emits an isolated source-level test variant into a pipe. The second evaluates the calls in **one Node process** using that unchanged function body. Neither container imports the payment entry point, charge implementation, logger or telemetry client. No upstream text is stored in this repository.

The fixture explicitly passes a guarded fake payment object, span recorder and silent logger to the handler. It supplies only synthetic labels and a fixed amount. It retains the same handler for the complete sequence.

| Generation | Synthetic input | Expected behavior |
|---|---|---|
| 0 | Amber | Pass once |
| 1 | Amber | Would block, return the same object |
| 2 | Amber, then Blue | Refuse Amber, leave Blue pending |
| 3 | Blue, then Amber | Refuse the new Blue, pass Amber and finish the old Blue on its original decision |
| 4 | Blue | Withdraw and pass once |

The R1 checks produce seven callbacks, five fake-provider calls and two explicit refusals. The same handler then makes three M1 calls. While an asynchronous provider call is pending, the registered charge method switches to a different local implementation and returns its distinct reply. The pending call keeps its original reply. Withdrawal restores the previous provider. The complete run exercises ten callbacks and ten upstream amount-formatting assertions. Nothing is charged.

This validates the explicit application entry and in-flight handoff. Network-level gRPC behavior, the live OpenTelemetry pipeline, real provider handling, signed rollout and browser code remain outside this test.
