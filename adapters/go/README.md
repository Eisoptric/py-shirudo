# Go adapter · product catalog and checkout

This package exposes an in-process R1 guard slot for an **explicitly registered** function. The test program is a separate local conformance fixture. Neither OpenTelemetry service has been rebuilt or deployed here.

Create a slot per registered target at application startup. The zero value is off. The service's trusted ingestion boundary must verify the signed manifest, artifact and intended target before calling `Apply`. The slot validates the shape and increasing generation, then publishes the whole immutable snapshot with a compare-and-swap. Do not expose `Apply` to the network or to untrusted input.

Example for a product label check at an existing catalog call site, assuming the embedding module depends on this local Go module and imports it as `guard`.

```go
// catalogSlot is a *guard.Slot retained by the catalog service.
pinned := catalogSlot.Pin()
product, outcome, err := guard.Call(pinned, request.GetId(), func() (*pb.Product, error) {
    return catalog.GetProduct(ctx, request)
})
record(outcome) // generation, mode, decision only
if outcome.Decision == guard.Blocked {
    return nil, errProductDeclined
}
return product, err
```

For a pre-registered unary handler, use `guard.BindUnary(&slot, label, original, record)`. Its returned Go function retains the original gRPC-style signature, keeps the caller's context and request, and observes the newest snapshot on every invocation. Use a pure, non-failing label projection. The optional telemetry callback is isolated from application panics. Map the guard's sentinel error to the service's chosen business-level error contract at its boundary.

For checkout, pin its own slot once on entry and wrap the original operation, including its downstream effects, exactly once. If processing continues asynchronously, carry the snapshot through that operation. The library never repeats the original and never logs labels or response bodies. Only the guard decision indicates a refusal. Application errors and panics retain their original identity.

An update affects calls pinned after the successful exchange. Existing snapshots reference the old policy until their calls finish. Withdraw with a newer generation in `off` mode, limit zero and prefix `-`. The calling runtime supplies its persisted generation state on restart. The in-memory slot has no storage, automatic promotion or signing privileges.

## Local verification

Run `./run.sh` for the [R1 protocol](../CONTRACT.md). It uses an installed Go 1.20+ toolchain, or an already cached `golang:1.24.2-bookworm` image. All builds use the standard library only. For race tests on a host with Go and a C compiler, run `go test -race ./...` from this directory.

To prepare and run the same tests in an isolated container, use the following commands from this directory.

```sh
docker pull golang:1.24.2-bookworm
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m \
  --mount "type=bind,src=$PWD,dst=/src,readonly" -w /src \
  -e GOCACHE=/tmp/cache -e GOPROXY=off -e GOTOOLCHAIN=local \
  golang:1.24.2-bookworm go test -race ./...
```

The R1 fixture accepts labels without whitespace. The policy compares UTF-8 bytes and a case-sensitive ASCII prefix. No test command modifies a live deployment or supplies production observation evidence.
