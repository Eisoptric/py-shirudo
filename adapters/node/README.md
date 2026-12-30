# Node.js 22 and server-side TypeScript

`index.cjs` exports an embeddable `GuardSlot` with declarations in `index.d.cts`. It uses Node built-ins only. A single trusted controller supplies validated, scoped R1 snapshots. This library has no control endpoint, signature authority, or automatic promotion. Never forward untrusted input to `apply`.

Register a handler **once**, before the application shares its reference. Replacing a snapshot is a synchronous reference store in one V8 isolate. Prior calls and retained pins keep their original decision. Each worker or process needs its own slot, update, and acknowledgement. A function reference retained before registration, an unrelated call path, and browser JavaScript are outside this boundary.

## Payment example

`payment-example.cjs` accepts an explicit object with a `charge` method shaped like the Demo's payment module. In an opt-in build, register the guarded handler where the service composes the RPC implementation. Keep the existing OpenTelemetry preload and supply an application-defined, non-sensitive label and response mapping. The example tests use an in-memory fake.

```js
const { GuardSlot } = require('./index.cjs');
const { registerPayment } = require('./payment-example.cjs');
const slot = new GuardSlot();
const fake = { async charge() { return 'accepted'; } };
const handle = registerPayment(slot, fake, {
  selectLabel: item => item.label,
  reject: async () => 'declined',
  record: ({ generation, mode, decision }) => { /* aggregate metadata only */ },
});
```

Call `slot.apply({ generation: 1, mode: 'observe', limit: 64, prefix: 'Demo' })` on the trusted side. Use a higher generation for each subsequent update, including withdrawal with `mode: 'off', limit: 0, prefix: '-'`. Retain the same handler. Use `slot.pin().invoke(...)` when a caller must hold a snapshot across an asynchronous boundary before evaluation.

The label selector must be synchronous, pure, and return a string. The refusal handler receives the decision followed by the original arguments, preserving the receiver. It owns the refusal response or callback and should use the application's existing return type. The normal path returns the original object or Promise by identity. The decision callback receives only generation, mode and decision. Diagnostic failures in that callback do not replace the application's response.

## Checks

From this directory, run `node test.cjs`. With a TypeScript compiler installed, check the server-only example using `tsc --strict --noEmit --target es2022 --module nodenext frontend-example.mts`. Run `./run.sh` for the [R1 protocol](../CONTRACT.md). The CLI supports only synthetic labels and is a test fixture.

For a locally available 2.2.0 image, a separate container can run these unit tests without starting the shop.

```sh
docker run --rm --network none --pull never --read-only --cap-drop ALL \
  --security-opt no-new-privileges --volume "$PWD:/adapter:ro" \
  --entrypoint /nodejs/bin/node ghcr.io/open-telemetry/demo:2.2.0-payment /adapter/test.cjs
```

The same command works with the `2.2.0-frontend` image. These checks cover runtime and handler compatibility. Real payment and Next.js application routing, telemetry continuity and verified production feed delivery need separate integration tests.
