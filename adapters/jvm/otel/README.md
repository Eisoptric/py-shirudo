# OpenTelemetry Demo 2.2.0 · Java ad RPC check

Run `./adapters/jvm/otel/run.sh` from the repository root with Docker, a
JDK 21+ compiler and the local `ghcr.io/open-telemetry/demo:2.2.0-ad` image.

The script compiles the test caller against the original image’s packaged
JARs in a temporary directory. A disposable container runs the unmodified
[AdService](https://github.com/open-telemetry/opentelemetry-demo/blob/2.2.0/src/ad/src/main/java/oteldemo/AdService.java)
via its public `main` method and a typed client in the same JVM. A loopback
gRPC channel connects them. No ports are published, the network is disabled,
the feature flags come from an empty local test file, and telemetry exporters
are off. The bundled OpenTelemetry Java agent remains loaded.

## What the test proves

A fixed wrapper around this fixture’s `AdServiceBlockingStub.getAds` pins a
guard snapshot at the start of a call. Two ordinary catalog categories
produce distinct deterministic ad responses. The fixture compares full
protobuf replies with the originals.

| Step | Expected result |
|---|---|
| Initial state | Two normal RPCs return one and three ads respectively |
| Observe A | The would-block call returns its original ad reply |
| Enforce A | The first category is refused locally. The second call pins A before dispatch |
| Enforce B | A new call to the second category is refused. The retained call still sends through A. The first category succeeds |
| Restore A | The first category is refused again |
| Withdraw | The original first-category reply returns |

The check requires six server calls and three local refusals. The fixture
validates the caller span around every invocation and compares it with the
trace metadata of all six server requests. Temporary JAR copies and logs
are removed on exit. The server shuts down with its original JVM hook.

The scope is this explicit client boundary. The private ad handler and
library methods inside the service are unchanged. Other callers do not pass
through this fixture. There is no production enrollment, signed publication
or claim of server-wide coverage.

Verified on arm64, JRE 21.0.9+10, bundled Java agent 2.23.0, image ID prefix
`a7a72659270a`. The single-process test and all six trace checks passed.
