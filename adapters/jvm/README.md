# JVM guard slot for Java and Kotlin

This JDK 17 library implements the [R1 contract](../CONTRACT.md) at an explicitly
registered method entry. Each slot starts off at generation zero. Its owner
supplies an already verified, correctly scoped policy. One compare-and-set
publishes a new immutable snapshot. A caller can hold its prior snapshot until
completion without blocking a writer.

~~~java
private final GuardSlot labels = new GuardSlot();

// At the registered call site
var snapshot = labels.pin();
var decision = snapshot.evaluate(label);
// Record only decision.generation() and decision.verdict().
return decision.invoke(() -> original(label));
~~~

Take the snapshot once before dispatching or suspending work. For asynchronous
use, carry it across the continuation as in [PinnedLabel.kt](examples/PinnedLabel.kt).
An enforcing match throws GuardSlot.Refusal before invoking the original.
Observation preserves the original result or exception. Use a higher generation
for both withdrawal and restoration. Persisted rollback checks, signature
verification and publication remain the responsibility of the trusted
integration layer.

## Checks

Run from this directory with JDK 17 or newer on PATH.

- Run ./run.sh to drive the test-only UTF-8 stdin/stdout protocol in one JVM.
- Run ./test.sh for the transcript, malformed input recovery, UTF-8 byte
  boundaries, exception and return identity, an in-flight call, and four
  racing writers. With kotlinc on PATH this also compiles and runs the Kotlin
  coroutine example.
- Run ./test.sh --otel to repeat the typed tests in local OpenTelemetry Demo
  2.2.0 ad and fraud-detection images. The script uses the preinstalled
  OpenTelemetry Java agent, disables exporters, mounts compiled classes
  read-only, and runs disposable containers with no network and no image pulls.

The isolated tests launch a fixture in place of the application entrypoint.
They establish JRE compatibility and coexistence with the bundled telemetry
agent. Business-method wiring, trace continuity, signed deployment and the
separate JDK 24+ Java agent require independent integration tests.

### Recorded compatibility run

On 2026-12-30 (arm64), the Java and Kotlin fixtures passed on the host
Temurin JDK 25.0.4.1 and in both images below. Java sources were compiled
with javac --release 17 and Kotlin with kotlinc 2.2.21 -jvm-target 17.
Both images reported OpenTelemetry Java Agent 2.23.0.

| Demo 2.2.0 image | JRE | Local image ID prefix |
|---|---|---|
| ad | 21.0.9+10 | a7a72659270a |
| fraud-detection | 17.0.17+10 | 68d2a3f96990 |
