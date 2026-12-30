#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp="$(mktemp -d -t depend-shirudo-jvm.XXXXXXXX)"
trap 'rm -rf "$tmp"' EXIT
classes="$tmp/classes"
mkdir "$classes"
javac --release 17 -encoding UTF-8 -Xlint:all -Werror -d "$classes" \
  src/dev/dependshirudo/runtime/*.java test/*.java
java -cp "$classes" GuardSlotTest
java -cp "$classes" Conformance < test/protocol.in > "$tmp/protocol.out"
diff -u test/protocol.expected "$tmp/protocol.out"
printf 'APPLY 1 observe 4 Z\nCALL \377\nCALL x\302\240y\nCALL test\nQUIT\n' |
    java -cp "$classes" Conformance > "$tmp/encoding.out"
printf 'OK 1\nERROR\nERROR\nRESULT 1 pass 1\nBYE\n' > "$tmp/encoding.expected"
diff -u "$tmp/encoding.expected" "$tmp/encoding.out"
echo 'R1 golden transcript and malformed UTF-8 recovery passed'
if command -v kotlinc >/dev/null 2>&1; then
    kotlinc -jvm-target 17 -classpath "$classes" -include-runtime \
      -d "$classes/kotlin-example.jar" examples/PinnedLabel.kt examples/MethodPrice.kt
    java -cp "$classes:$classes/kotlin-example.jar" PinnedLabelKt
    java -cp "$classes:$classes/kotlin-example.jar" MethodPriceKt
else
    echo 'Kotlin example skipped (kotlinc unavailable)'
fi

if [ "$#" -eq 0 ]; then exit 0; fi
if [ "$#" -ne 1 ] || [ "$1" != "--otel" ]; then
    echo 'usage: ./test.sh [--otel]' >&2
    exit 2
fi

# Read-only classes are accessible to the distroless non-root user.
chmod -R a+rX "$classes"
run_example() {
    docker run --rm -i --pull never --network none --cap-drop ALL \
      --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=96m \
      --mount "type=bind,src=$classes,dst=/fixture,readonly" \
      -e OTEL_TRACES_EXPORTER=none -e OTEL_METRICS_EXPORTER=none -e OTEL_LOGS_EXPORTER=none \
      --entrypoint java "$1" -cp /fixture:/fixture/kotlin-example.jar "$2"
}
for service in ad fraud-detection; do
    image="ghcr.io/open-telemetry/demo:2.2.0-$service"
    echo "Isolated fixture in $image"
    run_example "$image" GuardSlotTest </dev/null
    if [ -f "$classes/kotlin-example.jar" ]; then
        run_example "$image" PinnedLabelKt </dev/null
        run_example "$image" MethodPriceKt </dev/null
    fi
done
