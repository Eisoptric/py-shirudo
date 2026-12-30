#!/bin/sh
set -eu
cd "$(dirname "$0")"
image=ghcr.io/open-telemetry/demo:2.2.0-ad
lib=/usr/src/app/build/install/opentelemetry-demo-ad/lib
tmp="$(mktemp -d -t ds-otel-ad.XXXXXXXX)"
id=''
cleanup() {
    if [ -n "$id" ]; then docker rm "$id" >/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT

# Compile against exactly the application and runtime JARs in the local image.
id="$(docker create --network none --read-only --pull never "$image")"
docker cp "$id:$lib" "$tmp/lib"
docker rm "$id" >/dev/null
id=''
mkdir "$tmp/classes"
javac --release 21 -proc:none -encoding UTF-8 -cp "$tmp/lib/*" -d "$tmp/classes" \
    ../src/dev/dependshirudo/runtime/GuardSlot.java AdJourney.java
printf '%s\n' '{"flags":{}}' > "$tmp/classes/flags.json"
chmod -R a+rX "$tmp/classes"

if ! docker run --rm --pull never --network none --hostname localhost --cap-drop ALL \
    --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,size=96m \
    --mount "type=bind,src=$tmp/classes,dst=/fixture,readonly" \
    -e AD_PORT=9555 -e FLAGD_RESOLVER=file -e FLAGD_OFFLINE_FLAG_SOURCE_PATH=/fixture/flags.json \
    -e OTEL_TRACES_EXPORTER=none -e OTEL_METRICS_EXPORTER=none -e OTEL_LOGS_EXPORTER=none \
    --entrypoint java "$image" -cp "/fixture:$lib/*" AdJourney > "$tmp/journey.log" 2>&1; then
    echo 'Isolated ad RPC test failed' >&2
    grep -E 'AssertionError|Exception in thread|Error: Could not|^Caused by' "$tmp/journey.log" >&2 || true
    exit 1
fi

# The official ad logs include category labels. Check only the trace metadata
# here and emit a compact result, then remove the temporary log.
trace="$(sed -n 's/^FIXTURE trace_id=//p' "$tmp/journey.log")"
test -n "$trace"
awk -v expected="trace_id=$trace" '
    /oteldemo.AdService - Targeted ad request received/ {
        count++
        if (index($0, expected) == 0) bad++
    }
    /UnknownHostException/ { bad++ }
    END { if (count != 6 || bad) exit 1 }
' "$tmp/journey.log" || {
    echo 'Expected six traced ad RPCs in the same trace and no hostname failures' >&2
    exit 1
}
grep '^PASS ad RPC client' "$tmp/journey.log"
echo 'PASS all six server calls propagated the original caller trace'
