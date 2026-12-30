#!/bin/sh
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
if command -v go >/dev/null 2>&1; then
    build_dir="$(mktemp -d)"
    trap 'rm -rf "$build_dir"' EXIT
    go build -o "$build_dir/conformance" ./cmd/conformance
    "$build_dir/conformance"
else
    exec docker run --pull=never --rm -i --network none --read-only \
        --cap-drop=ALL --security-opt=no-new-privileges \
        --tmpfs /tmp:rw,exec,nosuid,nodev,size=400m \
        --mount "type=bind,src=$PWD,dst=/src,readonly" -w /src \
        -e GOCACHE=/tmp/cache -e GOPROXY -e GOWORK -e GOTOOLCHAIN \
        golang:1.24.2-bookworm sh ./run.sh
fi
