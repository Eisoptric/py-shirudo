#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "$#" -eq 0 ]; then
    script=conformance.exs
elif [ "$#" -eq 1 ] && [ "$1" = test ]; then
    script=test/slot_test.exs
else
    echo "Usage: $0 [test]" >&2
    exit 2
fi
if command -v elixir >/dev/null 2>&1; then
    exec elixir "$script"
fi
exec docker run --rm -i --network none --pull never --read-only --cap-drop ALL \
    --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=32m \
    --env HOME=/tmp --env "ERL_FLAGS=+S 2:2" \
    --mount "type=bind,src=$PWD,dst=/adapter,readonly" -w /adapter \
    elixir:1.19-alpine elixir "$script"
