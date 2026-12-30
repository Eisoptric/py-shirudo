#!/bin/sh
set -eu
cd "$(dirname "$0")"
if command -v php >/dev/null 2>&1 && php -n -r 'exit(PHP_VERSION_ID >= 80200 ? 0 : 1);'; then
    exec php -n fixture.php
fi
exec docker run --rm --pull never -i --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user 65534:65534 \
    --mount "type=bind,src=$PWD,dst=/adapter,readonly" --entrypoint php \
    ghcr.io/open-telemetry/demo:2.2.0-quote -n /adapter/fixture.php
