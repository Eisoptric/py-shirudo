#!/bin/bash
set -euo pipefail
adapter=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image=ghcr.io/open-telemetry/demo:2.2.0-payment
id=$(docker image inspect --format '{{.Id}}' "$image")
printf 'Local payment image %s\n' "$id"
options=(--rm --network none --read-only --pull never --cap-drop ALL
  --security-opt no-new-privileges --mount "type=bind,src=$adapter,dst=/adapter,readonly"
  --entrypoint /nodejs/bin/node)
# Compile the source-level test variant *before* its Node process starts.
# No upstream file is stored on the host or written to either container.
docker run "${options[@]}" "$id" /adapter/otel/compose-test.cjs |
  docker run "${options[@]}" -i "$id" --input-type=commonjs -
