#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../../.." && pwd)
image=ghcr.io/open-telemetry/demo:2.2.0-recommendation
exec docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --user 65534:65534 --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
  --mount "type=bind,source=$root/target/src/depend_shirudo,target=/app/depend_shirudo,readonly" \
  --mount "type=bind,source=$root/spec/src/depend_shirudo_spec,target=/app/depend_shirudo_spec,readonly" \
  --mount "type=bind,source=$here/recommendation_guard.py,target=/app/recommendation_guard.py,readonly" \
  --mount "type=bind,source=$here/offline.py,target=/app/offline.py,readonly" \
  --workdir /app --entrypoint /venv/bin/python "$image" -B /app/offline.py
