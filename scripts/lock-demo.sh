#!/bin/sh
# The demo's dependency lock.
#
#   scripts/lock-demo.sh           compile demo/shop/requirements.in into
#                                  requirements.lock: every dependency, direct
#                                  and transitive, exact version and hashes
#   scripts/lock-demo.sh --check   fail if the lock no longer matches the input
#                                  (what a CI job runs)
#
# Compiled in the image the shop runs on, so the resolution is for that Python.
set -e
REPO="$(cd "$(dirname "$0")/.." && pwd)"
SHOP="$REPO/demo/shop"
compile() {   # $1: output file name inside demo/shop
  docker run --rm -v "$SHOP":/w -w /w python:3.12-slim sh -c "
    pip install -q --root-user-action=ignore --disable-pip-version-check pip-tools >/dev/null 2>&1 &&
    cp requirements.lock /tmp/out.lock 2>/dev/null;
    pip-compile -q --generate-hashes --strip-extras --output-file /tmp/out.lock requirements.in 2>&1 | grep -v WARNING;
    sed 's#--output-file=/tmp/out.lock#--output-file=requirements.lock#' /tmp/out.lock > $1 && chmod 644 $1"
}
if [ "${1:-}" = "--check" ]; then
  compile .requirements.check
  if diff -q "$SHOP/requirements.lock" "$SHOP/.requirements.check" >/dev/null; then
    rm -f "$SHOP/.requirements.check"; echo "requirements.lock matches requirements.in"
  else
    diff "$SHOP/requirements.lock" "$SHOP/.requirements.check" | head -20
    rm -f "$SHOP/.requirements.check"
    echo "requirements.lock is out of date: run scripts/lock-demo.sh"; exit 1
  fi
else
  compile requirements.lock
  echo "wrote demo/shop/requirements.lock ($(grep -c '^[a-z0-9]' "$SHOP/requirements.lock") packages)"
fi
