#!/bin/sh
set -eu
cd "$(dirname "$0")"
work="$(mktemp -d "${TMPDIR:-/tmp}/ds-rust.XXXXXXXX")"
trap 'rm -f "$work/test"; rmdir "$work"' EXIT
"${RUSTC:-rustc}" --edition=2021 -D warnings --test src/lib.rs -o "$work/test"
"$work/test"
