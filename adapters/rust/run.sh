#!/bin/sh
set -eu
cd "$(dirname "$0")"
work="$(mktemp -d "${TMPDIR:-/tmp}/ds-rust.XXXXXXXX")"
trap 'rm -f "$work/fixture"; rmdir "$work"' EXIT
"${RUSTC:-rustc}" --edition=2021 -D warnings fixture.rs -o "$work/fixture"
"$work/fixture"
