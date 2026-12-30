#!/bin/sh
set -eu
cd "$(dirname "$0")"
work="$(mktemp -d "${TMPDIR:-/tmp}/ds-cpp.XXXXXXXX")"
trap 'rm -f "$work/fixture"; rmdir "$work"' EXIT
"${CXX:-c++}" -std=c++17 -pthread -Wall -Wextra -Wpedantic fixture.cpp -o "$work/fixture"
"$work/fixture"
