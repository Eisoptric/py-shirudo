#!/bin/sh
set -eu
cd "$(dirname "$0")"
work="$(mktemp -d "${TMPDIR:-/tmp}/ds-cpp.XXXXXXXX")"
trap 'rm -f "$work/test"; rmdir "$work"' EXIT
"${CXX:-c++}" -std=c++17 -pthread -Wall -Wextra -Wpedantic -Werror test.cpp -o "$work/test"
"$work/test"
echo 'C++ slot tests passed'
