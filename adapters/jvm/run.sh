#!/bin/sh
set -eu
cd "$(dirname "$0")"
classes="$(mktemp -d -t depend-shirudo-jvm.XXXXXXXX)"
trap 'rm -rf "$classes"' EXIT
javac --release 17 -encoding UTF-8 -d "$classes" src/dev/dependshirudo/runtime/*.java test/Conformance.java
java -cp "$classes" Conformance
