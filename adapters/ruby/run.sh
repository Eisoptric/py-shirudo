#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec ruby --disable-gems fixture.rb
