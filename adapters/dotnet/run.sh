#!/bin/sh
set -eu

here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
case "${1:-}" in
  '') project=Fixture ;;
  --test) project=Checks ;;
  *) echo 'usage: run.sh [--test]' >&2; exit 2 ;;
esac

# The conformance host is separate from both the Operator and the application.
if ! command -v dotnet >/dev/null 2>&1 || ! dotnet --list-sdks 2>/dev/null | grep -q '^10\.'; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Requires .NET 10 SDK or the cached official SDK container." >&2
    exit 1
  fi
  exec docker run --rm -i --pull never --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m \
    --mount "type=bind,source=$here,target=/adapter,readonly" \
    --env HOME=/tmp --env DOTNET_NOLOGO=1 --env DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    --workdir /adapter mcr.microsoft.com/dotnet/sdk:10.0 /bin/sh ./run.sh "$@"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/depend-shirudo-dotnet.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_CLI_HOME="$work/home"
export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1 MSBUILDDISABLENODEREUSE=1
cd "$here"
if ! dotnet build "$project/$project.csproj" -c Release --nologo --verbosity quiet \
  --disable-build-servers --artifacts-path "$work/out" \
  -p:UseSharedCompilation=false -p:RestoreConfigFile="$here/NuGet.Config" >"$work/build.log" 2>&1; then
  cat "$work/build.log" >&2
  exit 1
fi
dotnet "$work/out/bin/$project/release/$project.dll"
