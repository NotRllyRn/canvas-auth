#!/usr/bin/env bash
set -euo pipefail

number='(0|[1-9][0-9]*)'
if [[ $# != 2 || ! $1 =~ ^v$number\.$number\.$number$ || -z $2 ]]; then
  echo "Usage: $0 vX.Y.Z OUTPUT_DIR" >&2
  exit 2
fi

version=$1
out=$2
if [[ $out != /* ]]; then
  out="$PWD/$out"
fi
# Claim a fresh directory so concurrent builds cannot mix versions.
mkdir -p "$(dirname "$out")"
mkdir "$out"

cd "$(dirname "${BASH_SOURCE[0]}")/.."
files=()
for target in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64; do
  name="canvas-auth-$version-$target"
  if [[ $target == windows-* ]]; then
    name+=.exe
  fi
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} \
    go build -trimpath -buildvcs=false -ldflags="-X main.version=$version" \
      -o "$out/$name" ./cmd/canvas-auth
  files+=("$name")
done

cd "$out"
sha256sum "${files[@]}" > SHA256SUMS
