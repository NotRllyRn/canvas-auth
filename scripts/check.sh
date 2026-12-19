#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

unformatted=$(gofmt -l .)
if [[ -n $unformatted ]]; then
  printf 'Run gofmt -w on these files:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet ./...
(cd examples/consumer && GOWORK=off go vet ./...)
npx --yes @biomejs/biome@2.6.11 ci AGENTS.md README.md docs .github/workflows
