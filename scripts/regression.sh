#!/usr/bin/env sh
# Salp 2.0 cross-platform verification & regression check.
# Usage (from repository root): ./scripts/regression.sh
set -eu

cd "$(dirname "$0")/.."

unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
	echo "Unformatted Go files:" >&2
	echo "$unformatted" >&2
	exit 1
fi

go vet ./...
exec go test -count=1 -timeout 300s ./...
