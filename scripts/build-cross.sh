#!/usr/bin/env sh
# Cross-build Salp 2.0 daemon, CLI and desktop single-file binary.
# Usage (from repository root): ./scripts/build-cross.sh [outdir]
set -eu

out="${1:-dist/cross}"
module_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$module_root"

for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
	os="${target%/*}"
	arch="${target#*/}"
	dir="$out/$os-$arch"
	mkdir -p "$dir"
	ext=""
	[ "$os" = "windows" ] && ext=".exe"
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$dir/salpd$ext" ./cmd/salpd
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$dir/salpctl$ext" ./cmd/salpctl
	if [ "$os" = "windows" ]; then
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -tags builtin_official_plugins -o "$dir/salp-desktop$ext" ./cmd/salp-desktop
	else
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$dir/salp-desktop$ext" ./cmd/salp-desktop
	fi
	echo "OK $os/$arch -> $dir"
done
