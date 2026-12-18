#!/usr/bin/env sh
# Cross-build one unified Salp executable per platform.
set -eu
module_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$module_root"
out="${1:-dist/cross}"
roots=${SALP_UPDATE_ROOTS:-}
case "$roots" in
  *[!A-Za-z0-9_,-]*) echo "Invalid SALP_UPDATE_ROOTS format" >&2; exit 1 ;;
esac
ldflags="-s -w -X github.com/w3743/salp/internal/agentcli.Version=${SALP_VERSION:-dev} -X github.com/w3743/salp/internal/appnode.ReleaseUpdateRoots=$roots"
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/arm64; do
  os="${target%/*}" arch="${target#*/}"
  dir="$out/$os-$arch"
  mkdir -p "$dir"
  ext=""; [ "$os" != "windows" ] || ext=".exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -tags builtin_official_plugins \
    -ldflags="$ldflags" -o "$dir/salp$ext" ./cmd/salp
  echo "OK $target -> $dir/salp$ext"
  if [ "$os" = windows ] && [ "${SALP_BUILD_DESKTOP_GUI:-0}" = 1 ]; then
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -tags builtin_official_plugins \
      -ldflags="$ldflags -H=windowsgui -X main.DesktopGUI=1" \
      -o "$dir/salp-desktop.exe" ./cmd/salp
    echo "OK $target GUI -> $dir/salp-desktop.exe"
  fi
done
