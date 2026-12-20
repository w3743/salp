#!/bin/sh
# Salp one-line installer for Linux and macOS.
# Usage: curl -fsSL https://w3743.github.io/salp/install.sh | sh
set -eu

REPO="w3743/salp"
FALLBACK_MANIFEST="https://w3743.github.io/salp/official-fallback-v2.json"

detect_os() {
    case "$(uname -s)" in
        Linux) echo "linux" ;;
        Darwin) echo "darwin" ;;
        *)
            echo "salp installer: unsupported OS $(uname -s)" >&2
            exit 1
            ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *)
            echo "salp installer: unsupported architecture $(uname -m)" >&2
            exit 1
            ;;
    esac
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        echo "salp installer: curl or wget is required" >&2
        exit 1
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        echo "salp installer: sha256sum or shasum is required" >&2
        exit 1
    fi
}

resolve_tag() {
    if [ -n "${SALP_VERSION:-}" ]; then
        case "$SALP_VERSION" in
            v*) echo "$SALP_VERSION" ;;
            *) echo "v$SALP_VERSION" ;;
        esac
        return
    fi
    meta="$TMPDIR_SALP/latest.json"
    if fetch "https://api.github.com/repos/$REPO/releases/latest" "$meta" 2>/dev/null; then
        tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$meta" | head -n 1)"
        if [ -n "$tag" ]; then
            echo "$tag"
            return
        fi
    fi
    if fetch "$FALLBACK_MANIFEST" "$meta" 2>/dev/null; then
        ver="$(sed -n 's/.*"core_version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$meta" | head -n 1)"
        if [ -n "$ver" ]; then
            case "$ver" in
                v*) echo "$ver" ;;
                *) echo "v$ver" ;;
            esac
            return
        fi
    fi
    echo "salp installer: failed to determine latest release tag" >&2
    exit 1
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
ASSET="salp-${OS}-${ARCH}.tar.gz"
TMPDIR_SALP="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_SALP"' EXIT

TAG="$(resolve_tag)"
BASE_URL="https://github.com/$REPO/releases/download/$TAG"

echo "Downloading Salp $TAG ($ASSET)..."
fetch "$BASE_URL/$ASSET" "$TMPDIR_SALP/$ASSET"
fetch "$BASE_URL/SHA256SUMS" "$TMPDIR_SALP/SHA256SUMS"

EXPECTED="$(awk -v a="$ASSET" '$2 == a || $2 == "*"a {print $1; exit}' "$TMPDIR_SALP/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
    echo "salp installer: checksum entry for $ASSET not found in SHA256SUMS" >&2
    exit 1
fi
ACTUAL="$(sha256_file "$TMPDIR_SALP/$ASSET")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "salp installer: SHA-256 verification failed for $ASSET (expected $EXPECTED, got $ACTUAL)" >&2
    exit 1
fi

tar -xzf "$TMPDIR_SALP/$ASSET" -C "$TMPDIR_SALP"
if [ ! -f "$TMPDIR_SALP/salp" ]; then
    echo "salp installer: salp binary not found inside $ASSET" >&2
    exit 1
fi
chmod +x "$TMPDIR_SALP/salp"
"$TMPDIR_SALP/salp" install

INSTALL_PATH="$HOME/.local/bin/salp"
"$INSTALL_PATH" version
echo "Run 'salp' in a new terminal (or after sourcing your shell profile) to open Salp."
