#!/bin/sh
# Installs the dewtrap binary from GitHub Releases, after checking its SHA-256.
#   curl -fsSL https://raw.githubusercontent.com/yairlavy/dewtrap/main/install.sh | sh  # dewtrap:ignore SH-002 documented one-liner; README also shows download-then-run
# Environment: DEWTRAP_VERSION (default: latest, or a tag like v0.1.0)
#              DEWTRAP_INSTALL_DIR (default: ~/.local/bin; no root needed)
set -eu

repo="yairlavy/dewtrap"
version="${DEWTRAP_VERSION:-latest}"
dir="${DEWTRAP_INSTALL_DIR:-$HOME/.local/bin}"

fail() { echo "dewtrap install: $*" >&2; exit 1; }

case "$(uname -s)" in
  Linux) os="unknown-linux-musl" ;;
  Darwin) os="apple-darwin" ;;
  *) fail "unsupported OS $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch="x86_64" ;;
  arm64 | aarch64) arch="aarch64" ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac
target="$arch-$os"
archive="dewtrap-$target.tar.gz"

if [ "$version" = "latest" ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

command -v curl >/dev/null || fail "curl is required"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "dewtrap install: downloading $archive ($version)"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$archive" "$base/$archive" || fail "download failed"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$archive.sha256" "$base/$archive.sha256" || fail "checksum download failed"

expected="$(cut -d ' ' -f 1 < "$tmp/$archive.sha256")"
if command -v sha256sum >/dev/null; then
  actual="$(sha256sum "$tmp/$archive" | cut -d ' ' -f 1)"
else
  actual="$(shasum -a 256 "$tmp/$archive" | cut -d ' ' -f 1)"
fi
[ -n "$expected" ] && [ "$expected" = "$actual" ] || fail "checksum mismatch: expected $expected, got $actual"

tar xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$dir"
install -m 0755 "$tmp/dewtrap-$target/dewtrap" "$dir/dewtrap"
echo "dewtrap install: installed $("$dir/dewtrap" --version) to $dir/dewtrap"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "dewtrap install: add $dir to your PATH, for example: export PATH=\"$dir:\$PATH\"" ;;
esac
