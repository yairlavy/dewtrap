#!/bin/sh
# Fills version and sha256 in a dewtrap Homebrew formula from a published release's .sha256 files.
#   packaging/homebrew/update.sh X.Y.Z [formula]   (formula defaults to the template next to this script)
# Each sha256 line ends with "# <target>"; that comment says which archive's checksum goes there.
set -eu

version=${1:?usage: update.sh X.Y.Z [formula]}
version=${version#v}
case "$version" in
  *[!0-9A-Za-z.-]* | "" | -*) echo "update.sh: error: not a version: $version" >&2; exit 2 ;;
esac
formula=${2:-$(dirname "$0")/dewtrap.rb}
base="https://github.com/yairlavy/dewtrap/releases/download/v$version"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

sed "s/^  version \".*\"/  version \"$version\"/" "$formula" > "$tmp"
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
  sum=$(curl -fsSL "$base/dewtrap-$target.tar.gz.sha256" | cut -d' ' -f1)
  case "$sum" in
    *[!0-9a-f]* | "") echo "update.sh: error: cannot read the checksum of dewtrap-$target.tar.gz" >&2; exit 1 ;;
  esac
  [ ${#sum} -eq 64 ] || { echo "update.sh: error: bad checksum for dewtrap-$target.tar.gz: $sum" >&2; exit 1; }
  sed "s/sha256 \"[0-9a-f]*\" # $target\$/sha256 \"$sum\" # $target/" "$tmp" > "$tmp.new" && mv "$tmp.new" "$tmp"
done
grep -q 'sha256 "0\{64\}"' "$tmp" && { echo "update.sh: error: a checksum was not filled in" >&2; exit 1; }
cp "$tmp" "$formula"
echo "updated $formula to $version"
