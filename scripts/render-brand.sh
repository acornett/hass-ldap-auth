#!/bin/sh
# Rasterize brand/icon.svg and brand/logo.svg with pinned resvg 0.50.0.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dest=${1:-$root/custom_components/ldap_auth/brand}
# 0.50.0's published linux binary needs glibc 2.43 and does not run on
# glibc 2.39 (this workstation and GitHub ubuntu-24.04). 0.45.1 does.
version=0.45.1
asset=resvg-linux-x86_64.tar.gz
sum=3c1d52850a78bc4ed0e9d05605b53ad21bb5313184f14bf72515d29cb98cda10
cache=$root/.cache/resvg-$version
mkdir -p "$cache" "$dest"
if [ ! -x "$cache/resvg" ]; then
  archive=$(mktemp)
  curl -fsSL -o "$archive" \
    "https://github.com/linebender/resvg/releases/download/v${version}/${asset}"
  echo "$sum  $archive" | sha256sum -c -
  tar -xzf "$archive" -C "$cache"
  rm -f "$archive"
  if [ ! -x "$cache/resvg" ]; then
    found=$(find "$cache" -type f -name resvg | head -n 1)
    if [ -z "$found" ]; then
      echo "resvg binary was not in the archive" >&2
      exit 1
    fi
    mv "$found" "$cache/resvg"
    chmod +x "$cache/resvg"
  fi
fi
fonts=$root/third_party/dejavu
# Skip system fonts so a laptop and CI rasterize the word with the bundled face.
"$cache/resvg" --skip-system-fonts --use-fonts-dir "$fonts" --width 256 "$root/brand/icon.svg" "$dest/icon.png"
"$cache/resvg" --skip-system-fonts --use-fonts-dir "$fonts" --width 512 "$root/brand/icon.svg" "$dest/icon@2x.png"
"$cache/resvg" --skip-system-fonts --use-fonts-dir "$fonts" --height 256 "$root/brand/logo.svg" "$dest/logo.png"
"$cache/resvg" --skip-system-fonts --use-fonts-dir "$fonts" --height 512 "$root/brand/logo.svg" "$dest/logo@2x.png"
