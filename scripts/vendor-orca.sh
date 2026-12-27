#!/bin/sh
# Stage exactly one platform image. The release archive includes this file.
set -eu
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64|Darwin-x86_64) name=OrcaSlicer_Mac_universal_V2.5.3.dmg ;;
  Linux-x86_64) name=OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage ;;
  Linux-aarch64) name=OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage ;;
  *) echo 'Unsupported OrcaSlicer host' >&2; exit 1 ;;
esac
dir=workers/orca/vendor
dest=$dir/$name
# Read the reviewed checksum used by the runtime.
hash=$(awk -v name="$name" '$2==name {print $1}' workers/orca/images.sha256)
test "${#hash}" = 64
verify() {
  if command -v sha256sum >/dev/null; then
    value=$(sha256sum "$1")
  else
    value=$(shasum -a 256 "$1")
  fi
  [ "${value%% *}" = "$hash" ] || { echo 'OrcaSlicer image digest mismatch' >&2; exit 1; }
}
if [ -z "${1:-}" ] && [ -f "$dest" ]; then
  verify "$dest"
  exit 0
fi
mkdir -p "$dir"
tmp=$(mktemp "$dir/image.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
if [ -n "${1:-}" ]; then
  cp "$1" "$tmp"
elif [ -f "$HOME/Downloads/$name" ]; then
  cp "$HOME/Downloads/$name" "$tmp"
else
  curl -q --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 900 -fsSL \
    "https://github.com/OrcaSlicer/OrcaSlicer/releases/download/v2.5.3/$name" -o "$tmp"
fi
verify "$tmp"
mv "$tmp" "$dest"
