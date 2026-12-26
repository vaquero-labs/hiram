#!/bin/sh
# Verify the preview before handing installation to the native executable.
set -eu
install_worker() {
    [ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || { echo "Requires Darwin arm64" >&2; exit 1; }
    umask 077
    work=$(mktemp -d "${TMPDIR:-/tmp}/hiram-install.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    assets=
    image=
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --assets) assets=${2:?Missing assets directory} ;;
            --from-file) image=${2:?Missing engine image} ;;
            *) echo "Usage: install.sh [--assets DIR] [--from-file IMAGE]" >&2; exit 2 ;;
        esac
        shift 2
    done
    fetch() {
        name="$1-darwin-arm64"
        if [ -n "$assets" ]; then
            cp "$assets/$name" "$work/$1"
        else
            /usr/bin/curl -q --proto '=https' --proto-redir '=https' -fsSL \
                "https://github.com/vaquero-labs/hiram/releases/download/v@VERSION@/$name" -o "$work/$1"
        fi
        sum=$(/usr/bin/openssl dgst -sha256 -r "$work/$1")
        [ "${sum%% *}" = "$2" ] || { echo "$1 SHA-256 mismatch" >&2; exit 1; }
        chmod 700 "$work/$1"
    }
    fetch hiram '@CLI_DIGEST@'
    fetch hiram-orca '@DIGEST@'
    if [ -n "$image" ]; then set -- --from-file "$image"; fi
    "$work/hiram-orca" install --link "$@"
}
install_worker "$@"
