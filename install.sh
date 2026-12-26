#!/bin/sh
# Install Hiram Orca from a Hiram source archive.
set -eu
install_hiram() {
    umask 077
    for tool in cargo tar; do
        command -v "$tool" >/dev/null 2>&1 || { echo "Missing $tool" >&2; exit 1; }
    done
    : "${HOME:?Missing HOME}"
    export HIRAM_HOME="${HIRAM_HOME-$HOME/.hiram}"
    case "$HIRAM_HOME" in
        /*) ;;
        *) echo 'HIRAM_HOME must be absolute' >&2; exit 2 ;;
    esac
    work=$(mktemp -d "${TMPDIR:-/tmp}/hiram-install.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    if [ "$#" -eq 0 ]; then
        curl -q --proto '=https' --proto-redir '=https' -fsSL \
            https://codeload.github.com/vaquero-labs/hiram/tar.gz/refs/heads/main \
            -o "$work/source.tar.gz"
    elif [ "$#" -eq 2 ] && [ "$1" = --archive ]; then
        cp "$2" "$work/source.tar.gz"
    else
        echo 'Usage: sh install.sh [--archive SOURCE.tar.gz]' >&2
        exit 2
    fi
    mkdir "$work/source"
    tar -xzf "$work/source.tar.gz" --strip-components=1 -C "$work/source"
    (
        cd "$work/source"
        cargo build -p hiram -p hiram-orca --locked --release --target-dir target
        target/release/hiram-orca install --link
    )
    printf 'Installed. Run %s/.local/bin/hiram orca doctor\n' "$HOME"
}
install_hiram "$@"
