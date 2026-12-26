#!/bin/sh
# Development installer. Build the public source snapshot without a Git checkout.
set -eu

install_from_source() {
    umask 077
    for tool in cargo curl tar; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "Missing $tool. See the build requirements in README.md." >&2
            exit 1
        }
    done
    export ORCA_WORKER_HOME="${ORCA_WORKER_HOME:-$HOME/.orcaworker}"
    case "$ORCA_WORKER_HOME" in
        /*) ;;
        *) ORCA_WORKER_HOME="$PWD/$ORCA_WORKER_HOME" ;;
    esac
    work=$(mktemp -d "${TMPDIR:-/tmp}/orca-install.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    if [ "$#" -eq 0 ]; then
        curl --proto '=https' --proto-redir '=https' -fsSL \
            https://codeload.github.com/vaquero-labs/orcaworker/tar.gz/refs/heads/main \
            -o "$work/source.tar.gz"
    elif [ "$#" -eq 2 ] && [ "$1" = --archive ]; then
        cp "$2" "$work/source.tar.gz"
    else
        echo 'Usage: sh install.sh [--archive SOURCE.tar.gz]' >&2
        exit 2
    fi
    tar -xzf "$work/source.tar.gz" -C "$work"
    (
        cd "$work/orcaworker-main"
        cargo build --locked --release --target-dir target
        target/release/orca-worker install --link
    )
    printf 'Installed. Run %s/.local/bin/orca-worker demo\n' "$HOME"
}

install_from_source "$@"
