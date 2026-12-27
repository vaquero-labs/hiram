#!/bin/sh
# Build unified Hiram from this checkout or an explicitly supplied source archive.
(
    set -eu
    umask 077
    : "${HOME:?Missing HOME}"
    export HIRAM_HOME="${HIRAM_HOME-$HOME/.hiram}"
    case "$HIRAM_HOME" in
        /*) ;;
        *) echo 'HIRAM_HOME must be absolute' >&2; exit 2 ;;
    esac
    if [ "$#" -eq 0 ]; then
        CDPATH='' cd "$(dirname "$0")"
        if [ ! -f cli/Cargo.toml ] || [ ! -f workers/orca/Cargo.toml ]; then
            echo 'Run sh ./install.sh from a Hiram checkout or supply --archive SOURCE.tar.gz' >&2
            exit 2
        fi
    elif [ "$#" -eq 2 ] && [ "$1" = --archive ]; then
        work=$(mktemp -d "${TMPDIR:-/tmp}/hiram-install.XXXXXXXX")
        trap 'rm -rf "$work"' 0
        trap 'exit 1' HUP INT TERM
        tar -xzf "$2" --strip-components=1 -C "$work"
        cd "$work"
    else
        echo 'Usage: sh install.sh [--archive SOURCE.tar.gz]' >&2
        exit 2
    fi
    sh scripts/vendor-orca.sh "${IMAGE:-}"
    HIRAM_ORCA_EMBED_IMAGE=vendored cargo build -p hiram --frozen --release --target-dir target
    target/release/hiram orca install --link >/dev/null
    cli="$HOME/.local/bin/hiram"
    version=$("$cli" --version)
    printf 'Installed %s at %s\n' "$version" "$cli"
    if [ "$(command -v hiram || :)" != "$cli" ]; then
        echo 'export PATH="$HOME/.local/bin:$PATH"'
    fi
    echo 'Try: hiram cam demo'
)
