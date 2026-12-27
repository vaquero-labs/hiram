#!/bin/sh
# Install Hiram Orca from a Hiram source archive.
# A separate shell keeps options, traps, variables and failures out of the caller.
if /bin/sh -eu -s -- "$@" <<'HIRAM_INSTALL'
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
        cargo build -p hiram --locked --release --target-dir target
        target/release/hiram orca install --link
    )
    printf 'Installed. Run %s/.local/bin/hiram orca doctor\n' "$HOME"
}
install_hiram "$@"
HIRAM_INSTALL
then
    case ":${PATH:-}:" in
        *":$HOME/.local/bin:"*) ;;
        *)
            export PATH="$HOME/.local/bin${PATH:+:$PATH}"
            if [ -z "${ZSH_EVAL_CONTEXT:-}" ] && [ -z "${BASH_SOURCE:-}" ] && [ ! -x "$HOME/bin/hiram" ]; then
                echo 'In the parent shell, run ~/.local/bin/hiram or add ~/.local/bin to PATH.'
            fi
            ;;
    esac
else
    # A failed install must not exit an interactive shell or change PATH.
    false
fi
