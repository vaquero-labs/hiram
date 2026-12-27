#!/bin/sh
# Hiram v0.0.1-beta. Installs only the CLI. No sudo, profile edits or engine downloads.
# A separate shell keeps options, traps, variables and failures out of the caller.
if /bin/sh -eu -s -- <<'HIRAM_INSTALL'
install_hiram() {
    umask 077
    user_path=${PATH:-}
    PATH=/usr/bin:/bin
    export PATH
    [ "$(uname -sm)" = "Darwin arm64" ] || {
        echo 'This beta requires macOS on Apple silicon. See https://hiram.sh/docs' >&2
        exit 1
    }
    case "${HOME:-}" in /*) ;; *) echo 'Expected an absolute HOME' >&2; exit 1 ;; esac
    url=https://github.com/vaquero-labs/hiram/releases/download/v0.0.1-beta/hiram-darwin-arm64.gz
    archive=89b24b94d0a32eab015ff88e99ad71e5a11094bde84a7ffbb249337c021f1cb4
    binary=e5b4c55322f361a94de56fd5fd6b0f90bf44bd117b2711661e71299f9d08c8a6
    bin="$HOME/.local/bin"
    dest="$bin/hiram"
    verify() {
        digest=$(shasum -a 256 < "$1") || return 1
        [ "${digest%% *}" = "$2" ]
    }
    if [ -L "$dest" ] || [ -e "$dest" ]; then
        if [ -L "$dest" ] || [ ! -f "$dest" ] || [ ! -x "$dest" ] || ! verify "$dest" "$binary"; then
            echo "An installation already exists at $dest. No files were changed." >&2
            exit 1
        fi
    else
        mkdir -p "$bin"
        stage=$(mktemp -d "$bin/.hiram.XXXXXXXX")
        trap 'rm -rf "$stage"' EXIT
        trap 'exit 1' HUP INT TERM
        curl -q --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 180 \
            -fsSL "$url" -o "$stage/cli.gz"
        verify "$stage/cli.gz" "$archive" || { echo 'Compressed file SHA-256 mismatch' >&2; exit 1; }
        gzip -dc "$stage/cli.gz" > "$stage/cli"
        verify "$stage/cli" "$binary" || { echo 'Hiram SHA-256 mismatch' >&2; exit 1; }
        chmod 700 "$stage/cli"
        codesign --verify --strict "$stage/cli"
        ln "$stage/cli" "$dest"
    fi
    # For pipe installs, reuse an existing, user-owned personal bin on PATH.
    case ":$user_path:" in
        *":$bin:"*) ;;
        *":$HOME/bin:"*)
            if [ -d "$HOME/bin" ] && [ -O "$HOME/bin" ] && [ -w "$HOME/bin" ] &&
               [ ! -L "$HOME/bin" ] && [ ! -e "$HOME/bin/hiram" ] && [ ! -L "$HOME/bin/hiram" ]; then
                ln -s "$dest" "$HOME/bin/hiram"
            fi
            ;;
    esac
    "$dest" --version
    echo "Installed at $dest"
    echo 'Next, choose an engine at https://hiram.sh/docs'
}
install_hiram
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
