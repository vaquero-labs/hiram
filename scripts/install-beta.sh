#!/bin/sh
# Hiram v0.0.2-beta. Single native CLI with STEP, NC verification and OrcaSlicer.
(
    set -eu
    umask 077
    user_path=${PATH-}
    PATH=/usr/bin:/bin
    export PATH
    quiet=0
    for option do
        case "$option" in
            -h|--help)
                echo 'Usage: sh install.sh [-q | --quiet] [-h | --help]'
                echo 'Install Hiram v0.0.2-beta for Apple silicon without editing shell profiles.'
                echo 'HIRAM_INSTALL_DIR sets an absolute bin directory (default $HOME/.local/bin).'
                echo 'Quiet mode suppresses success messages. Warnings and errors go to stderr.'
                exit 0 ;;
            -q|--quiet) quiet=1 ;;
            *) printf 'Unknown option %s. See --help.\n' "$option" >&2; exit 2 ;;
        esac
    done
    bin=${HIRAM_INSTALL_DIR-}
    if [ -z "$bin" ]; then
        case "${HOME-}" in /*) ;; *) echo 'Expected an absolute HOME' >&2; exit 2 ;; esac
        bin="$HOME/.local/bin"
    fi
    case "$bin" in /*) ;; *) echo 'HIRAM_INSTALL_DIR must be absolute' >&2; exit 2 ;; esac
    while [ "${bin%/}" != "$bin" ]; do bin=${bin%/}; done
    [ -n "$bin" ] || { echo 'Choose a bin directory other than /' >&2; exit 2; }
    # A translated terminal can report x86_64 on Apple silicon.
    if [ "$(uname -s)" != Darwin ] ||
       { [ "$(uname -m)" != arm64 ] && [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || :)" != 1 ]; }; then
        echo 'This beta requires macOS on Apple silicon. See https://hiram.sh/docs' >&2
        exit 1
    fi
    for tool in shasum curl mktemp gzip codesign mkdir chmod ln rm; do
        command -v "$tool" >/dev/null || { printf 'Missing required tool: %s\n' "$tool" >&2; exit 1; }
    done
    url=https://github.com/vaquero-labs/hiram/releases/download/v0.0.2-beta/hiram-darwin-arm64.gz
    archive=249a341f39a73a239bdbf65c4cf54dc47ab361ae989b455e670bab92734d77aa
    binary=8c32e8b47a8cbc05be32c4b06d2c625a7d7f56ca6fbba1fd4859093e2a7ca388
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
        trap 'rm -rf "$stage"' 0
        trap 'exit 1' HUP INT TERM
        if [ "$quiet" = 0 ]; then
            echo 'Downloading Hiram 0.0.2-beta for Apple silicon (321.15 MiB)...'
        fi
        curl -q --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 1800 \
            -fsSL "$url" -o "$stage/cli.gz"
        verify "$stage/cli.gz" "$archive" || { echo 'Compressed file SHA-256 mismatch' >&2; exit 1; }
        gzip -dc "$stage/cli.gz" > "$stage/cli"
        verify "$stage/cli" "$binary" || { echo 'Hiram SHA-256 mismatch' >&2; exit 1; }
        chmod 700 "$stage/cli"
        codesign --verify --strict "$stage/cli"
        ln "$stage/cli" "$dest"
    fi
    version=$("$dest" --version)
    [ "$version" = "hiram 0.0.2-beta" ] || { echo "Unexpected Hiram version" >&2; exit 1; }
    # Resolve against the original PATH, but never run an unverified command found there.
    found=$(PATH="$user_path" /bin/sh -c 'command -v hiram' 2>/dev/null || :)
    if [ -n "$found" ] && [ "$found" != "$dest" ]; then
        printf 'Warning: PATH resolves hiram to %s. Use %s directly.\n' "$found" "$dest" >&2
    fi
    [ "$quiet" = 0 ] || exit 0
    printf '%s installed at %s\n' "$version" "$dest"
    if [ -z "$found" ]; then
        if [ "$bin" = "${HOME-}/.local/bin" ]; then
            echo 'Run "$HOME/.local/bin/hiram" directly or use this in your current shell:'
            echo 'export PATH="$HOME/.local/bin:$PATH"'
        else
            printf 'To use hiram by name, add %s to PATH.\n' "$bin"
        fi
    fi
    echo 'Try: hiram cam demo'
    echo 'For slicing: hiram orca install --engine-only && hiram orca demo'
)
