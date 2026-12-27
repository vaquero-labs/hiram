#!/bin/sh
# Offline checks. Run from the checkout root.
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/hiram-test.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
export HOME="$work/test home"
unset HIRAM_HOME HIRAM_INSTALL_DIR
mkdir -p "$HOME/bin" "$HOME/.local/bin"
export PATH="$HOME/bin:$PATH"

pin=$(shasum -a 256 < scripts/install-beta.sh)
for doc in README.md docs/releases/v0.0.1-beta.md; do
    grep -Fq "'${pin%% *}  install.sh' | shasum -a 256 -c - &&" "$doc" || {
        echo "Installer checksum missing or stale in $doc" >&2
        exit 1
    }
done

# Execute the README block offline. Neither a failed fetch nor a failed
# installer should fall through to an unrelated hiram on PATH.
sed -n '/^setup=$(curl /,/^hiram --version$/p' README.md > "$work/quick-start.sh"
test -s "$work/quick-start.sh"
cat > "$HOME/bin/curl" <<'FETCH'
#!/bin/sh
[ "$*" = "-qfsS https://hiram.sh/install.sh" ] || exit 1
case "$MODE" in
    partial) echo 'touch "$HOME/executed"'; exit 22 ;;
    rejected) echo 'exit 1' ;;
    success) cat <<'INSTALL'
printf '%s\n' '#!/bin/sh' 'echo "checked $1"' > "$HOME/.local/bin/hiram"
chmod 700 "$HOME/.local/bin/hiram"
INSTALL
    ;;
esac
FETCH
printf '%s\n' '#!/bin/sh' 'touch "$HOME/executed"' > "$HOME/bin/hiram"
chmod 700 "$HOME/bin/curl" "$HOME/bin/hiram"
for mode in partial rejected; do
    if MODE=$mode sh "$work/quick-start.sh"; then exit 1; fi
    test ! -e "$HOME/executed"
done
test "$(MODE=success sh "$work/quick-start.sh")" = "checked --version"

dest="$HOME/.local/bin/hiram"
printf '%s\n' '#!/bin/sh' 'touch "$HOME/executed"' > "$dest"
chmod 700 "$dest"
for shell in sh dash; do
    command -v "$shell" >/dev/null 2>&1 || continue
    "$shell" -n install.sh
    "$shell" -n scripts/install-beta.sh
    "$shell" -s -- --help < scripts/install-beta.sh > "$work/log"
    grep -q HIRAM_INSTALL_DIR "$work/log"
    if "$shell" scripts/install-beta.sh --invalid 2>"$work/log"; then exit 1; fi
    grep -q 'Unknown option' "$work/log"
    for bad in relative / ///; do
        if HIRAM_INSTALL_DIR="$bad" "$shell" scripts/install-beta.sh --quiet 2>"$work/log"; then exit 1; fi
        grep -Eq 'absolute|bin directory' "$work/log"
    done
    if "$shell" scripts/install-beta.sh > "$work/log" 2>&1; then
        echo "Replaced or ran an unverified executable with $shell" >&2
        exit 1
    fi
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) grep -q 'already exists' "$work/log" ;;
        Darwin-x86_64) grep -Eq 'already exists|requires macOS on Apple silicon' "$work/log" ;;
        *) grep -q 'requires macOS on Apple silicon' "$work/log" ;;
    esac
    [ ! -e "$HOME/executed" ]
    [ ! -L "$HOME/bin/hiram" ]
    grep -Fq 'touch "$HOME/executed"' "$dest"
    if "$shell" install.sh --invalid > "$work/log" 2>&1; then exit 1; fi
    grep -q 'Usage:' "$work/log"
done
