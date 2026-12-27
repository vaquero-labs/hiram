#!/bin/sh
# Build from the committed tree, with the exact Rust sources used to build it.
# Stage the verified Orca image in the corresponding source archive.
set -eu
out=${1:?Usage: sh scripts/stage-release.sh NEW_DIR [--image FILE]}
shift
image=
if [ "$#" -ne 0 ]; then
    test "$#" = 2 && test "$1" = --image || exit 2
    image=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
fi
test "$(uname -s)-$(uname -m)" = Darwin-arm64
test -z "$(git status --porcelain --untracked-files=no)" || { echo "Commit tracked edits first" >&2; exit 1; }
unset HIRAM_ORCA_EMBED_IMAGE HIRAM_ORCA_SOURCE_ROOT HIRAM_CAM_SOURCE_ROOT
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS
export COPYFILE_DISABLE=1
stage=$(mktemp -d /private/tmp/hiram-stage.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
version=0.0.1-beta
name=hiram-$version
git archive --prefix="$name/" -o "$stage/tree.tar" HEAD
tar -xf "$stage/tree.tar" -C "$stage"
(
    cd "$stage/$name"
    sh scripts/vendor-orca.sh "$image"
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" RUST-NOTICES.html
    python3 -B benchmarks/report.py --check
)
tar -czf "$stage/$name-source.tar.gz" --uid 0 --gid 0 --uname root --gname wheel -C "$stage" "$name"
# Compile from the actual release archive, without fetching dependencies.
mkdir "$stage/build"
tar -xzf "$stage/$name-source.tar.gz" -C "$stage/build"
src=$stage/build/$name
(
    cd "$src"
    export RUSTFLAGS="--remap-path-prefix=$src=/hiram"
    HIRAM_ORCA_EMBED_IMAGE=vendored cargo build --release --frozen -p hiram --target-dir target
)
"$src/target/release/hiram" orca package "$stage/package"
binary=hiram-darwin-arm64
python3 -B "$src/scripts/verify-release.py" "$stage/package/$binary" --out "$stage/verification.json"
mkdir "$out"
cp "$stage/package/$binary" "$stage/package/LICENSE" "$stage/package/NOTICES.txt" \
    "$src/RUST-NOTICES.html" "$stage/verification.json" \
    "$stage/$name-source.tar.gz" "$out/"
(
    cd "$out"
    gzip -9cn "$binary" > "$binary.gz"
    gzip -dc "$binary.gz" | cmp - "$binary"
    shasum -a 256 "$binary.gz" > "$binary.gz.sha256"
    shasum -a 256 -c "$binary.gz.sha256"
    shasum -a 256 "$binary" "$name-source.tar.gz" LICENSE NOTICES.txt \
        RUST-NOTICES.html verification.json > SHA256SUMS
    shasum -a 256 -c SHA256SUMS
)
