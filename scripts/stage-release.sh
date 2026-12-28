#!/bin/sh
# Build a reproducible Hiram release from the committed tree with exact Rust
# sources, CycloneDX 1.6 SBOMs, per-artifact notices, and honest platform signing.
set -eu

usage() {
    echo "Usage: sh scripts/stage-release.sh NEW_DIR [--image FILE] [--flavor slim|embedded] [--occt static|shared] [--sign-identity ID] [--minisign-key KEY] [--cosign-key KEY]" >&2
    exit 2
}

[ "$#" -ge 1 ] || usage
out=$1
shift

image=
flavor=
occt=static
sign_identity=${HIRAM_CODESIGN_IDENTITY:-}
minisign_key=${HIRAM_MINISIGN_KEY:-}
cosign_key=${HIRAM_COSIGN_KEY:-}

while [ "$#" -ne 0 ]; do
    case "$1" in
        --image)
            [ "$#" -ge 2 ] || usage
            image=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
            shift 2
            ;;
        --flavor)
            [ "$#" -ge 2 ] || usage
            flavor=$2
            shift 2
            ;;
        --occt)
            [ "$#" -ge 2 ] || usage
            occt=$2
            shift 2
            ;;
        --sign-identity)
            [ "$#" -ge 2 ] || usage
            sign_identity=$2
            shift 2
            ;;
        --minisign-key)
            [ "$#" -ge 2 ] || usage
            minisign_key=$2
            shift 2
            ;;
        --cosign-key)
            [ "$#" -ge 2 ] || usage
            cosign_key=$2
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

[ -n "$flavor" ] || flavor=embedded

case "$flavor" in
    slim|embedded) ;;
    *) echo "Invalid --flavor: $flavor (expected slim or embedded)" >&2; exit 2 ;;
esac

case "$occt" in
    static|shared) ;;
    *) echo "Invalid --occt: $occt (expected static or shared)" >&2; exit 2 ;;
esac

host_os=$(uname -s)
host_arch=$(uname -m)
case "$host_os-$host_arch" in
    Darwin-arm64) binary=hiram-darwin-arm64 ;;
    Linux-x86_64) binary=hiram-linux-x86_64 ;;
    Linux-aarch64) binary=hiram-linux-aarch64 ;;
    *) echo "Unsupported release host: $host_os-$host_arch" >&2; exit 1 ;;
esac

sha256_cmd() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}

sha256_check() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "$@"
    else
        shasum -a 256 -c "$@"
    fi
}

# Build a byte-identical reproducible .tar.gz archive across macOS (bsdtar) and
# Linux (GNU tar): sorted member order, mtime=@0, numeric uid/gid 0, gzip -n.
make_reproducible_tar_gz() {
    _root=$1
    _member=$2
    _dest=$3
    if command -v gtar >/dev/null 2>&1; then
        gtar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
            -C "$_root" -cf - "$_member" | gzip -n9 > "$_dest"
    elif tar --version 2>/dev/null | grep -q 'GNU tar'; then
        tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
            -C "$_root" -cf - "$_member" | gzip -n9 > "$_dest"
    else
        python3 -B - "$_root" "$_member" "$_dest" <<'PY'
import gzip, os, pathlib, stat, sys, tarfile

root = pathlib.Path(sys.argv[1])
member = sys.argv[2]
dest = pathlib.Path(sys.argv[3])
base = root / member

entries = []
for dirpath, dirnames, filenames in os.walk(base):
    dirnames.sort()
    filenames.sort()
    dp = pathlib.Path(dirpath)
    entries.append(dp)
    for fn in filenames:
        if fn.startswith("._") or fn == ".DS_Store":
            continue
        entries.append(dp / fn)

entries.sort(key=lambda p: p.relative_to(root).as_posix())

with dest.open("wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for path in entries:
                arcname = path.relative_to(root).as_posix()
                st = os.lstat(path)
                ti = tarfile.TarInfo(name=arcname)
                ti.mtime = 0
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISLNK(st.st_mode):
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = os.readlink(path)
                    ti.size = 0
                    tf.addfile(ti)
                elif stat.S_ISDIR(st.st_mode):
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                elif stat.S_ISREG(st.st_mode):
                    ti.type = tarfile.REGTYPE
                    ti.size = st.st_size
                    with path.open("rb") as f:
                        tf.addfile(ti, f)
PY
    fi
}

test -z "$(git status --porcelain --untracked-files=no)" || { echo "Commit tracked edits first" >&2; exit 1; }
unset HIRAM_ORCA_EMBED_IMAGE HIRAM_ORCA_SOURCE_ROOT HIRAM_CAM_SOURCE_ROOT HIRAM_OCCT_LINK
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS
export COPYFILE_DISABLE=1
export TZ=UTC
export LC_ALL=C

tmp_base=/tmp
[ -d /private/tmp ] && tmp_base=/private/tmp
stage=$(mktemp -d "$tmp_base/hiram-stage.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM

version=0.0.2-beta
name=hiram-$version
git archive --prefix="$name/" -o "$stage/tree.tar" HEAD
tar -xf "$stage/tree.tar" -C "$stage"
(
    cd "$stage/$name"
    if [ "$flavor" = "embedded" ]; then
        sh scripts/vendor-orca.sh "$image"
    fi
    cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" RUST-NOTICES.html
    python3 -B benchmarks/report.py --check
)

make_reproducible_tar_gz "$stage" "$name" "$stage/$name-source.tar.gz"

# Compile from the actual reproducible release archive, completely offline.
mkdir "$stage/build"
tar -xzf "$stage/$name-source.tar.gz" -C "$stage/build"
src=$stage/build/$name
embed_env=none
[ "$flavor" = "embedded" ] && embed_env=vendored

(
    cd "$src"
    export RUSTFLAGS="--remap-path-prefix=$src=/hiram"
    HIRAM_ORCA_EMBED_IMAGE="$embed_env" HIRAM_OCCT_LINK="$occt" \
        cargo build --release --frozen -p hiram --target-dir target
)

"$src/target/release/hiram" orca package "$stage/package"

# Stage shared OCCT libraries alongside the release binary when --occt shared.
if [ "$occt" = "shared" ]; then
    mkdir -p "$stage/package/lib/occt"
    if [ "$host_os" = "Darwin" ]; then
        find "$src/target/release/build" -path '*/occt-shared/libTK*.dylib' -exec cp -P {} "$stage/package/lib/occt/" \;
    else
        find "$src/target/release/build" \( -path '*/occt-shared/libTK*.so' -o -path '*/occt-shared/libTK*.so.*' \) \
            -exec cp -P {} "$stage/package/lib/occt/" \;
    fi
fi

# Generate deterministic CycloneDX 1.6 SBOMs and per-artifact NOTICES.
mkdir -p "$stage/sbom"
python3 -B "$src/scripts/gen-sbom.py" --artifact all --flavor "$flavor" --occt "$occt" --out "$stage/sbom"
python3 -B "$src/scripts/gen-notices.py" --artifact hiram --flavor "$flavor" --occt "$occt" \
    --out "$stage/package/NOTICES.txt"

# Optional real signing hooks (never fake signed when credentials are absent).
if [ "$host_os" = "Darwin" ] && [ -n "$sign_identity" ]; then
    /usr/bin/codesign --force --options runtime --timestamp --sign "$sign_identity" "$stage/package/$binary"
    if [ -n "${HIRAM_NOTARY_PROFILE:-}" ]; then
        /usr/bin/ditto -c -k --keepParent "$stage/package/$binary" "$stage/$binary.zip"
        /usr/bin/xcrun notarytool submit "$stage/$binary.zip" --keychain-profile "$HIRAM_NOTARY_PROFILE" --wait
    fi
fi

verify_args="--occt-mode $occt --sbom-dir $stage/sbom --out $stage/verification.json"
if [ "$occt" = "shared" ]; then
    verify_args="$verify_args --occt-lib-dir $stage/package/lib/occt"
fi
# shellcheck disable=SC2086
python3 -B "$src/scripts/verify-release.py" "$stage/package/$binary" $verify_args

mkdir "$out"
cp "$stage/package/$binary" "$stage/package/LICENSE" "$stage/package/NOTICES.txt" \
    "$src/RUST-NOTICES.html" "$stage/verification.json" \
    "$stage/$name-source.tar.gz" "$out/"
cp -R "$stage/sbom" "$out/sbom"
if [ "$occt" = "shared" ]; then
    mkdir -p "$out/lib"
    cp -RP "$stage/package/lib/occt" "$out/lib/occt"
fi

# Optional Linux offline signing hooks (`minisign` and `cosign --tlog-upload=false`).
if [ "$host_os" = "Linux" ]; then
    if [ -n "$minisign_key" ]; then
        minisign -Sm "$out/$binary" -s "$minisign_key"
    fi
    if [ -n "$cosign_key" ]; then
        cosign sign-blob --tlog-upload=false --key "$cosign_key" \
            --output-signature "$out/$binary.cosign.sig" "$out/$binary"
    fi
fi

(
    cd "$out"
    gzip -n9c "$binary" > "$binary.gz"
    gzip -dc "$binary.gz" | cmp - "$binary"
    sha256_cmd "$binary.gz" > "$binary.gz.sha256"
    sha256_check "$binary.gz.sha256"
    sha256_cmd "$binary" "$name-source.tar.gz" LICENSE NOTICES.txt \
        RUST-NOTICES.html verification.json sbom/*.cdx.json > SHA256SUMS
    sha256_check SHA256SUMS
)
