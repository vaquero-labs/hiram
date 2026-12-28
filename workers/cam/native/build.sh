#!/bin/sh
set -eu
cache=$1
out=$2
archive=native/vendor/occt-8.0.1.tar.gz
expected=9d1da67f6ae29fa0f12ccad5e4df4e3bad0361972e147f5c58a0cd98dd4bf2f6
if command -v sha256sum >/dev/null; then
  sum=$(sha256sum "$archive")
else
  sum=$(shasum -a 256 "$archive")
fi
[ "${sum%% *}" = "$expected" ] || { echo 'OCCT source mismatch' >&2; exit 1; }
mkdir -p "$cache/src"
if [ ! -f "$cache/.source" ]; then
  tar -xzf "$archive" -C "$cache/src"
  echo "$expected" >"$cache/.source"
fi
[ "$(cat "$cache/.source")" = "$expected" ] || { echo 'Clean target/native before rebuilding OCCT' >&2; exit 1; }

cxx="${CXX:-c++}"
cc="${CC:-cc}"

# Deterministic floating-point hygiene (FR-OS-3 / PORTABLE):
# Probe Clang/GCC cleanly so supported deterministic FP flags are always enabled
# without failing on toolchains that omit -fexcess-precision=standard.
# Apply flags to the native bridge and OCCT separately (per PORTABLE):
#   - Bridge (`native/step.cpp`): always compiled with strict deterministic FP flags.
#   - OCCT: controlled via HIRAM_OCCT_STRICT_FP=1 (default 0 preserves frozen
#     analyze.v1 Apple Silicon oracle triangle counts; 1 compiles OCCT itself
#     with -ffp-contract=off -fexcess-precision=standard -fno-fast-math).
detect_fp_flags() {
  _compiler=$1
  _lang=$2
  _flags=""
  for _flag in -ffp-contract=off -fexcess-precision=standard -fno-fast-math; do
    if "$_compiler" -Werror "$_flag" -x "$_lang" -fsyntax-only - </dev/null >/dev/null 2>&1; then
      _flags="${_flags:+$_flags }$_flag"
    fi
  done
  printf '%s' "$_flags"
}

bridge_fp_flags=$(detect_fp_flags "$cxx" c++)
occt_strict="${HIRAM_OCCT_STRICT_FP:-0}"
if [ "$occt_strict" = "1" ]; then
  occt_cxx_fp_flags="$bridge_fp_flags"
  occt_c_fp_flags=$(detect_fp_flags "$cc" c)
else
  occt_cxx_fp_flags=""
  occt_c_fp_flags=""
fi

fp_stamp="strict=${occt_strict};cxx=${occt_cxx_fp_flags};c=${occt_c_fp_flags}"
link_mode="${HIRAM_OCCT_LINK:-static}"
case "$link_mode" in
  static)
    cmake_lib_type="Static"
    build_dir="$cache/build"
    stamp_file="$cache/.fp_mode"
    ;;
  shared)
    cmake_lib_type="Shared"
    build_dir="$cache/build-shared"
    stamp_file="$cache/.fp_mode.shared"
    ;;
  *)
    echo "Unsupported HIRAM_OCCT_LINK=$link_mode (expected static or shared)" >&2
    exit 1
    ;;
esac

host_os=$(uname -s)
if [ "$host_os" = "Darwin" ]; then
  install_rpath='@loader_path'
else
  install_rpath='$ORIGIN'
fi

mode_stamp="${fp_stamp};link=${link_mode};rpath=${install_rpath}"
prev_stamp=""
if [ -f "$stamp_file" ]; then
  prev_stamp=$(cat "$stamp_file")
fi

if [ ! -f "$build_dir/build.ninja" ] || [ "$0" -nt "$build_dir/build.ninja" ] || [ "$mode_stamp" != "$prev_stamp" ]; then
  cmake -G Ninja -S "$cache/src" -B "$build_dir" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_FLAGS_RELEASE="-Os -DNDEBUG${occt_cxx_fp_flags:+ $occt_cxx_fp_flags}" \
    -DCMAKE_C_FLAGS_RELEASE="-Os -DNDEBUG${occt_c_fp_flags:+ $occt_c_fp_flags}" \
    -DBUILD_LIBRARY_TYPE="$cmake_lib_type" \
    -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
    -DCMAKE_MACOSX_RPATH=ON \
    -DCMAKE_INSTALL_RPATH="$install_rpath" \
    -DBUILD_USE_PCH=ON \
    -DUSE_TK=OFF \
    -DUSE_XLIB=OFF \
    -DUSE_FREETYPE=OFF \
    -DUSE_FREEIMAGE=OFF \
    -DUSE_OPENGL=OFF \
    -DBUILD_MODULE_Draw=OFF \
    -DBUILD_MODULE_FoundationClasses=OFF \
    -DBUILD_MODULE_ModelingData=OFF \
    -DBUILD_MODULE_ModelingAlgorithms=OFF \
    -DBUILD_MODULE_Visualization=OFF \
    -DBUILD_MODULE_ApplicationFramework=OFF \
    -DBUILD_MODULE_DataExchange=OFF \
    -DBUILD_ADDITIONAL_TOOLKITS="TKDESTEP TKMesh TKPrim" \
    -DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON
  printf '%s' "$mode_stamp" >"$stamp_file"
fi
cmake --build "$build_dir" --parallel "${NUM_JOBS:-4}" --target TKDESTEP TKMesh TKPrim
# shellcheck disable=SC2086
"$cxx" -std=c++17 -fPIC -Os -DNDEBUG $bridge_fp_flags \
  -DHIRAM_BRIDGE_FP_FLAGS="\"$bridge_fp_flags\"" \
  -DHIRAM_OCCT_FP_FLAGS="\"$occt_cxx_fp_flags\"" \
  -I"$build_dir/include/opencascade" \
  -c native/step.cpp -o "$out/step.o"
# shellcheck disable=SC2086
"$cxx" -std=c++17 -fPIC -Os -DNDEBUG $bridge_fp_flags \
  -I"$build_dir/include/opencascade" -c native/slice.cpp -o "$out/slice.o"
"${AR:-ar}" rcs "$out/libhiram_step.a" "$out/step.o" "$out/slice.o"
if [ "$link_mode" = "static" ]; then
  find "$build_dir" -name 'libTK*.a' | sort >"$out/libraries"
else
  rm -rf "$out/occt-shared"
  mkdir -p "$out/occt-shared"
  if [ "$host_os" = "Darwin" ]; then
    find "$build_dir" -name 'libTK*.dylib' -exec cp -P {} "$out/occt-shared/" \;
    find "$out/occt-shared" -maxdepth 1 -name 'libTK*.dylib' ! -name 'libTK*.*.dylib' | sort >"$out/libraries"
  else
    find "$build_dir" \( -name 'libTK*.so' -o -name 'libTK*.so.*' \) -exec cp -P {} "$out/occt-shared/" \;
    find "$out/occt-shared" -maxdepth 1 -name 'libTK*.so' | sort >"$out/libraries"
  fi
fi
test -s "$out/libraries"
