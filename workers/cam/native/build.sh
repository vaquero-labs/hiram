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
if [ ! -f "$cache/build/build.ninja" ] || [ "$0" -nt "$cache/build/build.ninja" ]; then
cmake -G Ninja -S "$cache/src" -B "$cache/build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS_RELEASE="-Os   -DNDEBUG" \
  -DBUILD_LIBRARY_TYPE=Static \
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
fi
cmake --build "$cache/build" --parallel "${NUM_JOBS:-4}" --target TKDESTEP TKMesh TKPrim
"${CXX:-c++}" -std=c++17 -fPIC -Os -DNDEBUG -I"$cache/build/include/opencascade" \
  -c native/step.cpp -o "$out/step.o"
"${AR:-ar}" rcs "$out/libhiram_step.a" "$out/step.o"
find "$cache/build" -name 'libTK*.a' >"$out/libraries"
test -s "$out/libraries"
