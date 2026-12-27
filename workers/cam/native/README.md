# Native STEP kernel

The build uses Open CASCADE Technology 8.0.1 from the upstream
[V8_0_1 archive](https://codeload.github.com/Open-Cascade-SAS/OCCT/tar.gz/refs/tags/V8_0_1).
The original archive SHA-256 is
`0d6913eae4bcc09a3653ceced6dda1aec11c35a1513d4c06762c9b002092c68a`.
The vendored tarball contains the original CMakeLists.txt, README.md,
LICENSE_LGPL_21.txt, OCCT_LGPL_EXCEPTION.txt and the adm, src and resources trees.
The build verifies its SHA-256 before extraction. See the [license](LICENSE_LGPL_21.txt)
and [exception](OCCT_LGPL_EXCEPTION.txt).

With the pinned Rust toolchain, system libraries, CMake, Ninja and a C++17 compiler,
run `make build-cam`. The build requests TKDESTEP, TKMesh and TKPrim and links
their static transitive libraries. No OCCT package discovery or network access
is needed. The C ABI is private to the process. It transfers geometry with checked
file writes in the scratch directory. No C++ object or exception crosses into Rust.

To relink with modified kernel sources, unpack the vendored archive, edit the
source, repack the same root entries and update the reviewed archive digest in
`build.sh`. Use a fresh Cargo target directory to avoid the old native build cache.
The new executable and its engine pin must be enrolled together.

The corresponding release source archive also carries Cargo sources and the
platform OrcaSlicer image. The separate image is verified against
[`images.sha256`](../../orca/images.sha256). In a checkout it is staged locally
under `workers/orca/vendor` by `scripts/vendor-orca.sh` and excluded from Git.
To build offline, supply the exact image or use the staged release sources.

## Optional comparison

With the original Python 3.12 bindings from [the oracle requirements](../tests/oracle/requirements.txt)
in a separate development environment, run this from the workspace root.

```sh
python3.12 -B workers/cam/tests/oracle/compare.py target/release/hiram
```

The comparison checks all four approved STEP models. It compares the measured
bounds, area and volume, checks face IDs and neighbors, validates both GLB hashes
and compares the binary vertex and index buffers. JSON field order may differ.
No part of this comparison environment ships in the executable.
