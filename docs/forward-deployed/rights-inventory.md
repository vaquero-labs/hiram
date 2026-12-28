# Hiram Component and Rights Inventory (`RIGHTS` / `FR-LIC-1`)

**Audit Date:** 27 December 2026  
**Baseline Source Commit:** `a952c5a31efae5ad6a4d570c6778b006fe7a00cf6db4cad958154f99343391a4` (`v0.0.2-beta`)  
**Audited Host & Toolchain:** Darwin arm64 (`27.2.0`), `rustc 1.99.1`, `cargo 1.99.1`, `go 1.27.3`, system SQLite `3.54.0`  
**Scope:** Reconciles the Cargo source graph, `Cargo.lock` / `vendor/` tree, native static/dynamic link maps (`otool -L`, `otool -l`), embedded assets (`include_bytes!` / `include_str!`), distribution materials (`dist/v0.0.2-beta/`), and `D1` licensing boundaries across `hiram`, `hiram-cam`, `hiram-orca`, and `workers/orca/gateway`.

> [!IMPORTANT]
> **No proprietary distribution claim is made by this inventory.** All Hiram workspace crates currently declare `AGPL-3.0-only` in `Cargo.toml`. Any commercial, non-AGPL, or dual-licensed release remains gated on copyright/CLA verification and legal review under Decision **D1** (Section 7).

---

## 1. Audited Artifact Matrix

Measurements taken directly from built local release binaries in `target/release/` (`v0.0.2-beta`) and the staged distribution bundle in `dist/v0.0.2-beta/` (18/18 `SHA256SUMS` verified OK).

| Artifact | File Size (Bytes / MiB) | SHA-256 (`target/release/`) | `__TEXT,__text` | `__TEXT,__const` | Workspace License | Static OCCT 8.0.1 (23 `.a`) | Embedded OrcaSlicer 2.5.3 DMG | External Rust Crates | Dynamic System Links (macOS arm64) |
| --- | ---: | --- | ---: | ---: | --- | :---: | :---: | ---: | --- |
| `hiram` (unified) | 382,062,624 (364.36 MiB) | `1d8c8aa75dc84348bccd988264c3c06d45bfa0b6e8932fe95715a01930bf77c1` | 7.40 MiB | 351.54 MiB | `AGPL-3.0-only` | Yes | Yes (364,915,932 B) | 14 | `libc++.1`, `Foundation`, `libarchive.2`, `libsqlite3`, `libiconv.2`, `libSystem.B` |
| `hiram-cam` (standalone, default `native-occt`) | 12,092,080 (11.53 MiB) | `62d61417ae6a8f28af01b68f6d97681752031772734713e3450a715f590f8277` | 6.74 MiB | 2.24 MiB | `AGPL-3.0-only` | Yes | **No** | 13 (no `roxmltree`) | `libc++.1`, `Foundation`, `libsqlite3`, `libiconv.2`, `libSystem.B` |
| `hiram-cam` (`--no-default-features`, verifier-only) | pure Rust build | feature-gated | — | — | `AGPL-3.0-only` | **No** | **No** | 13 (no `roxmltree`) | `libsqlite3`, `libiconv.2`, `libSystem.B` (Linux: `+libcrypto`) |
| `hiram-orca` (standalone, bundled) | 370,569,696 (353.40 MiB) | `9bfa843603104f4bd6346178c3e41d8d6e3dbb75930137110d1e30f0172741b3` | 1.07 MiB | 349.29 MiB | `AGPL-3.0-only` | **No** | Yes (364,915,932 B) | 14 | `libarchive.2`, `libsqlite3`, `libiconv.2`, `libSystem.B` |
| `workers/orca/gateway` (`hiram-orca/gateway`, Go) | Go stdlib (`CGO_ENABLED=0`) | built in `Dockerfile` | — | — | `AGPL-3.0-only` (repo) | **No** | **No** | 0 (0 third-party Go modules) | Static Go binary (`scratch` container); Go runtime BSD-3-Clause |

*Linux dynamic link differences:* On Linux (`crates/runtime/src/platform.rs`, `workers/cam/build.rs`, `workers/orca/Dockerfile`), `CommonCrypto` (`libSystem.B.dylib`) is replaced by dynamic `libcrypto` (OpenSSL 3.x, `Apache-2.0`), `libc++` + `Foundation` are replaced by `libstdc++` (`GPL-3.0-with-GCC-exception`), and `libarchive` links against distro `libarchive13t64` (`BSD-2-Clause`).

---

## 2. Workspace Crates & Vendored Rust Dependencies

All 5 workspace members (`hiram`, `hiram-runtime`, `hiram-cam`, `hiram-orca`, `hiram-conformance`) inherit `version = "0.0.2-beta"`, `edition = "2024"`, and `license = "AGPL-3.0-only"` from root `Cargo.toml`.

Reconciliation of `cargo metadata --frozen`, `Cargo.lock`, `vendor/` (14/14 directories present), and `THIRD_PARTY_NOTICES.txt` (14/14 exact versions and license texts present):

| Crate | Version | SPDX License | `Cargo.lock` Checksum | Used By | Notice Verified |
| --- | --- | --- | --- | --- | :---: |
| `itoa` | `1.0.18` | `MIT OR Apache-2.0` | `8f42a60cbdf9a97f5d2305f08a87dc4e09308d1276d28c869c684d7777685682` | all 5 workspace crates | Yes (`THIRD_PARTY_NOTICES.txt`) |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` | all 5 workspace crates | Yes |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98` | all 5 workspace crates | Yes |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | `6b0ca1155a9ecc25aa12e8313a119f32edf0255fea2f44839c4ac0a12b2ac157` | all 5 workspace crates | Yes |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9` | all 5 (build/proc-macro) | Yes |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001` | all 5 (build/proc-macro) | Yes |
| `roxmltree` | `0.20.0` | `MIT OR Apache-2.0` | `6c20b6793b5c2fa6553b250154b78d6d0db37e72700ae35fad9387a46f487c97` | `hiram`, `hiram-orca`, `hiram-conformance` | Yes |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba` | all 5 workspace crates | Yes |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48` | all 5 workspace crates | Yes |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348` | all 5 (build/proc-macro) | Yes |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6` | all 5 workspace crates | Yes |
| `syn` | `3.0.9` | `MIT OR Apache-2.0` | `d78c8dee4c7bf0e14673097256fed6142ce9d3b85a408189d07482442145823b` | all 5 (build/proc-macro) | Yes |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563` | all 5 (build/proc-macro) | Yes (incl. full Unicode-3.0 text) |
| `zmij` | `1.0.23` | `MIT` | `29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b` | all 5 workspace crates | Yes |

- **Rust Standard Library:** `scripts/stage-release.sh` copies `$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html` into `RUST-NOTICES.html` (MIT / Apache-2.0 + permissive notices).
- **Finding:** Every external Rust dependency is permissive (`MIT` / `Apache-2.0` / `Unlicense` / `Unicode-3.0`). Zero copyleft crates exist in `Cargo.lock` or `vendor/`.

---

## 3. Native Static & Dynamic Libraries

### 3.1 Open CASCADE Technology (OCCT) 8.0.1 — Static Link (`hiram`, `hiram-cam`)

- **Vendored Source Archive:** `workers/cam/native/vendor/occt-8.0.1.tar.gz` — 20,602,476 B, SHA-256 `9d1da67f6ae29fa0f12ccad5e4df4e3bad0361972e147f5c58a0cd98dd4bf2f6` (trimmed repack of upstream `V8_0_1` archive `0d6913eae4bcc09a3653ceced6dda1aec11c35a1513d4c06762c9b002092c68a`, retaining `CMakeLists.txt`, `README.md`, `LICENSE_LGPL_21.txt`, `OCCT_LGPL_EXCEPTION.txt`, `adm/`, `src/`, `resources/`). Verified by `workers/cam/native/build.sh` before extraction.
- **License:** `LGPL-2.1-only WITH OCCT-exception-1.0` (`workers/cam/native/LICENSE_LGPL_21.txt`, `workers/cam/native/OCCT_LGPL_EXCEPTION.txt`).
- **Build Targets & Static Archives (`workers/cam/build.rs` + `native/build.sh`):** Requests `TKDESTEP`, `TKMesh`, `TKPrim`, which compiles and statically links **23 OCCT archives** plus `libhiram_step.a`:
  `libTKBO.a` (6.36 MiB), `libTKBRep.a` (5.22 MiB), `libTKCAF.a` (1.08 MiB), `libTKCDF.a` (807 KiB), `libTKDE.a` (334 KiB), `libTKDESTEP.a` (22.20 MiB), `libTKernel.a` (3.11 MiB), `libTKG2d.a` (1.02 MiB), `libTKG3d.a` (3.12 MiB), `libTKGeomAlgo.a` (9.71 MiB), `libTKGeomBase.a` (8.93 MiB), `libTKHLR.a` (2.14 MiB), `libTKLCAF.a` (2.04 MiB), `libTKMath.a` (2.95 MiB), `libTKMesh.a` (2.42 MiB), `libTKPrim.a` (693 KiB), `libTKService.a` (2.14 MiB), `libTKShHealing.a` (6.28 MiB), `libTKTopAlgo.a` (6.59 MiB), `libTKV3d.a` (6.91 MiB), `libTKVCAF.a` (374 KiB), `libTKXCAF.a` (1.71 MiB), `libTKXSBase.a` (4.77 MiB).
- **Obligations & Relink Disposition:**
  - `OCCT_LGPL_EXCEPTION.txt` (v1.0) exempts *object code incorporating header material* (including CDL generic classes), requiring prominent notice that the software uses Open CASCADE Technology.
  - **It does NOT waive LGPL-2.1 §6 for statically linking `.a` library code.** Under the current `AGPL-3.0-only` source distribution (`hiram-0.0.2-beta-source.tar.gz`), shipping complete Hiram + OCCT source and `build.sh` satisfies LGPL-2.1 §6(a). Under any future **proprietary/commercial** distribution (D1), Hiram must either **(a)** switch OCCT to **dynamic linking** (`libTK*.dylib` / `libTK*.so`, LGPL-2.1 §6(b)) OR **(b)** distribute relinkable Hiram object files / `.rlib`s + build scripts + OCCT source and permit reverse engineering for debugging relinked OCCT modifications (LGPL-2.1 §6(a)).

### 3.2 Dynamic System & Runtime Libraries

| Library | Artifacts | Platform | License | Obligation / Notes |
| --- | --- | --- | --- | --- |
| `libsqlite3` (`3.54.0` on Darwin host) | `hiram`, `hiram-cam`, `hiram-orca` | macOS & Linux | Public Domain | Dynamic OS library (`crates/runtime/src/sqlite.rs`). |
| `libarchive` (`libarchive.2.dylib` / `libarchive13t64`) | `hiram`, `hiram-orca` | macOS & Linux | `BSD-2-Clause` (with permissive sub-components) | Dynamic OS library (`workers/orca/src/archive.rs`). Not linked into `hiram-cam`. |
| `libcrypto` (OpenSSL 3.x) | `hiram`, `hiram-cam`, `hiram-orca` | **Linux only** | `Apache-2.0` | Dynamic OS library (`crates/runtime/src/platform.rs`). macOS uses Apple `CommonCrypto` in `libSystem.B.dylib`. |
| `libiconv` (`libiconv.2.dylib`) | `hiram`, `hiram-cam`, `hiram-orca` | macOS | `LGPL-2.1` (Apple OS system library) | Dynamic OS system library. |
| `libc++` / `libstdc++` | `hiram`, `hiram-cam` | macOS / Linux | `Apache-2.0 WITH LLVM-exception` / `GPL-3.0 WITH GCC-exception` | Dynamic C++ runtime for OCCT (`workers/cam/build.rs`). |
| `Foundation.framework` & `libSystem.B.dylib` | `hiram`, `hiram-cam`, `hiram-orca` | macOS | Proprietary OS system libraries | Standard Apple SDK system libraries. |

---

## 4. Embedded External Engine Image (OrcaSlicer 2.5.3 + Bundled Python)

- **Pinned Upstream Images (`workers/orca/images.sha256`):**
  - macOS universal DMG: `OrcaSlicer_Mac_universal_V2.5.3.dmg` — 364,915,932 B, SHA-256 `7bc16298bf452f6c497e639c7e87d7f91725c0758ba97828fb48282a129af7bc`
  - Linux x86_64 AppImage: `OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage` — SHA-256 `9f267beb0d6264d0326c888616d2a5a81461acb847de1c44a5a3178b3049b89a`
  - Linux aarch64 AppImage: `OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage` — SHA-256 `c81ccb6553e92d138d3a67e887029cf82f7f68c44df7a6c9fea9eb0675f53810`
- **License & Bundled Contents:**
  - **OrcaSlicer 2.5.3** (`AGPL-3.0-only`, upstream commit `40c05129f566f3aef354ef4f9a6b3761fc678365`).
  - **Bundled Python 3.12.13** inside OrcaSlicer app bundle (`PSF-2.0`; `dist/v0.0.2-beta/Python-LICENSE.txt`), plus OrcaSlicer's bundled C++ libraries and notices inside the upstream app image.
- **Distribution & Source-Offer Materials (`dist/v0.0.2-beta/`):**
  - Ships `OrcaSlicer-2.5.3.tar.gz` (`91aaaa63db...`), `OrcaSlicer-LICENSE.txt` (`57c8ff33c9...`), `OrcaSlicer-README.md` (`aa2075edee...`), and `Python-LICENSE.txt` (`3b2f81fe21...`) alongside `hiram-0.0.2-beta-source.tar.gz` (`4c8dddf277...`).
  - **Alternative Slicer License Check (per `docs/research/forward-deployed.md`):** Upstream `CuraEngine` declares `AGPL-3.0-only` (`conanfile.py`) and `ORNLSlicer` declares `GPL-3.0-only` — neither is LGPL. Every future external slicer adapter must be kept strictly out-of-process and independently audited before bundling.

---

## 5. Embedded Fixtures, Profiles & Test Data

| Asset | Embedded In (Production) | Size (B) | Origin & Rights | Notice Status |
| --- | --- | ---: | --- | --- |
| `workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp` | `hiram`, `hiram-cam` (`cam demo`) | 263,916 | NIST MBE PMI (US Gov unrestricted public test model; non-endorsement required) | Present in `THIRD_PARTY_NOTICES.txt` & `DISTRIBUTION.md` (**missing from standalone `hiram-cam` CLI**, see §6) |
| `workers/cam/examples/fixtures/nist_{ctc_02,ctc_03,ftc_07}*.stp` | Digest list only (`SHA256SUMS`); files in repo/tests | — | NIST MBE PMI (US Gov unrestricted public test models) | Documented in `workers/cam/examples/README.md` |
| `workers/cam/tests/fixtures/{box,pair}.step` | `hiram`, `hiram-cam` (`native.rs`, `verifier.rs`) | 15,463 / 17,568 | Hiram-authored OCCT 8.0 synthetic models (`AGPL-3.0-only` repo) | First-party |
| `workers/orca/examples/fixtures/{baseline,reinforced}.3mf` | `hiram`, `hiram-orca` (`project.rs`) | 553,775 / 554,837 | Hiram-authored reproducible fixtures (`hiram-orca fixtures --check`) | First-party |
| `workers/orca/examples/source/box.3mf` | `hiram`, `hiram-orca` (`tools/models.rs`) | 1,176 | 3MF Consortium (`BSD-2-Clause`) | Included in `hiram notices`, `hiram-orca notices`, `dist/v0.0.2-beta/3mf-consortium.txt` |
| `workers/orca/examples/source/lid.stl` | `hiram`, `hiram-orca` (`tools/models.rs`) | 87,784 | Niklas Schmidthaler / Gleinkaa (`MIT`) | Included in `hiram notices`, `hiram-orca notices`, `dist/v0.0.2-beta/gleinkaa.txt` |
| `workers/cam/profiles/{machine,tools}.json`, `schema.sql`, `collect.sql` | `hiram`, `hiram-cam`, `hiram-orca` | — | First-party Hiram configuration & schemas | First-party |

*Container Distribution Note (`workers/orca/Dockerfile`):* The `worker` OCI image installs Ubuntu 24.04 packages (`libsqlite3-0`, `libarchive13t64`, `libssl3t64`, `libgtk-3-0t64`, `libwebkit2gtk-4.1-0`, `libgl1`, `libglu1-mesa`, `libegl1`, `libgl1-mesa-dri`, `libxss1`, `libxkbcommon0`, `fonts-dejavu-core`, `ca-certificates`). If OCI images are redistributed externally, generate a container-level SBOM and preserve Ubuntu base-package license/source obligations separately from standalone binaries.

---

## 6. Audit Findings & Actionable Dispositions (`RIGHTS` -> `PACK` / `RELEASE`)

| ID | Artifact(s) Affected | Concrete Finding | Required Disposition |
| --- | --- | --- | --- |
| **`R-1`** | `hiram-cam` standalone | `hiram-cam` statically links 23 OCCT 8.0.1 `.a` archives and embeds `nist_ftc_09_asme1_rd.stp`, yet exposes **no `notices` subcommand** (unlike `hiram notices` and `hiram-orca notices`). | Add `hiram-cam notices` (printing `LICENSE`, `LICENSE_LGPL_21.txt`, `OCCT_LGPL_EXCEPTION.txt`, NIST non-endorsement, and its 13 Rust crates) and ship matching sidecar notices + OCCT relink archive for any standalone `hiram-cam` release. |
| **`R-2`** | `hiram`, `hiram-orca` (`workers/orca/build.rs:14`) | Release builds **silently auto-embed** any cached image in `workers/orca/vendor/` even when `HIRAM_ORCA_EMBED_IMAGE` is unset (`PROFILE == "release" && cached`). | Tracked by `PACK`: make slim vs bundled builds explicit Cargo features / explicit build flags so a cached DMG/AppImage can never silently introduce AGPL OrcaSlicer bytes into a slim build. |
| **`R-3`** | `hiram-orca` standalone | `workers/orca/src/tools.rs:64` includes root `THIRD_PARTY_NOTICES.txt` verbatim, which inaccurately claims OCCT 8.0.1 is linked into standalone `hiram-orca`. Conversely `THIRD_PARTY_NOTICES.txt` lists `roxmltree`, which `hiram-cam` does not link. | Generate per-artifact `NOTICES.txt` directly from `cargo metadata` + link-map checks during `PACK` / `RELEASE`. |
| **`R-4`** | All crates (`Cargo.toml`) | Root `Cargo.toml` sets `license = "AGPL-3.0-only"` across the entire workspace, including `hiram-runtime` and `hiram-cam` (even `--no-default-features`). | **Blocks commercial/OEM distribution until D1 is executed** (see §7). Do not represent slim `hiram-cam` as commercially licensed merely because OrcaSlicer is absent. |
| **`R-5`** | `hiram`, `hiram-cam` (static OCCT) | `OCCT_LGPL_EXCEPTION.txt` covers header material only — **not** static linking of the 23 OCCT `.a` archives under LGPL-2.1 §6. | Acceptable today under AGPL-3.0 full-source release (`hiram-0.0.2-beta-source.tar.gz`). For any future non-AGPL commercial build under D1, either switch OCCT to dynamic linking or ship relinkable objects + build tooling + legal sign-off. |
| **`R-6`** | `dist/v0.0.2-beta/` | `scripts/stage-release.sh` reproduces an offline build from `hiram-0.0.2-beta-source.tar.gz` and verifies `SHA256SUMS` (18/18 OK), `otool -L` system-only dynamic links, and notices, but only targets `Darwin-arm64` with an ad hoc signature (no Developer ID / notarization, no signed Linux bundle). | Tracked by `RELEASE` and **D2**; keep commercial/notarized claims open until platform signing and Linux release bundles are verified. |

---

## 7. Decision D1 Readiness Record (Open — Counsel Gate)

| D1 Prerequisite | Current Status (`a952c5a`) | Evidence / Blocker |
| --- | :---: | --- |
| 100% permissive Rust crate graph (`Cargo.lock` / `vendor/`) | **Ready** | 14/14 crates verified MIT / Apache-2.0 / Unlicense / Unicode-3.0. |
| Complete AGPL-3.0 open-source release & relink bundle (`v0.0.2-beta`, macOS arm64) | **Verified** | `dist/v0.0.2-beta/SHA256SUMS` 18/18 OK (`hiram-0.0.2-beta-source.tar.gz`, `OrcaSlicer-2.5.3.tar.gz`, `occt-8.0.1.tar.gz`, all license texts & `RUST-NOTICES.html`). |
| Explicit slim (zero-OrcaSlicer) vs bundled build separation | **Open (`PACK`)** | Blocked on fixing `workers/orca/build.rs` auto-embed (`R-2`) and per-artifact notices (`R-1`, `R-3`). |
| Copyright ownership / CLA & dual-licensing of Hiram workspace crates | **Open (Legal)** | Requires corporate counsel / copyright holder decision to relicense or dual-license first-party Rust + C++ bridge code out of `AGPL-3.0-only` (`R-4`). |
| Commercial OCCT 8.0.1 LGPL-2.1 §6 compliance strategy | **Open (Legal + Eng)** | Must choose dynamic OCCT linking (`libTK*.dylib`/`.so`) vs relinkable object kit before any proprietary release (`R-5`). |

---

## 8. Reproducible Verification Commands

Run offline from the repository root to re-verify every table in this inventory:

```sh
cargo metadata --frozen --format-version 1 > /dev/null
otool -L target/release/hiram target/release/hiram-cam target/release/hiram-orca
shasum -a 256 workers/cam/native/vendor/occt-8.0.1.tar.gz workers/orca/vendor/OrcaSlicer_Mac_universal_V2.5.3.dmg
(cd dist/v0.0.2-beta && shasum -a 256 -c SHA256SUMS)
shasum -a 256 -c spec/v1/SHA256SUMS workers/cam/spec/v1/verify/SHA256SUMS
```
