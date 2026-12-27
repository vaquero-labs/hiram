# <img src="docs/logo.svg" alt="" width="32"> [Hiram](https://hiram.sh/)

**One Hiram executable serves three local manufacturing profiles.** Each active profile owns a process, a durable SQLite journal and a queue. Each job runs in its own process group.

- [**FDM**](workers/orca/README.md) slices approved 3MF files and returns a G-code package and a report.
- [**CAM preview**](workers/cam/README.md) measures [four NIST STEP models](workers/cam/examples/README.md) and creates a 3D preview with a face map.
- [**NC verification**](workers/cam/README.md#verify-external-nc) checks a limited 3-axis dialect against a pinned setup. Engineering review stays separate from machine control.

[Quick start](#quick-start) · [Build from source](#build-from-source) · [API](#api-compatibility) · [Technical specs](https://hiram.sh/docs/specs) · [CLI reference](https://hiram.sh/docs/cli)

## Quick start

**Published beta · macOS on Apple silicon**. Paste this block to install and check the CLI. If you use OrcaWorker, [migrate the stopped worker](docs/migration.md) first.

```sh
setup=$(curl -qfsS https://hiram.sh/install.sh) &&
sh -c "$setup" &&
export PATH="$HOME/.local/bin:$PATH" &&
hiram --version
```

Expect `hiram 0.0.1-beta`. The [installer](https://hiram.sh/install.sh) verifies the 1.09 MiB download and 8.26 MiB executable. The export puts `~/.local/bin` on PATH for this shell. No startup files change.

The published beta downloads each engine separately. [Build from source](#build-from-source) for the single executable with native STEP analysis and NC verification.

<details>
<summary>Verify the installer first or pin v0.0.1-beta</summary>

[Inspect the script](https://hiram.sh/0.0.1-beta/r2/install.sh). To check its SHA-256 before running it, use this instead in an empty directory with curl 7.83+.

```sh
curl -qfsSO --no-clobber https://hiram.sh/0.0.1-beta/r2/install.sh &&
echo '0034496f62d5100020cdb61e45c0ae931dca3e962b96b38b9aad9379ec4cc0e8  install.sh' | shasum -a 256 -c - &&
sh ./install.sh
```

[Download the binary and checksums directly](https://github.com/vaquero-labs/hiram/releases/tag/v0.0.1-beta).

</details>

For CI, set an absolute `HIRAM_INSTALL_DIR` and use `--quiet`. See [installer options](https://hiram.sh/docs#installer-options).

The beta has an ad hoc signature and no Apple notarization. If macOS blocks it, keep security checks on and [build from source](#build-from-source).

### Try a beta demo

Choose one. Hiram checks each engine download and stores it in `~/.hiram`.

```sh
# Slice a 3MF plate into result/
hiram orca install --engine-only && hiram orca demo

# Inspect a NIST plate and open cam-result/preview.glb in a 3D viewer
hiram cam install && hiram cam demo
```

Use `--out NEW_DIR` to repeat a demo.

## Build from source

Install [rustup](https://rustup.rs/), CMake, Ninja, Make, a C++17 compiler and the [native system libraries](workers/orca/README.md#get-started). The first build compiles the [vendored OCCT sources](workers/cam/native/README.md). Rust uses the locked local crate sources. Supply the pinned Orca image with `IMAGE=/absolute/path` for a fully offline build with the toolchain installed. Otherwise Make checks the local image cache and Downloads before fetching it.

From a fresh directory, install the native CLI and analyze the NIST FTC 09 plate in one go. The installer leaves existing unrelated commands alone. If the beta already occupies `~/.local/bin/hiram`, use the standalone build below.

```sh
git clone https://github.com/vaquero-labs/hiram.git &&
cd hiram &&
sh ./install.sh &&
export PATH="$HOME/.local/bin:$PATH" &&
hiram cam demo
```

Open `cam-result/preview.glb` in a 3D viewer or read `cam-result/metrics.json`. Run `hiram cam verify doctor` to check the verifier’s pins. Material checks currently require linear motion and the measured box fixture. Hiram does not generate NC or start machines.

For a standalone build, run `make build` in a checkout and copy only `target/release/hiram` to a compatible machine. Run `hiram orca install --engine-only` there to unpack the embedded slicer offline. STEP and NC need no setup. `hiram notices` prints the engine license and exception.

| Command | Purpose |
| --- | --- |
| `make install` | Install OrcaSlicer for FDM tests. Use `IMAGE=/absolute/path/to/image` for a local copy. |
| `make setup-cam` | Build the native CAM worker and print its pins. |
| `make check-cam` | Check STEP geometry, repeated occurrences, the verifier and recovery. |
| `make check` | Test the installer, Rust workspace and Go gateway. Requires Go 1.24+. |
| `make check-verify` | Test the Rust verifier without building OCCT or Orca. |
| `make check-reports` | Check saved benchmark reports with Python. |
| `make bench` | Run all three workloads with both workers. Save [JSON and SVG results](benchmarks/README.md#reproduce) in `benchmarks/`. |

## Execution model

Each profile has its own process and journal. The OS schedules worker threads and supervised children. The optional Go gateway runs separately.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/stack-dark.png">
  <img src="docs/stack.png" width="1320" alt="Core sends framed requests to a Rust supervisor over stdio or a private socket. SQLite records execution. Each job runs OrcaSlicer, Open CASCADE or the Rust verifier in a supervised child.">
</picture>

[Full size, light](docs/stack.png) · [Full size, dark](docs/stack-dark.png) · [Offline diagram](docs/stack.html)

## Published beta benchmarks

<!-- benchmark -->
[![Jobs per minute — FDM slicing 45.14, CAM analysis 32.96, Mixed 50/50 41.61](benchmarks/performance.svg)](benchmarks/README.md)
<!-- /benchmark -->

We ran the published **v0.0.1-beta** executable on an Apple M3 Pro with 18 GiB of memory. Each test ran 48 jobs. The mixed test started two queues of 24 jobs together.

Timing starts at upload and ends when the client acknowledges the verified result. **All 144 results passed verification again after restart.** These times exclude printing and machining.

[Method and results by part](benchmarks/README.md) · [Raw data](benchmarks/results/v0.0.1-beta.json) · [CPU time per job](https://hiram.sh/docs/performance#cpu-per-demo)

## API compatibility

All three profiles use the [v1 job protocol](spec/v1/README.md) over standard input and output or a Unix socket. Send a job to the worker that supports its type. Use its key to retrieve the result after a restart.

Hiram does not export a C ABI. See the [v1 API and tested C example](https://hiram.sh/docs/abi). A C application can use the [message format](workers/orca/spec/v1/README.md) to communicate with any profile. The executable also recognizes the legacy command names `hiram-orca` and `hiram-cam`.

[AGPL-3.0-only](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt) · [OrcaWorker import](https://github.com/vaquero-labs/hiram/tree/c0d3c4d1efd1094d9c786a50187ad404262bf62c67b3fc607043f5a2a54e5642/workers/orca)
