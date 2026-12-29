# <img src="docs/logo.svg" alt="" width="32"> [Hiram](https://hiram.sh/)

**Toolchain to analyze CAD models, slice parts for 3D printing, and verify CNC programs.**

- [**CAD analysis**](workers/cam/README.md) measures [four NIST STEP models](workers/cam/examples/README.md) and creates a 3D preview with a face map.
- [**3D printing**](workers/orca/README.md) slices approved 3MF files and returns a G-code package and a report.
- [**CNC verification**](workers/cam/README.md#verify-external-nc) checks a limited 3-axis NC dialect against a pinned setup. Hiram does not operate machines.

The published beta runs these three profiles locally from one executable. Each active profile owns a process, a durable SQLite journal, and a queue. Each job runs in its own process group.

**Source preview · v0.0.3-beta** adds a local job API, four SDKs, a C99 client and independent FDM verification. The [readiness review](docs/releases/v0.0.3-beta.md) covers tested operations, open parity checks and a failed OrcaSlicer restart. Keep slicing supervised.

## Use your own STEP file

**Unreleased source after v0.0.3-beta.** From this checkout with the [build tools](#build-from-source) installed, run the following commands. Replace `part` with a path to a trusted, self-contained closed solid.

```sh
HIRAM_ORCA_EMBED_IMAGE=none cargo build --release --frozen -p hiram -p hiram-abi
part="workers/cam/tests/fixtures/box.step"
./target/release/hiram file volume "$part"
./target/release/hiram file convert "$part" --to glb --out preview.glb
```

The sample has a volume of 144,000 mm³. Choose a new output path for each export. Without API settings, the CLI starts a private worker, waits and saves the job under `HIRAM_HOME/local-files` (default `~/.hiram/local-files`). Set `--key` to reuse a job. An explicit gateway URL or token selects the configured service. See the [measured coverage and limits](docs/research/manufacturing-corpora.md) and the [C99 example](sdk/c/step.c).

[Quick start](#quick-start) · [Build from source](#build-from-source) · [API](#api-compatibility) · [Technical specs](https://hiram.sh/docs/specs) · [CLI reference](https://hiram.sh/docs/cli)

## Quick start

**v0.0.2-beta · macOS on Apple silicon**. Paste this block to install and check the CLI. If you use OrcaWorker, [migrate the stopped worker](docs/migration.md) first.

```sh
setup=$(curl -qfsS https://hiram.sh/install.sh) &&
sh -c "$setup" &&
export PATH="$HOME/.local/bin:$PATH" &&
hiram --version
```

Expect `hiram 0.0.2-beta`. The [installer](https://hiram.sh/install.sh) verifies the 321.15 MiB download and 364.36 MiB executable. The export puts `~/.local/bin` on PATH for this shell. No startup files change.

One executable includes the STEP kernel, NC verifier and OrcaSlicer. No separate Python install is needed. The slicer bundles its own Python library.

Already have Hiram? The installer leaves existing commands in place. [Install side by side](https://hiram.sh/docs#installer-options) to try this version without replacing your current CLI. Stop workers and drain queued jobs before changing the executable or its pins.

<details>
<summary>Verify the installer first or pin v0.0.2-beta</summary>

[Inspect the script](https://hiram.sh/0.0.2-beta/install.sh). To check its SHA-256 before running it, use this instead in an empty directory with curl 7.83+.

```sh
curl -qfsSO --no-clobber https://hiram.sh/0.0.2-beta/install.sh &&
echo 'a6050218bdd541013bb6c8c32c7ec6f255572273c73076d7ba8f53692cbf5433  install.sh' | shasum -a 256 -c - &&
sh ./install.sh
```

[Download the binary and checksums directly](https://github.com/vaquero-labs/hiram/releases/tag/v0.0.2-beta).

</details>

For CI, set an absolute `HIRAM_INSTALL_DIR` and use `--quiet`. See [installer options](https://hiram.sh/docs#installer-options).

The beta has an ad hoc signature and no Apple notarization. If macOS blocks it, keep security checks on and [build from source](#build-from-source).

### Try a local job

```sh
# Inspect the NIST FTC 09 plate. The preview and metrics go to cam-result/.
hiram cam demo

# Check the NC verifier and print its machine, tool and interpreter pins.
hiram cam verify doctor

# Unpack the embedded slicer once, then slice a sample into result/.
hiram orca install --engine-only && hiram orca demo
```

All three commands work offline after installation. Use `--out NEW_DIR` to repeat a demo. See the [release files and checks](https://github.com/vaquero-labs/hiram/releases/tag/v0.0.2-beta).

## Build from source

Install [rustup](https://rustup.rs/), CMake, Ninja, Make, a C++17 compiler and the [native system libraries](workers/orca/README.md#get-started). The first build compiles the [vendored OCCT sources](workers/cam/native/README.md). Rust uses the locked local crate sources. Supply the pinned Orca image with `IMAGE=/absolute/path` for a fully offline build with the toolchain installed. Otherwise Make checks the local image cache and Downloads before fetching it.

From a fresh directory, install the native CLI and analyze the NIST FTC 09 plate in one go. The installer leaves existing unrelated commands alone. If a download already occupies `~/.local/bin/hiram`, use the standalone build below.

```sh
git clone --branch v0.0.2-beta https://github.com/vaquero-labs/hiram.git &&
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
| `make check` | Test the installer, Rust workspace, ABI and Go gateway. Use Go 1.24+, Python 3 and Node 24+ for the client tests. |
| `make check-sdk-live` | Regenerate and compare both API descriptions and all four SDKs, replay a real STEP receipt across a restart and check two NC verdicts. Uses isolated local workers. |
| `make build-slim` | Build `target/slim/release/hiram` without an embedded slicer image. |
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

## v0.0.1-beta benchmarks

<!-- benchmark -->
[![Jobs per minute — FDM slicing 45.14, CAM analysis 32.96, Mixed 50/50 41.61](benchmarks/performance.svg)](benchmarks/README.md)
<!-- /benchmark -->

We ran the published **v0.0.1-beta** executable on an Apple M3 Pro with 18 GiB of memory. Each test ran 48 jobs. The mixed test started two queues of 24 jobs together.

Timing starts at upload and ends when the client acknowledges the verified result. **All 144 results passed verification again after restart.** These times exclude printing and machining.

[Method and results by part](benchmarks/README.md) · [Raw data](benchmarks/results/v0.0.1-beta.json) · [CPU time per job](https://hiram.sh/docs/performance#cpu-per-demo)

## API compatibility

The three published profiles use the [v1 job protocol](spec/v1/README.md) over standard input and output or a Unix socket. Send a job to the worker that supports its type. Use its key to retrieve the result after a restart.

**v0.0.3-beta checkout.** Run `hiram serve` with `HIRAM_API_TOKEN` set to start the REST gateway on loopback. Start the required workers separately under the same `HIRAM_HOME`. Check `GET /v1/capabilities` with a bearer token for available profiles. The [OpenAPI 3.1 document](openapi/openapi-3.1.json) describes request and response operations. The [3.2 document](openapi/openapi-3.2.json) also describes event streams.

Use `hiram cam serve` for approved STEP measurements and GLB previews. Start `hiram cam analyze-v2 serve` for mass, center of mass and STL export. The current source also uses this worker for custom STEP files across all six operations. C99 ABI 1.2 and the Rust, Python, Go and TypeScript clients read local paths and submit bytes to the configured gateway. NC and FDM verification use their own profiles. Run `make check-sdk-live` for four SDKs or `make check-parity` for the broader local matrix. Read the reported G13 status separately from the host test exit code.

Build the out-of-process client with `cargo build --frozen -p hiram-abi` and include [hiram.h](sdk/c/hiram.h). The client talks to a gateway or a worker. The [published beta protocol and C example](https://hiram.sh/docs/abi) remain available for direct worker integration. The executable also recognizes the legacy names `hiram-orca` and `hiram-cam`.

[AGPL-3.0-only](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt) · [OrcaWorker import](https://github.com/vaquero-labs/hiram/tree/c0d3c4d1efd1094d9c786a50187ad404262bf62c67b3fc607043f5a2a54e5642/workers/orca)
