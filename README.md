# <img src="docs/logo.svg" alt="" width="32"> [Hiram](https://hiram.sh/)

**One executable runs two local manufacturing workers.** Each worker runs in its own process and saves its queue and results in a separate SQLite database.

- [**FDM**](workers/orca/README.md) slices approved 3MF files and returns a G-code package and a report.
- [**CAM preview**](workers/cam/README.md) measures [four NIST STEP models](workers/cam/examples/README.md) and creates a 3D preview with a face map.

[Get the Apple silicon beta](https://github.com/vaquero-labs/hiram/releases/tag/v0.0.1-beta) · [Quick start](#quick-start) · [API](#api-compatibility) · [Technical specs](https://hiram.sh/docs/specs) · [CLI reference](https://hiram.sh/docs/cli)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/stack-dark.png">
  <img src="docs/stack.png" width="984" alt="A local client sends 3MF jobs to hiram orca and STEP jobs to hiram cam. Each worker has its own journal. OrcaSlicer slices plates. Python and OCCT analyze solids.">
</picture>

## Benchmarks

<!-- benchmark -->
[![Jobs per minute — FDM slicing 45.14, CAM analysis 32.96, Mixed 50/50 41.61](benchmarks/performance.svg)](benchmarks/README.md)
<!-- /benchmark -->

We ran the published **v0.0.1-beta** executable on an Apple M3 Pro with 18 GiB of memory. Each test ran 48 jobs. The mixed test started two queues of 24 jobs together.

Timing starts at upload and ends when the client acknowledges the verified result. **All 144 results passed verification again after restart.** These times exclude printing and machining.

[Method and results by part](benchmarks/README.md) · [Raw data](benchmarks/results/v0.0.1-beta.json) · [CPU time per job](https://hiram.sh/docs/performance#cpu-per-demo) · [Offline diagram](docs/stack.html)

## Quick start

**macOS on Apple silicon · POSIX shell** · If you have an OrcaWorker installation, [migrate the stopped worker](docs/migration.md) first.

### Standalone installer

```sh
curl -qfsS https://hiram.sh/install.sh | sh
```

This runs the [installer](https://hiram.sh/install.sh) in a separate shell. It verifies the 1.09 MiB download and 8.26 MiB executable, then installs `~/.local/bin/hiram` without editing your shell profile.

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

### Check the installation

If `~/.local/bin` is missing from `PATH`, run the export first.

```sh
export PATH="$HOME/.local/bin:$PATH"
hiram --version
```

Expect `hiram 0.0.1-beta`. New terminals need `~/.local/bin` on `PATH`. You can always run `"$HOME/.local/bin/hiram"` directly.

The beta has an ad hoc signature and no Apple notarization. If macOS blocks it, keep security checks on and [build from source](#build-from-source).

Install each engine once, before its first job. Hiram checks the downloads against pinned SHA-256 hashes and stores the engines in `~/.hiram`. You can use either worker independently.

```sh
# Slice a 3MF plate into result/
hiram orca install --engine-only
hiram orca demo

# Analyze a NIST plate and write a 3D preview to cam-result/
hiram cam install
hiram cam demo
```

Use `--out NEW_DIR` to repeat a demo. The published beta’s `hiram perf` shows the [earlier worker baseline](benchmarks/results/m3-pro.json). Neither worker starts machines or generates CNC programs.

### Build from source

Install [rustup](https://rustup.rs/) and the [native libraries for your system](workers/orca/README.md#get-started).

```sh
git clone https://github.com/vaquero-labs/hiram.git
cd hiram
export HIRAM_HOME="$PWD/.hiram"
cargo build --release --locked -p hiram
target/release/hiram --version
```

Use `target/release/hiram` in the commands above. On Linux, use [Python 3.12 and the CAM environment](workers/cam/README.md#run-the-examples).

| Command | Purpose |
| --- | --- |
| `make install` | Install OrcaSlicer for FDM tests. Use `IMAGE=/absolute/path/to/image` for a local copy. |
| `make setup-cam` | Install the pinned OCCT bindings in `.venv-cam/` with Python 3.12. |
| `make check-cam` | Test four NIST models and recovery. Requires the CAM environment. |
| `make check` | Test both worker contracts and verify the saved graph. Requires Go 1.24+ and Python 3.9+. |
| `make bench` | Run all three workloads with both workers. Save [JSON and SVG results](benchmarks/README.md#reproduce) in `benchmarks/`. |

## API compatibility

Both workers use the [v1 job protocol](spec/v1/README.md) over standard input and output or a Unix socket. Send a job to the worker that supports its type. Use its key to retrieve the result after a restart.

Hiram does not export a C ABI. See the [v1 API and tested C example](https://hiram.sh/docs/abi). A C application can use the [message format](workers/orca/spec/v1/README.md) to communicate with either worker. The executable also recognizes the legacy command names `hiram-orca` and `hiram-cam`.

[Handoff](HANDOFF.md) · [Design](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md) · [OrcaWorker import](https://github.com/vaquero-labs/hiram/tree/c0d3c4d1efd1094d9c786a50187ad404262bf62c67b3fc607043f5a2a54e5642/workers/orca) · [AGPL-3.0-only](LICENSE) · [Third-party terms](DISTRIBUTION.md)
