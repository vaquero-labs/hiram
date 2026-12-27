<img src="../../docs/logo.svg" alt="Hiram" width="72" height="72">

# Hiram Orca

One durable queue for up to four headless OrcaSlicer workers.
See the [v1 wire contract](spec/v1/README.md) and [migration guide](../../docs/migration.md).

## Get started

The [POSIX shell installer](../../install.sh) builds Hiram from your checkout and sets up OrcaSlicer 2.5.3.
You'll need [rustup](https://rustup.rs/) with the [pinned toolchain](../../rust-toolchain.toml), Git and `curl`.

- **macOS** — Install the Xcode Command Line Tools with `xcode-select --install`.
- **Linux** — Install a C compiler, the SQLite 3.38+, libarchive and OpenSSL development packages, and the [slicer libraries](Dockerfile).

```sh
git clone https://github.com/vaquero-labs/hiram.git
cd hiram
sh ./install.sh
"$HOME/.local/bin/hiram-orca" demo
```

For a trusted source archive, use `sh ./install.sh --archive SOURCE.tar.gz`. Both paths create `hiram` and `hiram-orca` links in `~/.local/bin` and leave your shell configuration alone. See the [quick start](../../README.md#quick-start) for the optional `PATH` export.

The demo slices a bundled part and writes `candidate.gcode.3mf`, `report.json` and `manifest.json` to `result/`.
Run it again with `~/.local/bin/hiram-orca demo --out result-2` or start the [queue](#api-v1) with `~/.local/bin/hiram-orca serve`.

If macOS rejects the signature, stop and verify the installation. Keep macOS security checks enabled.

<details>
<summary>Build and run from a Git checkout</summary>

This keeps the worker and its data in the checkout. You'll also need Git and Make.

```sh
git clone https://github.com/vaquero-labs/hiram.git
cd hiram
export HIRAM_ORCA_SOURCE_ROOT="$PWD"
make install
target/release/hiram-orca demo
```

</details>

<details>
<summary>Use the single Apple silicon executable</summary>

```sh
./hiram orca install --link
~/.local/bin/hiram-orca demo
```

</details>

<details>
<summary>Build a private offline installer</summary>

From a checkout, embed the original OrcaSlicer image for the target platform.

```sh
make offline IMAGE=/path/to/original-release-image
```

Copy `target/offline/release/hiram` to a host with the same OS and architecture. Run `./hiram orca install --link` there. To include CAM on Apple silicon, add `CAM_ASSETS=/path/to/downloads` to the build. Supply the [three pinned archives](../cam/src/assets.rs). Run `./hiram cam install` to extract them. Keep builds with embedded engines private pending review of the [third-party terms](../../THIRD_PARTY_NOTICES.txt).

Use the original universal DMG on macOS or the Ubuntu 24.04 AppImage for your Linux architecture. The offline build includes the entire image, so allow space for both the larger worker and the extracted engine. Cargo still needs the locked crates at build time. Keep upstream notices with any distribution.

The smaller default build accepts `hiram orca install --from-file IMAGE`. Without an explicit image, setup uses the embedded image, a matching file in `~/Downloads`, or an HTTPS download with system curl, in that order. The installer verifies the pinned SHA-256 before extraction and reuses a verified installation on subsequent runs.

OrcaSlicer runs as a separate native process. macOS uses its built-in disk image, bundle and signature tools. Linux needs SQLite, libarchive, libcrypto and the slicer's shared libraries listed in the [Dockerfile](Dockerfile). The AppImage extracts during setup and needs no FUSE mount. No network access is needed to slice.

</details>

<details>
<summary>Use an existing OrcaSlicer CLI</summary>

The worker calls the CLI in the macOS bundle or Linux AppImage directly.
To reuse a trusted 2.5.3 CLI, set these variables before installation. Use the executable digest from your distributor.

```sh
export HIRAM_HOME="$HOME/.hiram-cli"
export HIRAM_ORCA_CLI="/opt/orca/bin/orca-slicer"
export HIRAM_ORCA_CLI_SHA256="<trusted SHA-256>"
export HIRAM_ORCA_PROFILES="/opt/orca/resources/profiles"
make install
```

The installer links the CLI and copies three presets. Keep the executable and its libraries in place.
Set `HIRAM_HOME` for each session. Use a new home and queue to switch engines.

</details>

## Architecture

Submit an approved 3MF file with a job key. The queue, job ID, and receipt survive restarts.
After a disconnect, reuse the key and manifest to retrieve the same job.
See [Headless manufacturing](docs/headless-manufacturing.md) for what a slice proves and what to check before release.

![One Rust supervisor runs up to N OrcaSlicer processes. SQLite stores jobs, results, and receipts.](docs/architecture.svg)

Use one supervisor per Orca home. Keep `$HIRAM_HOME/orca/data/` on persistent local storage.
The installed default is `~/.hiram`. Set an absolute `HIRAM_HOME` to override it.
With `HIRAM_ORCA_SOURCE_ROOT` set, the default is `.hiram` under that workspace.
Both executables live in `$HIRAM_HOME/bin/`. The `--link` flag adds links in
`~/.local/bin/`. Worker paths below are relative to `$HIRAM_HOME/orca/` unless specified.
Edit `$HIRAM_HOME/orca/config/worker.json` and restart the supervisor. The defaults are shown below.

```json
{"workers": 1, "queueLimit": 16, "timeoutSeconds": 300, "approvedProjects": []}
```

Set `workers` to 1–4, `queueLimit` to 1–64, and `timeoutSeconds` to 1–1800.
Each slot runs one slicer process. A process can use multiple CPU threads.

The two fixtures are preapproved. Run `hiram-orca fixtures NEW_DIR` to write both or `hiram-orca fixtures --check` to compare regenerated bytes with the bundled files.
For another part, run `hiram-orca prepare --stl part.stl --out part.3mf` with a binary STL in millimetres. It centers the body, puts it on the bed, and prints its SHA-256. Review the project before adding its hash to `approvedProjects`. Never approve uploads automatically.

## API v1

Start `hiram-orca serve --stdio` for private pipes or `hiram-orca serve` for a Unix socket.
The [wire contract and test vectors](spec/v1/README.md), [request schema](spec/v1/request.schema.json) and [native client](src/client.rs) cover both transports.
The example [systemd user service](hiram-orca.service) targets the default installed home.
The optional [HTTP adapter](gateway/) uses the same operations and job keys.

<details>
<summary>Submit and retrieve a job from a checkout</summary>

From the workspace root, run `make install`, then `HIRAM_ORCA_SOURCE_ROOT="$PWD" target/release/hiram-orca serve`. In a second terminal at the same root, confirm the authority in the startup log.

```sh
export HIRAM_ORCA_SOURCE_ROOT="$PWD"
worker=target/release/hiram-orca
"$worker" capabilities
export HIRAM_ORCA_AUTHORITY='<confirmed authority>'
"$worker" manifest --project workers/orca/examples/fixtures/baseline.3mf > boss.json
"$worker" submit --project workers/orca/examples/fixtures/baseline.3mf --key boss-a --labels workers/orca/spec/v1/labels.json < boss.json
"$worker" lookup --key boss-a
```

After `succeeded`, get the receipt digest with `jq`. Fetch the receipt, report, and sliced package into a new directory.

```sh
mkdir result
receipt=$("$worker" lookup --key boss-a | jq -er '.body.receiptSha256')
for role in receipt report sliced_package; do
  "$worker" fetch --key boss-a --receipt "$receipt" --role "$role" --out "result/$role"
done
```

Verify the job identity and file digests before running `"$worker" ack --key boss-a --receipt "$receipt"`.
Outputs expire after seven days or one hour after the first ACK. Keys and receipts remain.

</details>

<details>
<summary>Connect a service or agent</summary>

Prefix each JSON message with its byte count as a 32-bit big-endian integer. Append the raw bytes for `put` requests and successful `get` replies.
Use one request per socket connection and close the write half. On pipes, read each reply before sending the next request.

1. Call `capabilities` with a null authority. Confirm the authority and check `ready`.
2. Upload the project and [manifest](spec/v1/manifest.json) with `put`. Use the returned pins and hash the exact file bytes.
3. [Submit](spec/v1/submit.json) with a stable key and optional [labels](spec/v1/labels.json). The [job ID](spec/v1/queued.json) and labels stay fixed. A changed manifest returns `key_conflict`.
4. Use `lookup` after a timeout. To stop work, send `cancel` with the key and manifest digest. Use `get` for the final receipt. Each key has at most one.

For HTTP, from `workers/orca/` start [Compose](compose.yaml) on a trusted host. Keep the token private. All callers share one queue and identity.

```sh
export HIRAM_ORCA_API_TOKEN="$(openssl rand -hex 32)"
docker compose --profile web up -d --build
curl -fsS http://127.0.0.1:7081/v1 \
  -H "Authorization: Bearer $HIRAM_ORCA_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"v":1,"id":"check","authority":null,"op":"capabilities","body":{}}'
```

Check `ok` on HTTP 200. For binary transfers, put compact JSON in `Orca-Control` and send the file as `application/octet-stream`.
Use TLS for cross-host traffic.

</details>

## Benchmark

For the current [FDM, CAM and mixed benchmark](../../benchmarks/README.md),
run `hiram perf` or `make perf` from the workspace root.

The following results cover the original Orca-only test. Run its Make
targets from `workers/orca/`.

[![At 1, 2, and 4 slots, throughput was 102, 158, and 250 jobs/min. Job p50 was 656, 720, and 918 ms. Job p99 was 958, 1,237, and 1,416 ms.](benchmarks/throughput.svg)](benchmarks/results/m3-pro-examples.json)

**Four slots processed 250 jobs per minute, 2.45 times the rate of one slot.**
The [v0.0.1-beta baseline](benchmarks/results/m3-pro-examples.json) used an M3 Pro with 18 GB of memory.
Each run alternated 50 boxes and 50 sensor lids. All 300 jobs passed. All nine interrupted jobs recovered in separate tests.
[One repeat hit the 300-second deadline](benchmarks/results/lid-deadline.json). [Another completed](benchmarks/results/m3-pro-repeat.json).

```sh
make perf                                              # Read the saved results
make install                                           # Build and install in this checkout
make examples                                          # Save both slices in examples/results/
make bench JOBS=100 WORKERS="1 2 4" OUT=benchmarks/local.json
```

<details>
<summary>Method and model credits</summary>

The baseline used worker 0.1.0 before the local CLI and signature checks. It used OrcaSlicer 2.5.3, PLA, and 0.20 mm layers.
SQLite used WAL with `synchronous=FULL`. The [runner](src/tools/bench.rs) measures each job from upload through verification and ACK.
It reports nearest-rank percentiles and samples process memory. Warmups and forced restarts are separate.
The test covers supervisor loss on local storage. It does not measure power loss or network traffic.

Run `hiram-orca prepare` to write the [prepared models](src/tools/models.rs), notices and a sample allowlist to `examples/projects/`. Keep the notices with the models. Use `hiram-orca notices` to read both licenses.

The standalone commands work from any directory with the installed worker.

```sh
hiram-orca perf
hiram-orca bench --examples --jobs 100 --workers 1 2 4 --out run.json
hiram-orca bench --show run.json
hiram-orca bench --examples --jobs 2 --restarts 1 --save slices
```

- [Box](https://github.com/3MFConsortium/3mf-samples/blob/665e20dc4d7777fd4c9702bca86a2d4028440337/examples/core/box.3mf) · © 2015 3MF Consortium · [BSD 2-Clause](examples/licenses/3mf-consortium.txt)
- [Sensor lid](https://github.com/Gleinkaa/openscad-models/blob/4d8fc9f1f021d6eb9f613148ef5fd0347440c999/hcsr04-tank-mount/stl/lid.stl) · © 2026 Niklas Schmidthaler (Gleinkaa) · [MIT](examples/licenses/gleinkaa.txt)

</details>

## Contribute

Keep each commit focused. In the pull request, list the platform, revision, commands, results, and any checks you skipped.
Use `make check` for the worker, installer, fixtures and native tools. Use `make check-web` for Go and Compose.
For performance changes, attach both benchmark reports with the same host, parts, and worker counts.

<details>
<summary>Verify slicing, recovery, or a release</summary>

After `make install`, run the [proof client](src/tools/proof.rs) with printers disconnected. Set `OUT` to a new directory for repeat runs. The equivalent binary commands are `hiram-orca prove --stdio` and `hiram-orca prove`. Use `prove --one-shot` to skip the supervisor and recovery tests.

```sh
make prove-stdio
(cd tests/results/stdio && shasum -a 256 -c SHA256SUMS)
make prove
```

Attach `evidence.json` and `SHA256SUMS`. Check at least 10 matching layers between Z1.5 and Z4.5 mm.
The reinforced region must gain at least 25% in path length. The control region can change by at most 10%.
The commanded fill fractions must fall within 10% of the design targets of 15% for the baseline and controls and 80% for the reinforced region.
Keep extrusion centrelines at least 3.8 mm from the bore centre. A restart must preserve the job ID, labels, settings, and normalized G-code.
These checks do not establish print safety.

Drain the queue before changing builds. Back up the data and keep the pinned worker.
On Apple silicon, `make package` stages a local preview. Verify it with `(cd dist && shasum -a 256 -c SHA256SUMS)`.
For a local install from that preview, run `sh dist/install.sh --assets dist`. The bootstrap verifies the Hiram executable against the expected SHA-256 before it starts the installer.
Publish the corresponding source, license and notices alongside the executable.

</details>
