<p align="center">
  <img src="docs/orca-worker.png" width="112" height="112" alt="Three orcas swimming in formation">
</p>

<h1 align="center">Orca Worker</h1>

<p align="center">One durable queue for up to four headless OrcaSlicer workers.</p>

<p align="center">
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/Rust-1.99.1-007F76?logo=rust" alt="Rust 1.99.1"></a>
  <a href="#get-started"><img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-007F76" alt="macOS and Linux"></a>
  <a href="https://github.com/OrcaSlicer/OrcaSlicer"><img src="https://img.shields.io/badge/OrcaSlicer-2.5.3-007F76" alt="OrcaSlicer 2.5.3"></a>
  <a href="spec/v1/README.md"><img src="https://img.shields.io/badge/API-v1-007F76" alt="API v1 wire contract"></a>
</p>

<p align="center">
  <a href="#get-started">Get started</a>&nbsp;&nbsp;&nbsp;
  <a href="#architecture">Architecture</a>&nbsp;&nbsp;&nbsp;
  <a href="#api-v1">API</a> &ensp;
  <a href="#benchmark">Benchmark</a>&nbsp;&nbsp;&nbsp;<a href="#contribute">Contribute</a>&nbsp;&nbsp;&nbsp;<a href="https://github.com/vaquero-labs/orcaworker/issues">Issues</a>
</p>

## Get started

The [installer](install.sh) builds Orca Worker from source and sets up OrcaSlicer 2.5.3.
You'll need [rustup](https://rustup.rs/), `curl` and `tar`.

- **macOS** — Install the Xcode Command Line Tools with `xcode-select --install`.
- **Linux** — Install a C compiler, the SQLite 3.38+, libarchive and OpenSSL development packages, and the [slicer libraries](Dockerfile).

```sh
curl -fsSL https://raw.githubusercontent.com/vaquero-labs/orcaworker/main/install.sh | sh
~/.local/bin/orca-worker demo
```

The demo slices a bundled part and writes `candidate.gcode.3mf`, `report.json` and `manifest.json` to `result/`.
Run it again with `~/.local/bin/orca-worker demo --out result-2` or start the [queue](#api-v1) with `~/.local/bin/orca-worker serve`.

If macOS rejects the signature, stop and verify the installation. Keep macOS security checks enabled.

<details>
<summary>Build and run from a Git checkout</summary>

This keeps the worker and its data in the checkout. You'll also need Git and Make.

```sh
git clone https://github.com/vaquero-labs/orcaworker.git
cd orcaworker
make install
target/release/orca-worker demo
```

</details>

<details>
<summary>Use a trusted worker binary</summary>

```sh
./orca-worker install --link
~/.local/bin/orca-worker demo
```

</details>

<details>
<summary>Build a single binary for offline installation</summary>

From a checkout, embed the original OrcaSlicer image for the target platform.

```sh
make offline IMAGE=/path/to/original-release-image
```

Copy `target/offline/release/orca-worker` to a host with the same OS and architecture, then run `./orca-worker install --link` there.

Use the original universal DMG on macOS or the Ubuntu 24.04 AppImage for your Linux architecture. The offline build includes the entire image, so allow space for both the larger worker and the extracted engine. Cargo still needs the locked crates at build time. Keep upstream notices with any distribution.

The smaller default build accepts `orca-worker install --from-file IMAGE`. Without an explicit image, setup uses the embedded image, a matching file in `~/Downloads`, or an HTTPS download with system curl, in that order. The installer verifies the pinned SHA-256 before extraction and reuses a verified installation on subsequent runs.

OrcaSlicer runs as a separate native process. macOS uses its built-in disk image, bundle and signature tools. Linux needs SQLite, libarchive, libcrypto and the slicer's shared libraries listed in the [Dockerfile](Dockerfile). The AppImage extracts during setup and needs no FUSE mount. No network access is needed to slice.

</details>

<details>
<summary>Use an existing OrcaSlicer CLI</summary>

The worker calls the CLI in the macOS bundle or Linux AppImage directly.
To reuse a trusted 2.5.3 CLI, set these variables before installation. Use the executable digest from your distributor.

```sh
export ORCA_WORKER_HOME="$HOME/.orcaworker-cli"
export ORCA_WORKER_CLI="/opt/orca/bin/orca-slicer"
export ORCA_WORKER_CLI_SHA256="<trusted SHA-256>"
export ORCA_WORKER_PROFILES="/opt/orca/resources/profiles"
make install
```

The installer links the CLI and copies three presets. Keep the executable and its libraries in place.
Set `ORCA_WORKER_HOME` for each session. Use a new home and queue to switch engines.

</details>

## Architecture

Submit an approved 3MF file with a job key. The queue, job ID, and receipt survive restarts.
After a disconnect, reuse the key and manifest to retrieve the same job.
See [Headless manufacturing](docs/headless-manufacturing.md) for what a slice proves and what to check before release.

![One Rust supervisor runs up to N OrcaSlicer processes. SQLite stores jobs, results, and receipts.](docs/architecture.svg)

Use one supervisor per home. Keep `data/` on persistent local storage.
`install --link` uses `~/.orcaworker/` and links the worker into `~/.local/bin/`. Plain `install` uses `./.orcaworker/`. Set `ORCA_WORKER_HOME` to override either location.
Edit `config/worker.json` and restart the supervisor. The defaults are shown below.

```json
{"workers": 1, "queueLimit": 16, "timeoutSeconds": 300, "approvedProjects": []}
```

Set `workers` to 1–4, `queueLimit` to 1–64, and `timeoutSeconds` to 1–1800.
Each slot runs one slicer process. A process can use multiple CPU threads.

The two fixtures are preapproved. Run `orca-worker fixtures NEW_DIR` to write both or `orca-worker fixtures --check` to compare regenerated bytes with the bundled files.
For another part, run `orca-worker prepare --stl part.stl --out part.3mf` with a binary STL in millimetres. It centers the body, puts it on the bed, and prints its SHA-256. Review the project before adding its hash to `approvedProjects`. Never approve uploads automatically.

## API v1

Start `orca-worker serve --stdio` for private pipes or `orca-worker serve` for a Unix socket.
The [wire contract and test vectors](spec/v1/README.md), [request schema](spec/v1/request.schema.json) and [native client](src/client.rs) cover both transports.
The optional [HTTP adapter](gateway/) uses the same operations and job keys.

<details>
<summary>Submit and retrieve a job from a checkout</summary>

Run `make install`, then `target/release/orca-worker serve`. In a second terminal, confirm the authority in the startup log.

```sh
worker=target/release/orca-worker
"$worker" capabilities
export ORCA_AUTHORITY='<confirmed authority>'
"$worker" manifest --project examples/fixtures/baseline.3mf > boss.json
"$worker" submit --project examples/fixtures/baseline.3mf --key boss-a --labels spec/v1/labels.json < boss.json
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

For HTTP, start [Compose](compose.yaml) on a trusted host. Keep the token private. All callers share one queue and identity.

```sh
export ORCA_API_TOKEN="$(openssl rand -hex 32)"
docker compose --profile web up -d --build
curl -fsS http://127.0.0.1:7081/v1 \
  -H "Authorization: Bearer $ORCA_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"v":1,"id":"check","authority":null,"op":"capabilities","body":{}}'
```

Check `ok` on HTTP 200. For binary transfers, put compact JSON in `Orca-Control` and send the file as `application/octet-stream`.
Use TLS for cross-host traffic.

</details>

## Benchmark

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

Run `orca-worker prepare` to write the [prepared models](src/tools/models.rs), notices and a sample allowlist to `examples/projects/`. Keep the notices with the models. Use `orca-worker notices` to read both licenses.

The standalone commands work from any directory with the installed worker.

```sh
orca-worker perf
orca-worker bench --examples --jobs 100 --workers 1 2 4 --out run.json
orca-worker bench --show run.json
orca-worker bench --examples --jobs 2 --restarts 1 --save slices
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

After `make install`, run the [proof client](src/tools/proof.rs) with printers disconnected. Set `OUT` to a new directory for repeat runs. The equivalent binary commands are `orca-worker prove --stdio` and `orca-worker prove`. Use `prove --one-shot` to skip the supervisor and recovery tests.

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
For a local install from that preview, run `sh dist/install.sh --assets dist`. The bootstrap checks the worker digest before invoking its native installer.
Before publication, verify signatures on a clean host, select a worker license, and review [upstream notices](https://github.com/OrcaSlicer/OrcaSlicer/blob/v2.5.3/LICENSE.txt).

</details>
