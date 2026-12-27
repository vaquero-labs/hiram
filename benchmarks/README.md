# Hiram benchmark

## Abstract

How long does it take a local client to submit a manufacturing job and
acknowledge verified results? With the [published beta](https://github.com/vaquero-labs/hiram/releases/tag/v0.0.1-beta), we measured 48 FDM slices, 48 STEP analyses
and a concurrent batch of 24 of each. The FDM service ran OrcaSlicer 2.5.3.
The CAM preview used Open CASCADE Technology (OCCT) 8.0.1 for solid
measurements, face adjacency and a mapped 3D preview. Each service had one
execution slot. All 144 timed jobs completed once. The client retrieved
their artifacts again and repeated each acknowledgement after restart.

<!-- benchmark -->
[![Jobs per minute — FDM slicing 45.14, CAM analysis 32.96, Mixed 50/50 41.61](performance.svg)](results/v0.0.1-beta.json)

<details>
<summary>View job counts, duration and latency</summary>

| Workload | Jobs | Wall time | Jobs/min | Median | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| FDM slicing | 48 | 63.79 s | **45.14** | 1,178 ms | 1,994 ms |
| CAM analysis | 48 | 87.39 s | **32.96** | 1,490 ms | 3,499 ms |
| Mixed 50/50 | 48 | 69.21 s | **41.61** | 1,531 ms | 5,566 ms |

</details>

### Mixed workload

![Elapsed time of each job on the two workers](mixed.svg)

| Worker | Jobs | Active span | Median | p95 |
| --- | ---: | ---: | ---: | ---: |
| FDM | 24 | 26.82 s | 943 ms | 1,662 ms |
| CAM | 24 | 69.21 s | 1,995 ms | 5,669 ms |

### Median latency by part

| Worker | Part | Alone (12 jobs) | Mixed (6 jobs) |
| --- | --- | ---: | ---: |
| FDM | Baseline | 1,126 ms | 943 ms |
| FDM | Reinforced | 1,009 ms | 921 ms |
| FDM | Box | 1,189 ms | 888 ms |
| FDM | Sensor lid | 1,588 ms | 1,380 ms |
| CAM | CTC 02 | 2,486 ms | 3,532 ms |
| CAM | CTC 03 | 1,193 ms | 1,614 ms |
| CAM | FTC 07 | 1,527 ms | 2,655 ms |
| CAM | FTC 09 | 1,326 ms | 1,629 ms |
<!-- /benchmark -->

Mixed throughput counts all completed jobs over the full batch duration.
The shorter queue goes idle once its 24 jobs finish. The total is sensitive
to the mix of parts and includes the time for the slower queue to drain.
The separate medians show how each worker performed under contention.
These are host measurements. A shop's print or machining time has a
different scope.

## Inputs

- **FDM** alternated the [baseline and reinforced plates](../workers/orca/examples/fixtures/),
  the [3MF Consortium box](https://github.com/3MFConsortium/3mf-samples/blob/665e20dc4d7777fd4c9702bca86a2d4028440337/examples/core/box.3mf)
  and [Niklas Schmidthaler's sensor lid](https://github.com/Gleinkaa/openscad-models/blob/4d8fc9f1f021d6eb9f613148ef5fd0347440c999/hcsr04-tank-mount/stl/lid.stl).
  The [local model builder](../workers/orca/src/tools/models.rs) checks the
  upstream hashes and prepares the latter two in the same approved project
  template. See [model notices](../workers/orca/examples/licenses/).
  The four projects use one Bambu Lab A1 mini plate each, a 0.4 mm nozzle,
  PLA and 0.20 mm layers. Baseline and reinforced predict **744.684 s** and
  **760.756 s** of printer time per plate. Those predictions never enter
  the throughput calculation.
- **CAM** cycled through [four sourced NIST engineering models](../workers/cam/examples/README.md).
  Two use inches and two use millimetres. The inputs include AP203 solids
  and an AP242 model with PMI. The verifier compares the normalized volume,
  source unit, solid face count, reciprocal adjacency, GLB triangle coverage
  and face map. These checks use local regression values. Feature recognition,
  drawing interpretation, toolpath generation and cutting time are outside
  this test.

## Method and evidence

[Beta samples and pins](results/v0.0.1-beta.json) · [Verification](results/v0.0.1-beta-verification.json) · [Runner](run.py) · [Report generator](report.py)

- Apple M3 Pro, 12 logical CPUs, 18 GiB RAM, macOS 27.2.1, arm64. One
  executable with two worker names, managed CPython 3.12.16 for OCP and two-way framed stdio. SQLite
  uses WAL and FULL synchronization. Each workload begins in a new private
  temporary home with a separate authority per worker.
- Exclude process startup, fixture preparation, one warmup per part per
  worker, shutdown and replay. The timer starts at the first input upload
  and stops on the ACK reply. It includes manifest upload, admission,
  execution, 10 ms polling, receipt and artifact downloads, SHA-256 checks
  and content validation. The client verifies plate G-code against the
  package and checks the two fixed estimates.
- Each client waits for its ACK before submitting the next unique key.
  The mixed clients start together. Throughput is 60 times the job count
  divided by seconds from the earliest upload to the last ACK. Percentiles
  use nearest rank on individual jobs, including the pooled mixed row.
  Times in the JSON are monotonic nanoseconds relative to each batch.
- Every timed job must succeed on execution one. The runner stops on an
  error. It then restarts each service, checks its authority, looks up each
  job, repeats the ACK and verifies the retained artifacts against the
  original receipt. These operations add no jobs to the measured total.
- A [diagnostic run](results/m3-pro-first.json) preceded a fix for oppositely
  oriented shared edges. It checked volumes and mesh coverage but missed
  incomplete face adjacency. Its timings are excluded from the abstract.
  The older [Orca-only capacity test](../workers/orca/README.md#benchmark)
  used another corpus and worker counts. Neither provides a like-for-like
  speed comparison.

## CPU time per demo

The [one-shot measurements](results/v0.0.1-beta-units.json) used the same
published executable and engine hashes as the queue tests. The CLI started
a new process and wrote all outputs for each run. We checked artifact
digests and the expected plate estimate or mesh counts after each timer stopped.

| Unit | Median CPU | Median wall | Observed wall range | Median output |
| --- | ---: | ---: | ---: | ---: |
| One baseline plate | 3.431 s | 2.973 s | 2.44–16.03 s | 448,299 B |
| One FTC 09 solid | 2.931 s | 4.203 s | 2.91–7.67 s | 183,023 B |

Each row summarizes seven runs after one warmup. CPU time is the change
in user plus system time for child processes from `getrusage(RUSAGE_CHILDREN)`.
A multithreaded job can use more CPU-seconds than elapsed seconds. Host load
was uncontrolled. Neither series estimates energy or monetary cost.

Install both engines and run the [measurement script](unit.py) from the repo root.

```sh
python3 -B benchmarks/unit.py "$HOME/.local/bin/hiram" --out units.json
```

## Earlier measurements

The [standalone workers](results/m3-pro.json) measured 91.91 FDM, 38.77 CAM
and 79.70 mixed jobs/min. The published beta embeds those earlier values
in `hiram perf`. The graphs above use the separate run of the exact uploaded
executable. The worker hashes and CAM pack differed. Host load was uncontrolled. These two
observations cannot isolate the cost of packaging.

## Journal cleanup

Run `python3 -B benchmarks/journal.py` with SQLite 3.38+ to time the
[upload cleanup statement](../crates/runtime/src/collect.sql) including
commit. This is a separate, synthetic maintenance test for the change on
`main` after v0.0.1-beta. It uses 10,000 completed jobs, one queued job
and 128 stale uploads to delete per transaction. It checks that the active
input, legacy project, pending manifest and fresh upload survive.

| SQLite 3.54.0 on the M3 Pro | Median | p95 |
| --- | ---: | ---: |
| Scan all jobs | 619.389 ms | 840.207 ms |
| Scan only the partial index of pending jobs | 0.275 ms | 2.495 ms |

Each variant ran one warmup and 20 timed transactions in a disposable
database with WAL, FULL synchronization, a 2 s busy timeout and automatic
checkpoints at 1,000 pages. Both deleted the same rows and the final
integrity check passed. The partial index adds a small write on admission
and removal at completion. It limits the lookup during periodic cleanup.
No end-to-end slicing or analysis speedup is implied.

## Reproduce

From the [source checkout](../README.md#build-from-source), run `make install` and
`make setup-cam`. Then run these commands from the repository root.

```sh
make perf
make bench
```

`make perf` prints the saved measurements. `make bench` verifies 48 jobs
per workload and saves `benchmarks/local.json` and `benchmarks/local.svg`.
For a shorter test, use `make bench JOBS=8 OUT=benchmarks/smoke.json`.
Use a new output name for each run to keep the previous results.

To use an existing installation, set `HIRAM_HOME` to its absolute path.
By default, Make uses the Orca installation in `.hiram/` in this checkout
if available, then `~/.hiram/`. Set `HIRAM_CAM_PYTHON` to use a Python
environment other than `.venv-cam/`. The runner uses the installed Orca
launcher and pack. It creates separate temporary queues.

### Test the released executable

To reproduce the beta configuration, extract the attached source archive
in a fresh directory. Install both engines with the released executable
as shown in the [quick start](../README.md#quick-start). Set `BETA` to the
absolute path of that verified executable. In the extracted source tree, run

```sh
mkdir -p target/release
ln -s "$BETA" target/release/hiram-orca
ln -s "$BETA" target/release/hiram-cam
export HIRAM_HOME="${HIRAM_HOME:-$HOME/.hiram}"
export HIRAM_CAM_PYTHON="$HIRAM_HOME/cam/packs/occt-8.0.1-python-3.12.16-arm64/bin/python3.12"
python3 -B benchmarks/run.py --jobs 48 --out beta.json
python3 -B benchmarks/report.py --show beta.json --graph beta.svg
```

### Test one worker

Build the worker with `make build` or `make build-cam`. Set the paths
explicitly when calling the Python runner directly. For example, test
CAM alone with the environment from `make setup-cam`.

```sh
export HIRAM_CAM_PYTHON="$PWD/.venv-cam/bin/python"
python3 -B benchmarks/run.py --mode CAM --jobs 8 --out /tmp/analysis.json
python3 -B benchmarks/report.py --show /tmp/analysis.json --graph /tmp/analysis.svg
```

Use `--mode FDM` or `--mode Mixed` for the other workloads. Set
`HIRAM_HOME="$PWD/.hiram"` in the environment to use the checkout's
Orca installation. A multiple of eight gives each part the same number of
runs within its worker.

### Verify the published results

Run `python3 -B benchmarks/report.py --check` to check the sample statistics,
fixture hashes, summary, graph and timeline offline. Run
`python3 -B benchmarks/report.py` to regenerate the displays.
