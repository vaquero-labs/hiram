# Hiram benchmark

## Abstract

How long does it take a local client to submit a manufacturing job and
acknowledge verified results? We measured 48 FDM slices, 48 STEP analyses
and a concurrent batch of 24 of each. The FDM service ran OrcaSlicer 2.5.3.
The CAM preview used Open CASCADE Technology (OCCT) 8.0.1 for solid
measurements, face adjacency and a mapped 3D preview. Each service had one
execution slot. All 144 timed jobs completed once. The client retrieved
their artifacts again and repeated each acknowledgement after restart.

<!-- benchmark -->
[![Jobs per minute — FDM slicing 91.91, CAM analysis 38.77, Mixed 50/50 79.70](performance.svg)](results/m3-pro.json)

<details>
<summary>View job counts, duration and latency</summary>

| Workload | Jobs | Wall time | Jobs/min | Median | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| FDM slicing | 48 | 31.34 s | **91.91** | 589 ms | 867 ms |
| CAM analysis | 48 | 74.28 s | **38.77** | 1,368 ms | 2,385 ms |
| Mixed 50/50 | 48 | 36.13 s | **79.70** | 888 ms | 2,247 ms |

</details>

### Mixed workload

![Elapsed time of each job on the two workers](mixed.svg)

| Worker | Jobs | Active span | Median | p95 |
| --- | ---: | ---: | ---: | ---: |
| FDM | 24 | 15.17 s | 576 ms | 878 ms |
| CAM | 24 | 36.13 s | 1,364 ms | 2,360 ms |

### Median latency by part

| Worker | Part | Alone (12 jobs) | Mixed (6 jobs) |
| --- | --- | ---: | ---: |
| FDM | Baseline | 589 ms | 565 ms |
| FDM | Reinforced | 584 ms | 579 ms |
| FDM | Box | 570 ms | 520 ms |
| FDM | Sensor lid | 819 ms | 826 ms |
| CAM | CTC 02 | 2,260 ms | 2,242 ms |
| CAM | CTC 03 | 1,062 ms | 1,062 ms |
| CAM | FTC 07 | 1,400 ms | 1,369 ms |
| CAM | FTC 09 | 1,142 ms | 1,134 ms |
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

[Final samples and pins](results/m3-pro.json) · [Runner](run.py) · [Report generator](report.py)

- Apple M3 Pro, 12 logical CPUs, 18 GiB RAM, macOS 27.2.1, arm64. Local
  release binaries, CPython 3.12 for OCP and two-way framed stdio. SQLite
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
