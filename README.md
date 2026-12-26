<img src="docs/logo.svg" width="72" height="72" alt="Hiram">

# [Hiram](https://hiram.sh/)

Hiram runs durable manufacturing jobs on a local worker. Submit a job with
a stable key, look it up after a restart, verify the returned files and
acknowledge the receipt. Workers never start machines or approve production.

| Worker | Available here |
| --- | --- |
| [Hiram Orca](workers/orca/README.md) | Slice approved 3MF plates with OrcaSlicer 2.5.3. Faenor lists this integration as **Hiram FDM**. |
| [Hiram CAM](workers/cam/README.md) | Analyze four public STEP models with OCCT. Return solid measurements, surface evidence and a 3D preview with a face map. Programming remains disabled. |

## Performance

On an Apple M3 Pro with 18 GiB of memory, all **144 jobs** completed and
their results verified again after restart. Each worker had one slot.
The mixed batch ran 24 slices and 24 STEP analyses across both workers.

<!-- benchmark -->
| Workload | Jobs | Wall time | Jobs/min | Median | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| FDM slicing | 48 | 31.34 s | **91.91** | 589 ms | 867 ms |
| CAM analysis | 48 | 74.28 s | **38.77** | 1,368 ms | 2,385 ms |
| Mixed 50/50 | 48 | 36.13 s | **79.70** | 888 ms | 2,247 ms |
<!-- /benchmark -->

Job time runs from upload through verification and acknowledgement.
CAM measures geometry analysis. Physical print and cutting times are
outside the benchmark. See the [abstract, mixed timeline and per-part
results](benchmarks/README.md), [NIST STEP sources](workers/cam/examples/README.md)
and [raw measurements](benchmarks/results/m3-pro.json).
Use `make perf` or `hiram perf` to read the summary offline.

## Build and test

Use the [pinned Rust toolchain](rust-toolchain.toml), Go 1.24 or later, Python 3.9+ and
the [native prerequisites](workers/orca/README.md#get-started). The checks run
without an installed slicer or CAM engine.

```sh
make check
make build
target/release/hiram orca --help
```

## Install Hiram Orca

For a new home, run the following from the checkout. The installer verifies
the selected OrcaSlicer release. For an offline install, add
`--from-file /absolute/path/to/image` to the first command.

```sh
target/release/hiram-orca install --link
~/.local/bin/hiram orca doctor
~/.local/bin/hiram orca demo --out result
```

The installed default is `~/.hiram`. Set an absolute `HIRAM_HOME` to change
it. For a checkout-local install use `export HIRAM_ORCA_SOURCE_ROOT="$PWD"`
and `make install`. The CLI selects the release build in that workspace
and defaults to its `.hiram` directory. The worker keeps its engine, fixtures,
private queue and socket in `$HIRAM_HOME/orca/`.

**Upgrading an existing worker?** [Migrate the stopped home](docs/migration.md)
before starting Hiram. The tool verifies the old journal and preserves a
rollback copy. See the [operator guide](workers/orca/README.md) for the
service, HTTP gateway and slicing checks.

## Contracts and development

- [Shared v1 vectors](spec/v1/README.md) and [Orca wire protocol](workers/orca/spec/v1/README.md)
- [Implementation handoff](HANDOFF.md) and [CNC and durable worker PRD](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md)
- [AGPL-3.0-only](LICENSE) for Hiram code and [third-party terms and release checks](DISTRIBUTION.md)

The [initial import](https://github.com/vaquero-labs/hiram/tree/c0d3c4d1efd1094d9c786a50187ad404262bf62c67b3fc607043f5a2a54e5642/workers/orca)
preserves the 66 files of OrcaWorker revision
`1ca149287babd18b0574fc1e1b12f2834edaefd5e278060dcb0b09e56ea8ebfb`.
