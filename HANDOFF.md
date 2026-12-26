# Hiram implementation handoff

[Section 13 of the PRD](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md#13-hiram-durable-manufacturing-workers) defines the naming map, migration sequence and acceptance tests. The [full plan](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md) also covers the consuming application. H01–H04 belong here. C01–C30 belong in Faenor Core.

H01 and H02 are implemented. The [CAM preview](workers/cam/README.md)
covers the NIST examples for H03. See [the benchmark](benchmarks/README.md)
for separate FDM, CAM analysis and mixed measurements. H04 is pending.

The [v0.0.1-beta executable](docs/releases/v0.0.1-beta.md) includes both
workers. Use `hiram orca install` to publish the `hiram-orca` compatibility
name for Core. It shares a single executable with `hiram`. Each process
retains its own home and pins. The source checkout still supports
standalone worker builds for integration tests.

To stage this release on Apple silicon, run
`sh scripts/stage-release.sh NEW_DIR` in a clean checkout with the pinned
Rust toolchain, native tools and Python 3.9+. The script builds from
the committed source archive, runs the [engine checks](scripts/verify-release.py)
and writes the assets and checksums to a new directory. Supply
`--image FILE` and `--cam-dir DIR` for locally cached engine archives.

## Baseline

The first commit imported [OrcaWorker](workers/orca/README.md) intact. Run these checks from this repository with the [pinned Rust toolchain](rust-toolchain.toml), native dependencies and Go installed.

```sh
(cd workers/orca && make check)
(cd workers/orca/gateway && go test ./...)
```

The [source installer](install.sh) now targets Hiram. See the [migration guide](docs/migration.md) before starting an existing deployment. Keep the old checkout, deployed engines, journals and signing material outside this Git tree. Use isolated test homes and synthetic jobs. Hiram code uses [AGPL-3.0-only](LICENSE). Review [third-party notices and engine redistribution terms](DISTRIBUTION.md) before publishing binaries.

## Delivery order

| Milestone | Implement here | Proof before moving on |
| --- | --- | --- |
| H01 | Create one Cargo workspace. Freeze the [v1 vectors](workers/orca/spec/v1/README.md), profile identifiers, exact manifest bytes and receipt roles. Define typed fixtures and rejection cases for `analyze.v1` and `cam.v1`. | Rust and Go agree on bytes, limits, invalid envelopes and artifact roles. |
| H02 | Port the existing worker to `hiram-orca`. Add `hiram orca`, installers, gateway, packaging and an offline migration tool. Extract shared framing, transport, journal, recovery and ACK code. Keep slicing and artifact validation in the Orca adapter. | Test installed and source layouts, empty and migrated homes, lost replies, restart, repeated ACK, rollback and the two approved slices. No CAM dependency. |
| H03 | Deliver `hiram-cam` and `hiram cam` with STEP analysis, OCCT, feature evidence, GLB and face maps. Resolve licensing for feature recognition. Give CAM its own authority, socket, storage limits and queue. | Analyze real fixtures without OrcaSlicer or a programming engine. Verify units, instances, unknown features, bounded storage and recovery. |
| H04 | Add optional pinned CAM programming, simulation, post packs and setup evidence. | Reject drifted posts and unsupported instructions. Disabling programming preserves analysis and external CAM workflows. |

## Contract with Faenor Core

Core shows **Hiram FDM** in Settings. Its integration ID and worker executable are both `hiram-orca`. The status field on the integration is `hiramOrca`. Its only compute action is a pinned two-part synthetic test. Hiram owns durable computation and retained results. Core owns business state, evidence acceptance, pricing and release decisions. Workers never start machines.

- Install `$HIRAM_HOME/bin/hiram-orca`. With `HIRAM_ORCA_SOURCE_ROOT` set to the workspace, Core selects `$HIRAM_ORCA_SOURCE_ROOT/target/release/hiram-orca` and `workers/orca/examples/fixtures/`. The default home is `~/.hiram` or `.hiram` under the selected checkout. An explicit home must be absolute.
- Resolve worker files below `$HIRAM_HOME/orca/`. Preserve `bin/orcaslicer`, `orca-2.5.3/orca.json`, `orca-2.5.3/profiles.json`, `fixtures/`, `data/` and `run/worker.sock`. Managed mode runs `hiram-orca serve --stdio` with a separate private `HIRAM_HOME`. Socket mode runs `hiram-orca serve`. Keep credentials and state separate from `$HIRAM_HOME/cam/`.
- Preserve `slice.v1`, one plate, `sliced_package` and `report`, opaque keys, authority, digest verification and ACK semantics. Keep old receipt readers. Reconcile outstanding jobs before switching. Migrate stopped homes with a verified backup, dry run, interruption recovery and one writer. Never create a blank replacement journal over an existing deployment.
- Core uses `HIRAM_ORCA_*`, `faenor hiram orca status`, `faenor hiram orca probe` and `/api/admin/hiram/orca/{status,probe}`. Settings live at `/api/admin/settings/integrations/hiram-orca`. The Core checkout also exposes **Hiram CAM** as `hiram-cam` with `hiramCam`, `faenor hiram cam status`, `faenor hiram cam probe` and `/api/admin/hiram/cam/{status,probe}`.
- Core shows each card only for an explicitly enrolled compatible machine. An offline machine counts for setup. An operation requires an online machine with its exact process. Retirement of the last match hides the card and blocks new work. Laser and blade jobs use neither worker.
- The optional Core CAM probe accepts only the pinned `nist_ftc_09_asme1_rd.stp` sample. Keep the H03 analyzer compatible with lookup after restart, private evidence retrieval and ACK. See `docs/cam-worker/spec-v1.md` in the Core checkout. The Core preview leaves CNC orders on hold and cannot generate NC or start machines.

## Machine time and pricing

Keep the [slice report](workers/orca/spec/v1/report.json) in the Orca adapter. The shared runtime transports and retains the bytes. The report has two clocks.

| Field | Meaning | Consumer |
| --- | --- | --- |
| `elapsedMs` | Time spent processing the slice, in milliseconds | Worker diagnostics |
| `estimates.timeSeconds` | Positive, finite prediction for one whole plate, in seconds | Core exposes `estimatedMachineSeconds` after verifying the receipt, report and sliced package |

Keep fractional seconds. A replay, retry or ACK adds no production time. For the pinned baseline, the [v1 example](workers/orca/spec/v1/report.json) predicts 744.684 seconds and records 261 ms of processing. At $36/hour the machine line is $7.45 for that plate before adjustments, regardless of how many parts it holds.

Faenor Core owns actual production clocks and rates across processes. See Core’s `docs/pricing.md` and commits `5f98083` and `31dba41`.

- For pricing previews, sum the intended plates once and supply `batchMachineSeconds` instead of per-part `minutes`. A synthetic probe never creates a production job or changes an invoice.
- For actuals, `machineTime.totalElapsedSeconds` spans production across attempts, including setup, pauses and gaps. `runSeconds` counts all running. `completedRunSeconds` excludes failed and aborted work and supports a separate comparison at the quoted rate. Check QC before using that value for billing.
- Replace cumulative `detail.machineTime` snapshots by job ID in event order. Deduplicate individual `machine.run_finished` and `machine.run_failed` attempts by `runId`. A matching `queue.auto_finished` can carry the same snapshot.
- Keep these shop decisions out of the shared transport and future CAM adapters. A future CAM duration needs an explicit scope and units for its operation.

For H02 acceptance, run Core’s `TestWorkerV1Contract`, `TestWorkerBinary`, `TestWorkerLabeledSlice` and `TestHiramManagedOrcaSlices` with all four enabled. Verify that both predictions survive restart. The reviewed fixture pair produced 744.684 s and 760.756 s with the pinned engine and profiles.

## Cross-repository verification

From Faenor Core, set `HIRAM_REPO` to this checkout. The vector check works before H02. The binary check requires the new executable. Run the additional managed and socket slicing tests in Core's `docs/fdm-intent/shadow-probe.md` with reviewed pins before shipping.

```sh
FAENOR_TEST_HIRAM_ORCA_SPEC="$HIRAM_REPO/workers/orca/spec/v1" task test:hiram:orca
FAENOR_TEST_HIRAM_ORCA_BINARY="$HIRAM_REPO/target/release/hiram-orca" \
FAENOR_TEST_HIRAM_ORCA_FIXTURES="$HIRAM_REPO/workers/orca/examples/fixtures" \
go test -tags=integration -count=1 -run '^TestWorkerBinary$' ./internal/orca
```
