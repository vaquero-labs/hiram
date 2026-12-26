# Hiram implementation handoff

Start with **H01**, then deliver **H02** as the first runnable Hiram release. [Section 13 of the PRD](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md#13-hiram-durable-manufacturing-workers) defines the naming map, migration sequence and acceptance tests. The [full plan](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md) also covers the consuming application. H01–H04 belong here. C01–C30 belong in Faenor Core.

## Baseline

The first commit imported [OrcaWorker](workers/orca/README.md) intact. Run these checks from this repository with the [pinned Rust toolchain](workers/orca/rust-toolchain.toml), native dependencies and Go installed.

```sh
(cd workers/orca && make check)
(cd workers/orca/gateway && go test ./...)
```

The imported installer still targets the original project. Keep the old checkout, deployed engines, journals and signing material outside this Git tree. Use isolated test homes and synthetic jobs. Resolve the distribution license, third-party notices and engine redistribution terms before publishing.

## Delivery order

| Milestone | Implement here | Proof before moving on |
| --- | --- | --- |
| H01 | Create one Cargo workspace. Freeze the [v1 vectors](workers/orca/spec/v1/README.md), profile identifiers, exact manifest bytes and receipt roles. Define typed fixtures and rejection cases for `analyze.v1` and `cam.v1`. | Rust and Go agree on bytes, limits, invalid envelopes and artifact roles. |
| H02 | Port the existing worker to `hiram-orca`. Add `hiram orca`, installers, gateway, packaging and an offline migration tool. Extract shared framing, transport, journal, recovery and ACK code. Keep slicing and artifact validation in the Orca adapter. | Test installed and source layouts, empty and migrated homes, lost replies, restart, repeated ACK, rollback and the two approved slices. No CAM dependency. |
| H03 | Deliver `hiram-cam` and `hiram cam` with STEP analysis, OCCT, feature evidence, GLB and face maps. Resolve licensing for feature recognition. Give CAM its own authority, socket, storage limits and queue. | Analyze real fixtures without OrcaSlicer or a programming engine. Verify units, instances, unknown features, bounded storage and recovery. |
| H04 | Add optional pinned CAM programming, simulation, post packs and setup evidence. | Reject drifted posts and unsupported instructions. Disabling programming preserves analysis and external CAM workflows. |

## Contract with Faenor Core

The Core integration is `hiram-orca`. Its only compute action is a pinned two-part synthetic test. Hiram owns durable computation and retained results. Core owns business state, evidence acceptance, pricing and release decisions. Workers never start machines.

- Install `$HIRAM_HOME/bin/hiram-orca`. With `HIRAM_ORCA_SOURCE_ROOT` set to the workspace, Core selects `$HIRAM_ORCA_SOURCE_ROOT/target/release/hiram-orca` and `workers/orca/examples/fixtures/`. The default home is `~/.hiram` or `.hiram` under the selected checkout. An explicit home must be absolute.
- Resolve worker files below `$HIRAM_HOME/orca/`. Preserve `bin/orcaslicer`, `orca-2.5.3/orca.json`, `orca-2.5.3/profiles.json`, `fixtures/`, `data/` and `run/worker.sock`. Managed mode runs `hiram-orca serve --stdio` with a separate private `HIRAM_HOME`. Socket mode runs `hiram-orca serve`. Keep credentials and state separate from `$HIRAM_HOME/cam/`.
- Preserve `slice.v1`, one plate, `sliced_package` and `report`, opaque keys, authority, digest verification and ACK semantics. Keep old receipt readers. Reconcile outstanding jobs before switching. Migrate stopped homes with a verified backup, dry run, interruption recovery and one writer. Never create a blank replacement journal over an existing deployment.
- Core uses `HIRAM_ORCA_*`, `faenor hiram orca status`, `faenor hiram orca probe` and `/api/admin/hiram/orca/{status,probe}`. Settings live at `/api/admin/settings/integrations/hiram-orca`. Hiram CAM gets its own integration after the contract is ready.

## Cross-repository verification

From Faenor Core, set `HIRAM_REPO` to this checkout. The vector check works before H02. The binary check requires the new executable. Run the additional managed and socket slicing tests in Core's `docs/fdm-intent/shadow-probe.md` with reviewed pins before shipping.

```sh
FAENOR_TEST_HIRAM_ORCA_SPEC="$HIRAM_REPO/workers/orca/spec/v1" task test:hiram:orca
FAENOR_TEST_HIRAM_ORCA_BINARY="$HIRAM_REPO/target/release/hiram-orca" \
FAENOR_TEST_HIRAM_ORCA_FIXTURES="$HIRAM_REPO/workers/orca/examples/fixtures" \
go test -tags=integration -count=1 -run '^TestWorkerBinary$' ./internal/orca
```
