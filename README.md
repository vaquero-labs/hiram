<img src="docs/logo.svg" width="72" height="72" alt="Hiram">

# [Hiram](https://hiram.sh/)

Durable workers for manufacturing. A client submits a job once, looks it up after a restart and verifies the returned artifacts before acknowledging the result.

| Worker | Purpose | Status |
| --- | --- | --- |
| Hiram Orca | Slice approved 3MF plates with OrcaSlicer. | [Imported source](workers/orca/README.md) and [v1 contract](workers/orca/spec/v1/README.md) |
| Hiram CAM | Analyze STEP geometry and optionally generate and simulate CNC programs. | Planned |

**[Implementation handoff](HANDOFF.md)** · [CNC and durable worker PRD](docs/PRD_CNC_BREP_DURABLE_WORKFLOW.md)

## Starting point

`workers/orca/` contains the 66 tracked files from [OrcaWorker](https://github.com/vaquero-labs/orcaworker) at `1ca149287babd18b0574fc1e1b12f2834edaefd5e278060dcb0b09e56ea8ebfb`. This snapshot starts a new Git history. It includes fixtures, notices and test code. Engine installations, build output and live queues stay outside the repository.

The imported code still uses `orca-worker`, `.orcaworker` and `ORCA_*`. Its web installer fetches the original project. To test the local source with its pinned Rust toolchain and native dependencies, run the following from this repository.

```sh
cd workers/orca
make check
```

## Next steps

1. Establish the Cargo workspace. Preserve the v1 manifest bytes, profile identifiers and receipt fixtures while extracting shared transport, journal and recovery code.
2. Add the `hiram` CLI and independently installable `hiram-orca` and `hiram-cam` services. Give each worker its own queue, socket, credentials and storage limits.
3. Move installation defaults to `~/.hiram` with an absolute `HIRAM_HOME` override. Use `bin/` for executables, `orca/` and `cam/` for private state, and `HIRAM_ORCA_*` and `HIRAM_CAM_*` for worker settings. Verify existing jobs through a stopped, reversible migration before admitting new work.
4. Deliver CAM analysis independently of the optional programming engine. Machine starts and production approvals stay outside Hiram.
