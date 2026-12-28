# Integrating the forward-deployed PRD into Hiram

[Readiness, deployment and library decisions](forward-options.md) · [Algorithm specifications](forward-algorithms.md) · [Implementation method and test for each task](../forward-deployed/methods.md)

**Start with the held NC review.** A programmer should be able to submit a second revision after a large job, distinguish contact from a gouge, see where an arc exceeds travel and reopen the same evidence after restart. That path already crosses the real Hiram and Faenor boundary. It needs neither a new wire protocol nor a GPU. Keep broader STEP intake and a separate FDM verifier behind independent qualifications.

[Delivery tasks and acceptance tests](../forward-deployed/README.md) · [Earlier CAM research](cam-programming.md) · [Existing CAM packages](../cam/README.md) · [v1 contracts](../../spec/v1/README.md)

**Jump to evidence** — [NC verdicts](#nc-verdicts) · [Staging pressure](#staging-after-completion) · [AP242 associations](#native-ap242-associations) · [Core integration tests](#baseline-checks-and-limits) · [Orca restart failure](#live-orca-recovery-failed)

**Jump to design** — [Runtime and Core](#where-to-change-the-implementation) · [Isolation and packaging](#split-packaging-supervision-and-input-trust) · [CAM and FDM](#extend-domain-coverage-in-independently-testable-steps) · [Storage and GPU](#when-to-change-storage-transport-and-accelerators) · [API and ABI](#api-and-abi-integration)

## Scope and evidence

Review of `FORWARD_DEPLOYED_PRD.md` v1.0, 27 December 2026, SHA-256 `05c857bc952f6e7d96bc0ed5852ece29d0c8d71f2dd4ca7fb2d44f80777c42d8`. The PRD is a local input. The findings and task IDs below can be used without copying it into a release. The [API and ABI section](#api-and-abi-integration) covers the added G13 row even though the PRD's gate heading ends at G12.

| Evidence | What was checked |
| --- | --- |
| Hiram `dc2c59f` | Source, v1 vectors, four NIST digests, current tests and local release executables reporting `0.0.2-beta` on Darwin arm64. The local binaries are identified below. No assertion that a downloaded build is identical. |
| Faenor `c4f19a8` | The PRD's baseline does use DBOS Go 1.10.0 and schema 7. It predates the CAM review migration. |
| Faenor `cfb296b3a084953658d3da9db94dd2a9215ce356` | Tested a clean archive of this later commit, with DBOS Go 1.11.0 and schema 9. `008_cam_review.sql` and `009_job_designs.sql` already exist. Use the migration ledger of the actual target branch. |
| Evidence limits | Source observations identify gaps. Test results apply to these fixtures and builds. No hostile-input qualification, hardware certification, customer data, production controller, compliance determination, partner commitments or market estimates were verified. |

### What the PRD audit establishes

| PRD | Evidence at this revision | Implementation consequence |
| --- | --- | --- |
| P0-1 | **Hot path confirmed.** [Orca](../../workers/orca/src/orca.rs) calls `verify_installation → read_installed → read_pack` for each slice. [Pack loading](../../workers/orca/src/orca/pack.rs) hashes the launcher, three presets and current executable. [CAM](../../workers/cam/src/cli.rs) hashes its executable on engine load and again inside each `__step` or `__verify` child. | Test the standalone CAM binary now. The [91.91 and 45.14 jobs/min observations](../../benchmarks/README.md#earlier-measurements) differ in worker pins and run conditions. They cannot assign 50.9% to embedding. The local ignored `dist/native-darwin-arm64/verification.json` identifies a **0.0.1-beta** build. Its accompanying 397 ms sample includes process startup and shutdown. Mapped bytes do not count page faults or unique memory. |
| P0-2 | **Reproduced on verify.v1.** [Journal::put](../../crates/runtime/src/journal.rs) sums all uploads on a miss. `terminal` drops input links. [Collection](../../crates/runtime/src/collect.sql) still requires one hour of age. A duplicate put refreshes that clock. | The four [approved STEP files](../../workers/cam/examples/README.md) are far smaller than 64 MiB. Two arbitrary full-size STEPs cannot enter this profile. Orca's 64 MiB also includes manifests, so sixteen 4 MiB projects plus manifests cannot fit. Rates derived from budget/hour are capacity illustrations. |
| P0-3 | **Boundary confirmed.** The journal opens a writable lock. [Supervision](../../crates/runtime/src/service.rs) clones it and [prepare_bounded](../../crates/runtime/src/platform.rs) clears close-on-exec. Both [custom input validation](../../workers/orca/src/project.rs) and [output inspection](../../workers/orca/src/inspect.rs) call [libarchive](../../workers/orca/src/archive.rs) in the supervisor process. | A process group and same-user socket are useful operational boundaries. They provide no filesystem confinement from another process with the same privileges. Existing ZIP bounds matter. 96 MiB is the output **expansion** allowance. No parser compromise was demonstrated. |
| P0-4 | **Two per-check defects reproduced.** A flush finish fails and a circle outside travel passes `motion_limits`. [Context validation](../../workers/cam/src/lib.rs) requires `material_gouge`. [The verifier](../../workers/cam/src/verifier.rs) marks that check unknown for any arc. | The arc's overall verdict was **unknown**, so review was blocked. Correct travel and clearance before broadening material coverage. |
| P0-5 | **Policy gap confirmed.** [Orca's adapter](../../workers/orca/src/journal.rs) counts retained bytes and implements expiry but inherits the empty `reserve`. The production inspector checks package, sidecar, placement, preset values, statistics and existence of extrusion moves. [Offline proof](../../workers/orca/src/tools/proof/motion.rs) reads layer comments and XYEIJR in two fixed windows. | No independent modal production check exists. [One 300 s deadline](../../workers/orca/benchmarks/results/lid-deadline.json) establishes a failure. The cause, thread pool behavior and claimed defect prevalence need experiments. [Signature checking](../../workers/orca/src/platform.rs) is already on load, so a persistent worker differs from a one-shot launch. |
| P0-6 | **Resource gaps confirmed.** CAM sets wall/CPU and per-file limits. Orca uses its wall deadline and the default file limit, with no CPU rlimit. Six same-user socket readers have 3 s idle and 10 s total read deadlines. `get` materializes an entire artifact outside the upload budget. The Darwin hash helper narrows to `u32`, but [installed_digest](../../crates/runtime/src/platform.rs) caps files at 1 GiB. | Bound total scratch, process tree and result memory before raising limits. A 4 GiB digest panic is a future large-input hazard. The claimed 1.5 GiB peak and host OOM were not measured. |
| P1-1 | **Design confirmed.** [Db](../../crates/runtime/src/sqlite.rs) has a single writer, WAL, synchronous FULL, 2 s busy timeout, per-call preparation and owned result buffers. `open` and `recover` both recount. `into_blob` already transfers a single result without another copy. | Instrument actual WAL frames, physical storage, copying and sync times. History is budgeted in bytes. There is no universal key-count limit. |
| P1-2 | **Parity scope differs.** [Native tests](../../workers/cam/src/cli_tests.rs) compare role bytes on repeat for the same build, with platform-specific frozen triangle counts. Slice reports include `elapsedMs`. The runtime adds per-execution identity and time. | Separate receipt replay, same-build recomputation and portable numerical parity. The source does not demonstrate that pointer hashing caused a particular drift. |
| P1-3 | **Native XDE probe succeeded.** [step.cpp](../../workers/cam/native/step.cpp) already walks located solids and maintains per-occurrence adjacency. It uses `STEPControl_Reader`. The [build](../../workers/cam/native/build.sh) provides the libraries for a separate XDE reader. | Preserve v1 occurrences. Add prototype identities, assembly paths, transforms and associations in a new profile. A static library available to the linker does not establish which objects survived linking. The [CAM planner](../cam/check_plan.py) encodes dependencies, never shipped counts. |

## Reproductions

Run at the repository root with a current release build. `make build-cam` suffices for the standalone verifier and XDE experiment. The [v1 probe](../../benchmarks/probe_verify.py) uses a private temporary home, the binary's doctor pins, the real stdio service, exact receipt and three role hashes, ACK, shutdown, restart, byte comparison and repeated ACK. Doctor enrollment here is local test setup. Deployment pins must come from a reviewed release.

```sh
make build-cam
python3 -B benchmarks/probe_verify.py --staging --expect baseline
# Optional comparison when the unified build is present
python3 -B benchmarks/probe_verify.py --binary target/release/hiram --expect baseline
```

| Local executable | Bytes | SHA-256 |
| --- | ---: | --- |
| `target/release/hiram-cam` | 12,092,080 | `62d61417ae6a8f28af01b68f6d97681752031772734713e3450a715f590f8277` |
| `target/release/hiram` | 382,062,624 | `1d8c8aa75dc84348bccd988264c3c06d45bfa0b6e8932fe95715a01930bf77c1` |

### NC verdicts

Both executables returned the same four outcomes for the [measured context](../../workers/cam/tests/fixtures/context.json) and variants of [program_pass.nc](../../workers/cam/spec/v1/verify/program_pass.nc). The similarly named [wire context](../../workers/cam/spec/v1/verify/context.json) has a different STEP identity. The worker completed all four jobs successfully. Review eligibility depends on what the reports say.

| Case | Observed | Desired regression |
| --- | --- | --- |
| Original, tip at Z = −1 mm | All six required checks pass | Preserve the pass. |
| Finish, line 9 at Z = −2 mm, exactly on the top face | `material_gouge` fails at 0.250 mm against 0.050 mm | Zero penetration, pass. |
| Gouge, line 9 at Z = −2.060 mm | Fails with a 0.295 mm upper estimate | Fail with a witness for 0.060 mm penetration within the declared error bound. |
| Full CCW circle, setup center (399.83, 10), R ≈ 0.2 mm, Z = 25, first angle 45° | `motion_limits` passes, `material_gouge` unknown, overall unknown | Travel fails on the arc line. Preserve incomplete material coverage until qualified. |

A 7 mm approach with 14 intervals gives a half-spacing of 0.25 mm. Subtracting that bound at tangency explains the finish failure. For the circle, four 90° chords place the largest sampled machine X at about 499.97142 mm, while the true maximum is 500.03000 mm. The sagitta is 58.58 µm. The gap between midpoint-to-endpoint arc coverage and half-chord is `2R sin(π/8) − R sin(π/4) ≈ 11.65 µm`. That is a bound discrepancy. It does not establish an approved program or a specific fixture collision.

### Staging after completion

With `--staging` the standalone probe also offered three distinct 46,137,600-byte programs. Each prepends 180,224 bounded comment lines to the control. Two passed and were acknowledged. The third met retryable `storage_pressure`. The stopped journal held **92,283,747 of 134,348,800 staging bytes**, with **zero** `job_inputs` rows. All six admitted jobs replayed. These observations include the four small cases. No clock manipulation or one-hour wait was necessary.

For the fixed branch, run with `--expect corrected` to require the finish and arc changes. Add `--staging` to require all seven jobs to replay. Omitting `--expect` reports intermediate results and still checks controls and byte integrity. These are small regression checks, not full G2 or G4 qualification.

### Native AP242 associations

This [fixture-only C++ probe](probes/xde.cpp) uses the same OCCT 8.0.1 static archives as the native worker, outside the service. On the tested Apple silicon build, after `make build-cam`, run the following. The example assumes the default Cargo target directory and paths without spaces.

```sh
(cd workers/cam/examples/fixtures && shasum -a 256 -c SHA256SUMS)
out=$(mktemp -d)
c++ -std=c++17 -Itarget/native/build/include/opencascade docs/research/probes/xde.cpp \
  $(find target/native/build -name 'libTK*.a') -framework Foundation -o "$out/xde"
"$out/xde"
```

| CTC 03 query | Dimensions | Geometric tolerances | Datums |
| --- | ---: | ---: | ---: |
| Imported labels | 18 | 12 | 26 |
| Labels with nonempty `GetRefShapeLabel` results | 18 | 12 | 0 |
| Distinct datum labels reached from tolerances via `GetDatumOfTolerLabels` | — | — | 26 |
| Distinct datum labels reached from shapes via `GetRefDatumLabel` | — | — | 0 |

This reproduces the [earlier Python observation](cam-programming.md#extend-the-installed-occt-pack-first) in the native build and isolates the missing link. The [source file](../../workers/cam/examples/fixtures/nist_ctc_03_asme1_ap242-e2.stp) is AP242 **edition 2**. It contains six named `DATUM` entities, six `DATUM_FEATURE` entities and thirteen `DATUM_REFERENCE_COMPARTMENT` entities. Counting XDE labels conflates uses with definitions. Start with two distinct paths through the STEP transfer model.

- For B, `#85` is related by `#298` to feature `#91`. Usage `#81` associates it with faces `#1343` and `#1342`.
- For D, usage `#490` references datum `#88` directly and face `#1399`. `#333` connects feature `#95` to that datum.

Use these IDs to locate records in this exact file only. Inspect the typed entities and transfer results, map each face into its occurrence and retain the original reference chain. Verify datum order, modifiers and values against independently reviewed [NIST definitions and files](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0). The [XDE reader](https://occt3d.com/dev/doc/refman/html/class_s_t_e_p_c_a_f_control___reader.html) and [DimTolTool](https://occt3d.com/dev/doc/refman/html/class_x_c_a_f_doc___dim_tol_tool.html) expose different associations. A tolerance-to-datum edge alone cannot identify a datum face. Edition 4 needs a separately sourced corpus.

## Where to change the implementation

### Preserve the job and review contracts

1. [CLI dispatch](../../cli/main.rs) selects a profile. [CAM](../../workers/cam/src/cli.rs) uses `cam/data` and `cam-verify/data` under `HIRAM_HOME`. [Orca](../../workers/orca/src/service.rs) uses `orca/data`. Each has its own lock, authority and key space. Keep the existing [v1 framing](../../workers/orca/spec/v1/README.md), job kind restrictions and exact bytes. A new kind can use the same framing on a different endpoint if the limits and envelope fit.
2. [Wire](../../crates/runtime/src/protocol.rs) bounds the header and reserves upload memory. [Service](../../crates/runtime/src/service.rs) dispatches to a single journal owner. [Journal](../../crates/runtime/src/journal.rs) admits by key and manifest hash, claims with a fresh token and rechecks that token on finish. A replayed key and identical manifest return the same job. Changed bytes conflict. Cancellation can close a key before admission. Preserve those rules through queue and storage changes.
3. Keep execution failure separate from a completed negative result. A failed/cancelled receipt has no artifacts. All three required `verify.v1` roles must match the immutable receipt. A completed unknown or failed required check blocks review. Archive verified bytes before ACK. Receipts survive output expiry, normally seven days after completion or one hour after first ACK.
4. In Core at `cfb296b`, follow `internal/cam/bindings.go` (admission vs recovery), `reconcile.go` (`AdmitVerify → commitAdmission → executeReconcileStep → collectTerminal → commitCheckpointTx → executeAckStep` across successive ticks), `vault.go`, `verdict.go` (`EvaluateVerification`) and `internal/release/cam_restore.go`. Core owns the current setup, policy, revision and review. It verifies every role and recomputes eligibility. `AdmitGenerate` remains a stub. A compute retry must never transfer a program, assign equipment, start a cycle or record an inspection.
5. Version the job kind separately from the transport, journal schema and report semantics. Pin changes create a new attempt under reviewed bindings. Drain or retire the old endpoint and keep authorized recovery. Never rewrite a previous receipt to introduce new semantics. Both a new Rust reader and the corresponding Core reader must reject missing, duplicated, substituted and oversized roles.

### Make upload space reusable without losing staged work

**First migration.** Under the exclusive journal lock add `staging_bytes` to [accounting](../../crates/runtime/src/schema.sql), an index on `job_inputs(hash)` and a way to distinguish previously consumed uploads from pending first submissions. For example, record `last_used` on successful admission. Backfill uncertain rows as pending. Preserve legacy `jobs.project` and manifest references. Version the schema explicitly, check it before allowing mutation and test old-writer refusal. `CREATE TABLE IF NOT EXISTS` cannot upgrade existing columns. Keep the initial recount needed before recovery deltas until a single reconciled path has a crash test.

**Writer transaction.** Validate bytes outside the transaction. In `Journal::put`, handle a hit without double charging. On a miss, compute the deficit, select eligible bytes in stable order, debit deletions, insert and credit the upload in the same `BEGIN IMMEDIATE`. Roll the entire change back on insufficient space or failed commit. Charge each distinct `(kind, hash)` once. Current live references contain only hashes, so conservatively protect all matching kinds until a tested migration can carry kind. Batch both upload GC and expired jobs. Today the batch limit only bounds the latter. Count bytes returned by each deletion and compare the total with a fresh recount after every injected rollback and reopen.

**Race to test.** A client may put the same bytes another job just consumed. A successful re-put must refresh protection even if a timestamp write would otherwise be coalesced. Protect pending and re-staged inputs through a defined handoff window. Prefer completed, unreferenced rows for pressure relief. If protection exhausts capacity, preserve v1 retryable `storage_pressure`. Immediate eviction of all unreferenced bytes can drop a file between `put` and `submit`. Today `missing_input` is nonretryable and Core holds it. For an upgraded client allow bounded restaging only after a fresh lookup returns `unknown_key` for a **never observed**, still-current request with unchanged authority and verified vault bytes. A previously observed key disappearing always blocks. Test an old client, two interleaved writers, same-hash reuse and a dropped reply. A future v2 lease can bind the whole upload set explicitly.

**Bound downstream resources.** Move CAM's `QuotaPolicy` into shared runtime code and parameterize per profile. Implement Orca reservation using its existing retained-byte recount. Reserve for unfinished outputs, history transitions, disk headroom, scratch and WAL independently. Protect cancellation, finish, ACK, expiry and old reads during pressure. Keep `history_exhausted` distinct from transient saturation. CAM has one worker, queue two and staging for only two worst-case sets. Either provision three input sets plus metadata or advertise the actual byte-dependent admission limit. Increasing worker count alone cannot create capacity.

### Measure SQLite and dispatch changes separately

- On local SQLite 3.54.0 with the shipped schema, `EXPLAIN QUERY PLAN SELECT key FROM jobs WHERE state='queued' ORDER BY rowid LIMIT 1` used `queue(state)`. Replacing it with the PRD's partial `WHERE state IN ('queued','running','cancelling')` produced **SCAN jobs**. A partial `WHERE state='queued'` restored the search. Check claim, count, recovery and retention independently on each supported version. SQLite documents [the predicate matching rules](https://www.sqlite.org/partialindex.html#queries_using_partial_indexes).
- [SQLite WAL](https://sqlite.org/wal.html) permits concurrent readers but still serializes writers. Start with one owner and short read snapshots. A long read can prevent checkpoint progress. Before testing a concurrent checkpointer, verify the linked library includes the [WAL-reset fix](https://sqlite.org/wal.html#the_wal_reset_bug) or a documented backport. Record actual settings per connection, checkpoint busy/log/copied counts, DB/WAL/SHM sizes, freelist and p95/p99. Keep FULL and the existing autocheckpoint until the new path survives restart and checkpoint starvation.
- A page size change requires leaving WAL. Moving an existing DB from no auto-vacuum to [incremental vacuum](https://www.sqlite.org/pragma.html#pragma_auto_vacuum) requires a rebuild. Test stopped copies with free-space preflight and restore. A 256-page maintenance call cannot guarantee an 85% file reduction. Measure reusable free pages and actual file shrink separately. The [cleanup benchmark](../../benchmarks/journal.py) measures one statement, not service throughput.
- Route call, completion, cancellation and maintenance wakeups to one supervisor with reserved completion capacity. Release a memory permit only after its bytes leave the final writer or are dropped, including disconnect and timeout. Today the guard travels with the waiting caller, and `Reply` owns the entire result. Reserve output **before** `A::fetch` using a verified bounded descriptor. Add per-peer admission and absolute write deadlines. Keep v1 EOF and single-exchange semantics. The [Go gateway](../../workers/orca/gateway/main.go) buffers uploads and downloads and has Orca-specific 4/32 MiB limits. Test streaming with exact length and digest checks before making it generic.
- `claim` selects one oldest row. A pin error blocks admission in `supervise`. Isolate incompatible rows by binding with visible reasons and recovery/cancel access. Avoid repeatedly loading their large inputs. Dispatch a later job only if its pins match the enrolled engine and the profile still has capacity. A broken installation remains a profile-wide stop.

### Split packaging, supervision and input trust

**Packaging experiment.** Compare the standalone CAM worker and unified binary on identical fixture bytes, builds and hardware, enrolling each independently. For a controlled FDM comparison build the *same CLI* twice, differing only in embedded image inclusion. [Orca build.rs](../../workers/orca/build.rs) auto-embeds a cached release image even with the environment variable unset. Use a deliberate build selection and isolated clean source/target directories. [Installation](../../workers/orca/src/tools/install.rs) already supports a reviewed local image and external CLI. Keep the offline bundle and installer behavior as compatibility controls. [CI](../../.github/workflows/check.yml) runs Linux and macOS checks. That does not establish signed Linux releases.

**Identity.** Measure cold startup, per-execution rechecks and copied bytes separately. A cached path, metadata tuple or read-only handle alone cannot prevent changes by another writer. Require an immutable installation and verify the executable actually launched, dependent libraries, Python and presets. Recheck or block when immutability is unavailable. A Linux [fs-verity digest](https://docs.kernel.org/filesystems/fsverity.html) covers a descriptor with a Merkle root. Store it separately from the current raw SHA-256 pin. Test replacements before launch and across restart.

**Distribution.** [Workspace licensing](../../Cargo.toml) remains AGPL-3.0-only even for `hiram-cam`. An embedded installer image, a linked library and a separately executed slicer are distinct packaging facts. Review provenance, notices, source offers and relinking with counsel per artifact before offering commercial terms. The [OCCT exception](../../workers/cam/native/OCCT_LGPL_EXCEPTION.txt) covers header material. Review [OCCT's static distribution guidance](https://occt3d.com/dev/doc/overview/html/) too. Upstream [CuraEngine declares AGPL](https://github.com/Ultimaker/CuraEngine/blob/main/conanfile.py), contradicting the proposed LGPL fallback. Pin and review the exact revision before evaluating an adapter.

**Process ownership.** Make `worker.lock` supervisor-only. A read-only shared sentinel inherited by the untrusted executable alone is insufficient. [Linux flock](https://man7.org/linux/man-pages/man2/flock.2.html) associates locks with the open file description, and duplicates can release them. Have a trusted monitor own the liveness fence and wait for confirmed tree exit before scratch deletion or claim recovery. Fence on uncertainty. On Linux test cgroup emptiness plus a stable child identity. Observe exit before reaping where supported, e.g. [waitid with WNOWAIT](https://man7.org/linux/man-pages/man2/waitpid.2.html). Never signal a recycled numeric group. On Darwin test a separate monitor with parent-pipe EOF and reaping. Retain the old recovery barrier until replacement tests pass. Include log-pipe EOF, cancellation, timeout, signal drain and parent loss. Exit notification alone does not prove descendant exit.

**Containment.** Isolate both ZIP paths before admitting broader inputs. Preserve name/type, expansion, member count, size, XML node and relationship bounds. Resize the host budget for concurrent workers. On Linux probe [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) delegation, `memory.max`, `memory.swap.max`, `memory.oom.group`, PID/CPU and aggregate scratch limits. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) signal and abstract-socket scoping require ABI 6. Test read-only pack, private filesystem and no networking on each actual target. A Darwin RSS watchdog is reactive. Keep unqualified hosts restricted to approved fixtures. Windows requires replacing Unix-only process, peer and file operations as well as packaging.

**Portable checks.** First extract a pure verifier library with byte inputs and explicit host-provided limits. The current runtime depends on Unix APIs, SQLite and platform hashing. A WASI build of the entire worker is not a first step. Audit imports, bound input, output, memory count, stack and host allocations. [Wasmtime limits](https://docs.wasmtime.dev/api/wasmtime/struct.StoreLimitsBuilder.html#method.memory_size) apply per linear memory. Use [fuel for reproducible interruption](https://docs.wasmtime.dev/examples-deterministic-wasm-execution.html), an independent wall watchdog for liveness, and treat traps as execution failures. A 16 MiB total target needs a streaming design or a narrower input envelope.

### Extend domain coverage in independently testable steps

| Proposed boundary | First inputs and outputs | Guard before promotion |
| --- | --- | --- |
| Revised `verify.v1` implementation | Preserve program, context, optional reference and the three roles. Revise the interpreter, simulator and rules tags when behavior changes. | Re-enroll pins. Preserve v1 vectors and limitations. Put any incompatible report, fourth role or geometry input in a new kind. |
| `analyze.v2` | Separate [native bridge](../../workers/cam/native/step.cpp) mode and [bounded Rust decoder](../../workers/cam/src/native.rs). Bind STEP digest, importer, policy and tolerances. Add occurrence graph, source links, feature candidates and diagnostics. | Test fixtures privately first. Keep v1's four hashes, roles, pin derivation and capability shape unchanged. |
| `verify.v2` | Supply actual model bytes or an immutable verified geometry reference plus analysis lineage, stock, fixtures, controller mode, setup, tools and posted bytes. Emit findings, coverage, motion and checkable witnesses. | A hash plus box dimensions cannot reconstruct a part. Require tool/holder, material, approach, travel and rapid coverage. Uncertainty crossing a limit blocks. |
| `verify-fdm.v1` | Separate endpoint with raw plate G-code, machine, firmware/dialect, resolved profile, filament and policy digests. Bind an optional slice receipt and reference geometry. Return checks, coverage and line/region evidence. | Verify member bytes against `gcodeSha256` and settings against `effectiveSettingsSha256` for Hiram-produced input. External bytes have external provenance. Never change `slice.v1` success into a verification verdict. |

**NC geometry.** In [verifier.rs](../../workers/cam/src/verifier.rs), preserve line, modal state, endpoints and continuous arcs before tessellation. Start with vertical cylindrical tool sections against axis-aligned boxes. For straight motion parameterized by `t ∈ [0,1]` split where the center crosses box slabs. On each span the squared XY distance to the rectangle is quadratic. Intersect radial and axial overlap intervals for contact. Treat positive Euclidean clearance, signed penetration, holder and stock as separate predicates. A per-axis expansion alone overstates contact at corners. Bound rounding with outward intervals and refine inconclusive spans. Preserve the work limit and return unknown on unresolved geometry. An operation-count estimate or a fixed epsilon does not certify the result.

For each machine coordinate of a transformed helix, evaluate endpoints and all stationary points of `a cos θ + b sin θ + c θ + d` within the signed sweep. Cardinal angles alone cover only particular frames and planar arcs. Handle full turns, crossing zero, both directions and the parser's current radius mismatch tolerance. Reject ambiguous centers or bound the discrepancy. Verify interior fixture clearance separately. Store source line, segment, parameter interval, target identity, closest points, signed distance bounds, tolerance and method. An independent checker must reproduce a violation. A failure witness cannot certify the absence of collisions elsewhere. Require an explicit rapid model. Unsupported dog-leg rapids, tool compensation and cycles must block until differentiated against [controller semantics](https://linuxcnc.org/docs/stable/html/gcode/g-code.html) and actual traces.

**STEP.** Follow `CORPUS → XDE → BORES → FEATURES → ANALYZER` in the [existing package list](../cam/work-packages.csv). Preserve instancing, unit scale, transform order, per-occurrence face IDs, bounds and validity errors. Limit graph depth, multiplicity, entity counts, vertices and private stream length. Keep healing opt-in with before/after identity. On FTC 09, 69 half turns among 88 cylindrical faces are test inputs for clustering. Require material side, coaxial adjacency, trimmed loops and end conditions before labeling a bore. Report ambiguity and negative controls. Keep the 0.08 mm preview separate from any machining surface. A finer meshing parameter is not evidence of a certified deviation bound.

**FDM.** Begin with one reviewed metric, single-tool dialect. Implement modal XYZ, independent extrusion modes, feed, resets, retract debt, actual Z movement and command order. Pin the meaning of each command per firmware. [Marlin feed](https://marlinfw.org/docs/gcode/G000-G001.html) is modal, [M104](https://marlinfw.org/docs/gcode/M104.html) sets a target without waiting, and [Klipper's M82](https://www.klipper3d.org/G-Codes.html) interacts with relative positioning. Check positive commanded deposition volume from net filament length times filament area. Compare it over bounded time intervals with the pinned volumetric limit. A [pressure advance model](https://www.klipper3d.org/Kinematics.html#pressure-advance) needs separate calibration. Report missing thermal or speed evidence as unknown. Never infer measured nozzle state from a comment or setpoint. A spatial excess test needs an independent expected region. Sum positive and negative deviations separately so neighboring errors cannot cancel. Qualify generated startup macros, multiple printers, binary G-code, overhangs and swept-bead checks in later fixtures.

### When to change storage, transport and accelerators

**Blob store.** Instrument byte distributions before choosing an inline threshold. A 2 GiB single BLOB exceeds [SQLite's length limit](https://www.sqlite.org/limits.html) and the current Rust adapter binds a signed 32-bit length. Stream large inputs to private, same-filesystem temporary objects. Verify size and digest, publish without replacement, sync the file and parent directory, then commit the reference and job transition. Validate an existing object before deduplication. Crash before the metadata commit may leave a reclaimable orphan. A reference to missing or damaged bytes must quarantine the affected work. Protect active reads, legacy DB rows, pending inputs, unexpired evidence, backups and sealed epochs from collection. Test restart at each boundary. Reflink when supported and measure the bounded copy fallback separately.

**Transport.** Keep stdio v1. Use a distinct negotiated socket for v2. Specify request IDs, byte credit, chunk offsets and resume validation, cancellation, ordered revisions, bounded watcher queues and reconnect by lookup. [SCM_RIGHTS](https://man7.org/linux/man-pages/man7/unix.7.html) sends an open file description. Check peer, type, length, [seals](https://man7.org/linux/man-pages/man2/F_ADD_SEALS.2const.html), digest and lifetime. Reject mutable aliases or copy into owned storage. Separate warmed descriptor handoff from cold transfer plus hashing and durable publication. For group commit, send success only after COMMIT. Preserve per-key ordering and retry by original key on an uncertain reply. Route old keys before admitting new ones during epoch changes. A registry must preserve separate quotas and failure domains.

**Portable evidence.** Re-fetching the same receipt must return identical bytes. Two jobs can legitimately differ in authority, key, job ID, execution, timestamp, worker pins and manifest. Reports also embed pins. Define a versioned, separately hashed result for cross-build comparison with fixed units, input digests, policy, ordered findings, coverage and witnesses. Keep full raw evidence, runtime identity and telemetry alongside it. Freeze float encoding, invalid-number handling, order and tie-breaks. Compare raw artifacts where identical bytes are promised, including geometry. A semantic comparison cannot pass a literal receipt equality gate without an approved PRD change.

**GPU.** Establish a CPU reference and an explicit error budget for geometry, grid, transforms, interpolation, quantization and arithmetic. A 10 nm integer unit gives range, not 10 nm accuracy. A single min/max pair also loses disjoint intervals in one ray. Test holes, thin walls and stock removal order. The [WGSL specification](https://www.w3.org/TR/WGSL/#floating-point-accuracy) gives error bounds for trigonometry over specified domains. They are not measured machine error. [Tight Inclusion](https://github.com/Continuous-Collision-Detection/Tight-Inclusion) addresses vertex-face and edge-edge queries. A rotating tool, curve or B-Rep needs a justified reduction.

Rechecking only GPU positives cannot discover a missed interval. Start in shadow with a complete CPU comparison. Before trusting a negative region, require an independently verified exclusion bound covering that region. Route all uncovered work to CPU or unknown, including overflow, timeouts, lost devices and incomplete stock. Test a deliberately omitted candidate. Measure batch time, resident memory, watchdog failures and fallback counts per actual backend. Keep portable CPU results usable with the accelerator absent.

## Baseline checks and limits

The frozen Rust workspace passed 62 tests with one opt-in live test ignored in the standard run. Go gateway tests, saved benchmark checks, the four-model live CAM replay and the original 50-package graph with Core paths passed. Native socket checks required a host that allows local socket creation. To repeat the cross-repository checks use an isolated Core checkout at the revision above, with its toolchain installed.

```sh
cargo test --workspace --frozen
go -C workers/orca/gateway test -count=1 ./...
make check-reports
python3 -B benchmarks/test_cam.py
shasum -a 256 -c spec/v1/SHA256SUMS workers/cam/spec/v1/verify/SHA256SUMS

# Set CORE to the isolated Faenor checkout. Start in Hiram.
python3 -B docs/cam/check_plan.py --core "$CORE" --target REVIEW
(cd "$CORE" && task generate)
FAENOR_TEST_HIRAM_CAM_BINARY="$PWD/target/release/hiram-cam" \
FAENOR_TEST_HIRAM_CAM_FIXTURES="$PWD/workers/cam/examples/fixtures" \
go -C "$CORE" test -tags=integration -count=1 -timeout=3m -v \
  -run '^(TestHiramCAMAnalyzer|TestHiramCAMVerifyRecoveryGate|TestCAMAPIAndRBACParity|TestCAMReviewGateWithHiramVerifier)$' \
  ./internal/cam ./internal/app
```

All four named Core tests ran and passed. The review test preserved the control after restart and blocked seven seeded defects, supersession, unpinned drift and missing limits. A skip or a package with no matching tests is insufficient. This is evidence for the held box workflow. None of the PRD's G1–G13 release gates is certified by this run.

### Live Orca recovery failed

The opt-in [live_restart](../../workers/orca/tests/live.rs) test deliberately stops its own worker during a slice and then attempts recovery. I extracted the checked 2.5.3 DMG into a disposable home using the unified binary and `orca install --engine-only --from-file`. Signature checking failed inside the restricted sandbox. The host run with normal signature checks reached the restart scenario.

- The direct slicer survived the test worker's death. At 146 seconds elapsed its parent PID was 1. A file listing showed a writable descriptor for the disposable `data/worker.lock`.
- The test exhausted its 330 s lock-reacquisition deadline and failed at `live.rs:70` with `spool_locked` after 336.68 s total. After cleanup the lock was available. Read-only inspection showed `running`, execution 1 and no receipt. The test never reached its second execution.
- This observation establishes a blocked restart on this host and fixture. It does not identify an internal slicer deadlock or show that the lock was maliciously released. Simply closing the inherited descriptor would remove the old protection against concurrent recovery. Require the new monitor to prove quiescence first.

Reproduce only on a disposable host with a verified local installation and process cleanup supervision. Use `HIRAM_HOME=/absolute/test-home cargo test --frozen -p hiram-orca --test live -- --ignored --exact live_restart`. Capture the process tree, lock holders, journal state, elapsed time and any surviving children before cleanup. The release test must recover automatically, without manual process cleanup.

## API and ABI integration

See the [product definition and feature sequence](../forward-deployed/api.md), [OpenAPI 3.2 emission experiment](../forward-deployed/api.md#emission-experiment) and [formal verification work](../../spec/models/README.md). These extend the original 3.1 proposal while retaining the PRD's compatibility target.

The updated PRD adds FR-API-1 through FR-API-5, G13 and D6. The [Zoo API reference](https://zoo.dev/docs/developer-tools/api) confirms schema discovery at `GET /`, file operations including `/file/conversion`, asynchronous lookup by ID and a modeling WebSocket. Use the public shape as a design reference. Hiram's proposed `/v1/file/convert`, enrollment, local authorities and review model are different contracts. Do not depend on inferred server internals, automatic size cutoffs or a hosted service.

### Smallest useful client

A caller uploads approved FTC 09 once, asks for volume, loses the HTTP response, reconnects by key and obtains the original `metrics` plus its receipt. The existing `analyze.v1` role already includes `volumeMm3` and `areaMm2`. Run the same scenario on the native socket, proposed REST service and generated clients. Verify identical bytes **by fetching the same recorded job**. Use explicit independent submissions to test recomputation separately.

The local standalone `hiram-cam demo` produced a 285-byte `metrics.json` for FTC 09 with SHA-256 `9b8b96fb91c31e3bcd9869ef815026e742f1a18bedf8fa5af6807b9eb85eedc7`. The inch-source model yielded **136445.10482466174 mm³** and **96614.23380062782 mm²**, matching the [fixture oracle](../../workers/cam/tests/fixtures/oracle.json). Use this as a build-specific projection test. The demo does not exercise HTTP or journal replay.

The separate [live journal replay](../../spec/models/replay.py) reproduced that digest over stdio. It deliberately discarded submit and ACK results, reopened the journal and verified the same receipt and four role payloads. The [routing model](../../spec/models/operation.py) also shows why changing from volume to area on the same key must conflict even when the worker sees the same manifest.

| Proposed surface | Existing implementation to reuse | Missing work and failure rule |
| --- | --- | --- |
| `GET /openapi.json` and `GET /`, `hiram api` | [Shared protocol](../../crates/runtime/src/protocol.rs), [slice types](../../workers/orca/src/protocol.rs), [CAM types](../../workers/cam/src/lib.rs) | Extract serializable types and validators into a proposed `crates/wire` without a runtime dependency cycle. Keep sockets, SQLite, OS credentials and OCCT out. Re-export existing Rust paths. Pin an offline generator, vendor dependencies and check generated diffs. Advertise implemented capabilities per endpoint separately from known schemas. |
| `POST /v1/file/{analyze,volume,surface-area}` and `hiram file` | [Native metrics and face map](../../workers/cam/src/native.rs) | Return a projection with units, source and role hash. Preserve full evidence. Both adapter and native child enforce the STEP allowlist. No unapproved input, implicit geometry repair or unit guessing. |
| `/mass`, `/center-of-mass` and `/convert` under the same prefix | `GProp_GProps` in [step.cpp](../../workers/cam/native/step.cpp) and the existing GLB preview | Mass needs a pinned density, units and material/occurrence policy. Center of mass needs an exported first moment or centroid with a declared frame and weighting. Neither is a current role field. A preview download only covers the exact existing GLB. Give new computations versioned inputs and receipts. Unsupported formats and ambiguous material remain unavailable. |
| `POST /v1/cam/verify` and `POST /v1/fdm/{slice,verify}` | [Client framing](../../crates/runtime/src/client.rs) and the profile-specific manifests | Map each operation to one configured endpoint. Keep v1 manifest bytes exact and distinguish terminal state from verdict. The FDM verification route depends on PLATE. Do not expose generation by virtue of the `cam.v1` type existing. |
| `GET /v1/async/operations/{key}`, receipt and artifact reads | `lookup`, `get` and `ack` | Scope lookup by authorized principal and immutable endpoint binding. Return revision and job identity. Receipt hash is absent while queued. A download or a closed stream cannot assert that the caller archived an artifact. |

**Recommended first implementation.** Keep the current [Go POST /v1 adapter](../../workers/orca/gateway/main.go) during migration. It uses a bearer token, `Orca-Control` and one socket. Its [Go conformance tests](../../workers/orca/gateway/contracts_test.go) are an independent reader, not the gateway's deployed CAM implementation. Put a new typed gateway behind an opt-in listener with a configured profile registry. Route CLI, generated SDKs and MCP through one client interface. Use the local socket peer check within the trusted account. For remote use, authenticate transport and principal, authorize every profile and artifact, and limit bytes and requests per principal. A license or a job key alone cannot confer access.

**Lost-response contract for the proposed API.**

1. Require `Idempotency-Key` on creation. Persist or deterministically recover a mapping from principal and external key to the original profile, authority, worker key, operation and request identity. Bind output options, input descriptors, client-supplied pins and exact generated manifest bytes before submitting. Do not derive a fresh manifest from the latest installation on retry. A caller's key alone is ambiguous across journals. Keep this routing record separate from the authoritative worker state.
2. Resolve the original worker first. Same binding and digest return the existing job. A different operation, options or input under that key returns conflict. On unobserved absence only, upload bounded bodies, put the manifest and submit with the frozen key. Respond with `202` and an operation location for pending work. A conflicting race must converge on a single binding. If submission is uncertain, look up the same job. A previously seen key disappearing is an integrity hold.
3. Return terminal state and receipt handle, then verify the exact receipt and role bytes. Define an explicit archival ACK owner. For a Core-managed request, Core retains that responsibility. Test disconnects before and after submission, during artifact transfer and after ACK. A new attempt must be explicit. The guarantee is one logical job, with possible re-execution on owner loss.

**G13 beyond schemas.** [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.1.html) describes the HTTP surface. Keep [literal Rust vectors](../../spec/tests/contracts.rs), independent Go rejection tests, frame EOF, duplicate-key rejection, aggregate-size accounting, pin checks and monotone replay tests. Generated models cannot recover discarded duplicate JSON keys or original whitespace. Generate Rust, Python, Go and TypeScript clients from a versioned schema, with a shared set of operation semantics for local transports. An unchanged generated tree is necessary but insufficient.

- Start `hiram mcp serve` with [MCP stdio](https://modelcontextprotocol.io/specification/latest/basic/transports) in its own process. Translate JSON-RPC to worker frames. Never mix diagnostics or worker binary data into MCP stdout. Expose only enrolled `analyze_step`, `verify_nc`, `slice_3mf`, `verify_fdm` and authorized `inspect_receipt` operations. Use scoped file handles, never caller-chosen executable or spool paths. Disconnecting an observer does not withdraw durable work.
- A C99 header and static/shared client shim should expose version negotiation, opaque handles, explicit lengths, ownership/free rules, deadlines and typed errors. Keep parsers and engines in workers. Test host survival on simulated worker death, safe retry and ABI layout. The [WIT interface](https://component-model.bytecodealliance.org/design/wit.html) can model jobs and streams as resources. Declare what the host supplies. A capability-bearing client component is separate from a computation kernel with no filesystem access.
- Add `/v2/ws/session` after the watch protocol exists. Specify a bounded authentication step before accepting commands, browser origin policy, JSON and negotiated binary framing, byte credit, revision gap recovery and cancellation ownership. For [Arrow Flight](https://arrow.apache.org/docs/format/Flight.html) bind short-lived read tickets to principal, receipt, role and schema. Compare a canonical reconstruction with its source. Derived arrays require their own identity if serialization changes. A streamed mesh alone cannot stand in for a verified B-Rep.
