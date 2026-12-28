# Durable CAM and CNC programming with Hiram and Faenor Core

Research note · 27 December 2026 · Hiram `d22a820` · Faenor Core `c4f19a8` · DBOS Go 1.10.0

[Delivery targets](../cam/README.md) · [Technical task list](../cam/work-packages.csv) · [Implementation plan](../cam/implementation.md)

For the native worker at `dc2c59f`, see the [forward-deployed integration findings](forward-deployed.md) and [delivery tasks](../forward-deployed/README.md). This earlier baseline predates the native verifier and Core review migration.

**Build the first workflow around a programmer revising an existing NC program for one held 3-axis setup.** Give the programmer a durable record of the part, setup, tools, program, checks and review. Accept files from the shop’s existing CAM system first. Add a pinned CamCraft worker as a second producer once both paths can use the same independent checks.

Keep the current local stack. Core owns revisions, dependencies, decisions and the long-term archive. Hiram owns bounded computations and their receipts. A controller remains outside both retry loops. The first pilot ends with a reviewed package and the CNC order still on hold.

**Start with two fixes.** Hiram eventually refuses fresh work even after every artifact expires. Core can reject a good local copy after a missed acknowledgment. Both surfaced in disposable tests. The existing DBOS and SQLite stack already supports atomic dispatch.

[Recovery findings](#findings-that-change-the-implementation-order) · [Data model](#a-durable-setup-and-program-model) · [Worker changes](#hiram-extensions-in-order) · [Kernel options](#geometry-and-programming-kernels) · [Delivery sequence](#qualification-and-delivery-sequence)

## What works now

| Component | What the code does | Implication |
| --- | --- | --- |
| [Rust runtime](../../crates/runtime/src/journal.rs) and [SQLite](../../crates/runtime/src/sqlite.rs) | One writer, WAL with FULL sync, an authority per journal, exact manifest bytes, permanent key binding, claim tokens, cancellation and atomic publication of outputs and receipt. A lost running owner gets one requeue. Another loss ends in `owner_lost`. | Retry a bounded computation. Persist a completed setup before starting its dependent setup. Scratch directories disappear on recovery. |
| [CAM service](../../workers/cam/src/cli.rs) and [OCCT adapter](../../workers/cam/tests/oracle/occt.py) | Only `analyze.v1` on [four public STEP files](../../workers/cam/examples/README.md). Measures located solids in mm, emits surface adjacency, a preview and a face map. One active job, two waiting, 60 s deadline. | No customer intake, drawing interpretation, recognized machining features, machine-time estimate, NC or simulation. The preview mesh uses metres and a different axis convention. |
| [Wire contract](../../spec/v1/README.md) and [CAM types](../../workers/cam/src/lib.rs) | Proposed `cam.v1` carries STEP, plan, one operation, an analysis receipt digest and six pins. Success has exactly `program`, `setup`, `simulation`. The examples are synthetic. | No executable path for the proposed kind. Digest syntax alone cannot prove that analysis, part and setup belong together. |
| Core `internal/cam/{probe,workflow,evidence,contract}.go` | Opt-in FTC 09 diagnostic via `internal/workeripc`. Pins the authority and peer, looks up before submitting, checks revisions, verifies four artifacts, syncs files, renames the directory and ACKs. | Reuse this protocol. The diagnostic derives its manifest from current config, checks enrollment on replay and finds state through a bounded chain of DBOS ticks. Production needs an immutable request record. |
| Core `internal/db/{operations.go,schema.sql}` and `internal/natskv` | Ordered setups on a held CNC job, exact process and online machine checks, manual estimates, audit and `mfg.cnc.plan_selected` in one transaction. SQL guards prevent assignment and release. KV projects review status and count. | Preserve the hold. `setup_ref` is an identifier. It cannot describe workholding or establish fit. A conflicting route currently fails. Keep program iterations separate from route edits. |

The existing [benchmark](../../benchmarks/README.md) measured 32.96 analyses/minute for 48 jobs on one M3 Pro. Its restart check retrieves already completed results. Budget planning, posting and simulation separately using representative jobs.

## Findings that change the implementation order

### 1. A healthy worker can run out of admissions permanently

In a fresh, disposable journal I submitted 6,143 pre-admission cancellations under distinct keys, ran and acknowledged one FTC 09 analysis, then advanced only that job’s expiry with the worker stopped. On restart the worker had **zero artifact rows**, reported `ready: true`, returned the old receipt and rejected a fresh submission with retryable `storage_pressure`. The 6,144 receipts occupied 2,088,438 bytes in this mix.

[Analysis::reserve](../../workers/cam/src/cli.rs) charges 64 KiB for **every** historical key and 128 MiB per unfinished analysis, including the proposed job. With no outputs or pending work, the next reservation is

```text
(existing keys + 1) × 64 KiB + 128 MiB ≤ 512 MiB
```

6,144 is the best-case total for ordinary admissions. Retained artifacts and concurrency lower it. [Collection](../../crates/runtime/src/journal.rs) deletes artifacts and keeps the keys. Waiting cannot recover that portion of the budget.

**Fix first.** Separate active output reservations, retained payloads and permanent history. Reserve a conservative amount for each unfinished receipt, then charge actual persisted receipt, snapshot and event sizes at commit. Maintain counters transactionally and reconcile on migration. Give history a separate budget with headroom for terminal transitions, cancellation and the WAL. Report exhausted history distinctly from temporary pressure. Drain expired rows in bounded batches and reschedule promptly while a backlog remains. Today collection processes at most 64 jobs per call, ordinarily once per minute after startup. Plan controlled rotation with the prior authority available for readback. Never purge identity records to make an old key executable again. Test beyond 6,144 keys, including mass expiry and disk-full rollback.

### 2. A verified archive can become unusable after a lost ACK

The [worker protocol](../../workers/orca/spec/v1/README.md) retains receipts. Output collection is due seven days after completion or one hour after first ACK. Inputs and manifests can [age out](../../crates/runtime/src/collect.sql) one hour after staging once no pending job protects them. Preserve the originals at admission.

Core’s `workeripc.Snapshot.ValidState` accepts expired results. `cam.VerifySuccess` rejects them, including when `verifyArchive` is checking an existing local copy. With both unchanged success vectors, varying only availability, I reproduced acceptance for retained and acknowledged and an integrity error for expired. This test exercised the verifier directly. It did not simulate a seven-day outage.

**Split receipt identity from remote availability.** Validate the frozen manifest, snapshot binding, pins, receipt bytes and every local role regardless of remote expiry. Require remote availability only to fetch a missing role. Missing or corrupt local evidence after expiry blocks promotion. Recover from verified backup or open an explicit new request. Record `ack_pending` in Core before sending ACK. Expiry can close collection with a verified archive, without claiming the worker received ACK.

### 3. Core can commit intent and dispatch together today

Core shares its single SQLite writer with DBOS. I tested [transactional enqueue](https://docs.dbos.dev/golang/reference/methods#withenqueuetransaction) in a disposable site. Rollback left zero request rows and zero pending workflows. Commit left one of each. A new workflow name then blocked restart under `internal/workflows/compatibility.go`. With a test-only Go overlay adding that name, a delayed workflow survived close and reopen of a managed site and wrote one outbox row through [RunAsTransaction](https://docs.dbos.dev/golang/tutorials/transaction-tutorial).

Two deployment details matter. Register workflow names and queues before launch, and add the names to replay preflight while keeping the probe compatible. Core is on **schema 7**. Version 5 introduced the CNC guards. A separate test with an unregistered table failed managed reopen. Use Core’s reviewed migration ledger in `internal/db/{migrate,reconcile}.go` for any application tables.

## A durable setup and program model

Use one Core operation number for one setup and one releasable NC file in the first pilot. Within a setup, store an ordered list of machining steps such as facing, drilling and pocketing. This keeps stock, tool changes and modal state continuous across steps. [STEP-NC AP238](https://www.steptools.com/stds/stepnc/) offers useful workingstep vocabulary if interchange becomes important.

| Proposed record | Minimum information and invariant |
| --- | --- |
| Part revision | Immutable STEP and drawing descriptors, material specification, units, classification, revision and supersession. Bind picks to analysis receipt, solid occurrence and local face IDs. Reconfirm ambiguous changes. |
| Setup revision | Job and operation, part revision, process, ordered steps, stock geometry and orientation, work coordinate system (WCS), explicit model-to-setup and setup-to-machine transforms, fixture and keep-outs, tool assemblies and stick-out, clearance policy, machine profile and predecessor stock. Freeze the exact plan bytes. |
| Request and binding | Stage, input descriptors, plan digest, explicit attempt, worker endpoint, peer UID, authority, pins, opaque key, raw manifest, last accepted job ID, revision and execution, desired state, next check and deadline. Enforce uniqueness on authority and key, and on the logical request and attempt. |
| Evidence and program revision | Source (external or generated), original NC bytes, setup sheet, project or exchange file if available, actual post options, tool list, receipt, reports, stock output and check coverage. Store role, digest, size, producer and parent references. Mark unavailable provenance explicitly. |
| Decision and later release | Append reviewer, reason, scope and time against an exact evidence set. Keep engineering review separate from any future production release, transfer, run, lot and first-article inspection (FAI). A new physical run needs a new decision on current conditions. |

**Example.** Op 10 machines the top of a plate. Op 20 flips the remaining stock onto a second fixture. Op 20 takes Op 10’s reviewed remaining stock plus a repositioning transform. If the first setup changes, hold its dependent second setup until that stock and registration are confirmed. A simulated stock artifact is a prediction. Record actual deviations and disposition before relying on it for subsequent work.

| What changed | Reuse | Reopen |
| --- | --- | --- |
| Drawing tolerance only | Unchanged geometric measurements | Intent, feature bindings affected by the change, applicable paths, checks, inspection and review |
| Post or controller profile | Geometry and compatible cutter locations if archived and independently identified | Post, NC readback, applicable simulation and review. Recompute the whole setup if there is no reusable intermediate. |
| Fixture, WCS, tool assembly or predecessor stock | Unaffected analysis | Setup planning, clearances, motion, posting, simulation and dependent setups |
| Hand edit to posted NC | Original revision and history | New external revision, byte-level review, readback, simulation and approval. Never retain generated provenance for edited bytes. |
| Repeat order | Matching verified files and process evidence | Current machine and setup eligibility, lot, quantity, operator and applicable FAI |

### How Core should drive it

```mermaid
flowchart TD
    A["Core · part and setup revision"] --> B["Import external NC and setup sheet"]
    A --> C["Hiram · optional generation"]
    B --> D["Core · immutable program revision"]
    C --> D
    D --> E["Separate checker · interpret exact NC against setup"]
    E --> F{"Evidence complete and in scope?"}
    F -->|No| G["Hold with findings"]
    F -->|Yes| H["Programmer review"]
    H -->|Changes requested| G
    G -->|New revision| A
    H -->|Accepted| I["Reviewed package · job remains on hold"]
```

1. **Admit.** Verify enrollment, authorization, classification, revision and capability. Freeze and sync the source files. In one short service transaction insert the request, binding, audit and outbox rows and call `dbos.Enqueue` with `WithEnqueueTransaction(tx)` and a deterministic `WithEnqueueWorkflowID`. Return the existing request for identical retries. Roll back a failed enqueue. This API operates outside workflows on the system database.
2. **Reconcile.** A DBOS [step can run again](https://docs.dbos.dev/golang/tutorials/step-tutorial). Use the recorded authority and key for lookup first. Only upload and submit if the key was never observed, the request is still wanted and admission still passes. Hold on a missing previously observed job, conflicting manifest, changed authority, regressed revision or unexpected receipt. Reconnect after uncertainty using the original binding.
3. **Collect.** Stream to a private staging directory, validate the exact bytes, sync files and directory, publish by rename and sync the parent. Reverify an existing directory after a crash. Archive failed and cancelled receipts with zero artifacts too. Use a DBOS datasource on the shared handle to commit verified metadata, current revision check, audit, outbox and ACK intent. Perform worker I/O outside the transaction.
4. **Recover.** Retry ACK independently. On withdrawal or supersession, persist the decision and cancel using the original key and digest, even before a submit reply. Record any late success as superseded. Stop new admission after retirement. Allow authorized reconciliation of outstanding bindings under an explicit recovery policy. If access is revoked, quarantine for an authorized operator.
5. **Wait for people.** End the compute task at review. A programmer’s accept, request-changes or reject action checks the expected revision and atomically enqueues the next stage. Short delayed workflows can reconcile pending jobs. Use a due-request scan to recover missed schedules, with bounded backoff, a visible stalled state and manual resume. A review can outlive both the worker TTL and a software upgrade.

Keep payloads out of DBOS history, worker labels, logs and floor messages. Use Core’s transactional outbox for notifications and re-read SQLite when projecting review state. [JetStream can redeliver](https://docs.nats.io/concepts/jetstream). Deduplicate by event ID and guard the current revision. Keep KV rebuildable. A stopped-site tree snapshot can cover Core’s private files. WAL replication alone does not include them or Hiram’s separate journal. Restore and rehash all three before resuming.

### Hiram extensions in order

- **Keep the diagnostic stable.** The shared [Adapter](../../crates/runtime/src/journal.rs) declares one static wire and pin type. [The supervisor](../../crates/runtime/src/service.rs) uses a single readiness gate. A pin mismatch on the oldest queued item can block the queue. Start programming and independent checking as separate supervised profiles with their own journals, authorities, limits and sockets. Keep the same executable if practical. Core currently has one CAM endpoint and validates a strict analysis capability set. Introduce explicit endpoint profiles and paired Rust/Go vectors before changing advertisements.
- **Use the current messages where they fit.** For a generated setup, define a bounded, versioned plan blob and structured setup and simulation reports inside the existing three `cam.v1` roles. Bind the reports to the actual NC digest and input plan. Core must resolve the analysis receipt to a verified archive and compare STEP, part, occurrence and pins. A separate worker cannot resolve a digest on its own. Supply the required evidence in the plan or add a versioned input contract. Reject arbitrary paths, scripts and undeclared dependencies.
- **Add a separate verification kind.** A proposed `verify.v1` takes exact NC, setup context and optional reference motion, and returns findings, coverage and a motion summary. Declare its own interpreter, ruleset, simulation and machine pins. External NC gets a Core import record. Never fabricate the six generation pins or a `cam.v1` receipt. Validate the exact role set again in the runtime before terminal publication. Today the generic journal checks sizes while the adapter and readers enforce the roles. Add a richer programming kind when reusable cutter locations, in-process stock or large fixture models need separate roles. Keep v1 byte vectors stable and update strict readers before deployment.
- **Bound expensive work.** Keep the worker’s small transactional blobs initially. A 128 MiB aggregate output limit coexists with a [64 MiB per-file child limit](../../crates/runtime/src/platform.rs), an in-memory [frame reader](../../crates/runtime/src/protocol.rs) and 64 MiB total inputs. Two full input budgets cannot stage three distinct maximum-sized jobs. Measure peak memory, disk, WAL, latency and collection lag. Add byte-based admission before allocation and explicit scratch, CPU, memory and wall-time budgets per profile. Use isolated, offline processes with read-only packs and no controller credentials. Treat the native parser as a separate security boundary. Enforce resource and filesystem restrictions at the operating system level.
- **Split only measured bottlenecks.** If interrupted programming is costly, checkpoint at validated artifacts such as cutter locations → post → verification. Store large evidence in private content-addressed files only when measurements justify it. Sync and publish immutable bytes before inserting references, reconcile orphan files and retain every referenced object. [SQLite WAL](https://www.sqlite.org/wal.html) has one writer. Keep computation and file copying out of its transactions.

## Geometry and programming kernels

### Extend the installed OCCT pack first

I ran two exploratory imports with the pinned OCP 8.0.1.2.0 bindings on the four STEP fixtures. One measured the trimmed cylinder parameter spans using `BRepAdaptor_Surface`. The other loaded an XDE document with [STEPCAFControl_Reader](https://dev.opencascade.org/doc/refman/html/class_s_t_e_p_c_a_f_control___reader.html) and GD&T mode enabled, then queried [XCAFDoc_DimTolTool](https://dev.opencascade.org/doc/refman/html/class_x_c_a_f_doc___dim_tol_tool.html).

| Fixture | Cylinder faces | Full / half / other U spans | Dimension / geometric tolerance / datum labels |
| --- | ---: | ---: | ---: |
| CTC 02 | 318 | 0 / 188 / 130 | 0 / 0 / 0 |
| CTC 03 AP242 | 58 | 0 / 34 / 24 | 18 / 12 / 26 |
| FTC 07 | 106 | 27 / 0 / 79 | 0 / 0 / 0 |
| FTC 09 | 88 | 0 / 69 / 19 | 0 / 0 / 0 |

**Hole candidates.** A full-turn test would select zero cylinder faces on FTC 09. Counting all 88 as holes would ignore splits, blends and bosses. Extend the existing adjacency graph with axes, trimmed bounds, loops, dihedral sense and occurrence transforms. Group adjacent coaxial patches within explicit tolerances. Check material side, end conditions, shoulders, obstructions and approach from the selected setup. Return candidate faces, dimensions, reasons and unresolved conditions. Test against labeled through, blind, stepped, intersecting and open bores plus negative controls. Keep threads and fit requirements subject to explicit evidence.

**Product and manufacturing information (PMI).** On CTC 03, `GetRefShapeLabel_s` returned shape references for all 18 dimension and 12 geometric tolerance labels and none of the 26 datum labels. A label can reference several shapes. This probe establishes discoverability only. Follow the datum-specific associations, distinguish semantic data from graphical annotations and compare values, units, modifiers and references with [NIST test definitions](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0). Preserve unknowns and show conflicts to the programmer.

**Revision identity.** Keep occurrence, transform, local face and receipt together. [OCAF naming](https://dev.opencascade.org/doc/overview/html/occt_user_guides__ocaf.html) relies on topology evolution from modeling operations. Independent STEP exports need fresh correspondence checks. Suggest matches using geometric and adjacency signatures, then require review of splits, merges, symmetric ambiguity and missing references. Never transfer a selection by triangle index.

### Which programming engine to use

| Strategy | Decision | Reason |
| --- | --- | --- |
| Bring existing CAM | **First delivery** | Archive the exact NC, setup sheet, tool list, source revision, post identity if known and programmer notes. A later [Fusion NC Program exporter](https://help.autodesk.com/cloudhelp/ENU/Fusion-360-API/files/PostToolpaths_Sample_Sample.htm) can automate handoff from an active document. Keep the file route available. |
| CamCraft headless | **First generation experiment** | Rust implementation with separate motion, post, simulation and G-code crates. Upstream calls it [experimental](https://github.com/NeoTech/Camcraft). Pin one reviewed build, machine, planner, tool library and post. Run in shadow and compare with programmer references. |
| Custom path generation | **Only for a specific missing strategy** | [OpenCAMLib](https://github.com/aewallin/opencamlib) provides drop-cutter and waterline algorithms. [OCCT3D CAM Library](https://www.occt3d.com/components/cam-library/) offers contour and pocket primitives. Both leave integration, setup semantics, posting and qualification work. Check packaging and terms separately. |
| Advanced recognition | **Evaluate against labeled parts** | [Analysis Situs](https://www.analysissitus.org/features/features_recognize-cnc-milling-features.html) separates open geometry tools from its commercial CNC recognition SDK. Compare missed features, false positives and reviewer time with the OCCT approach before adding a dependency. |
| Independent verification | **Required for a production path** | Start with a tightly scoped offline dialect. For complex controller behavior, evaluate an existing shop verifier such as [Vericut](https://vericut.com/products/vericut-verification) on the actual machine model and posted file. Require demonstrated coverage. |

### CamCraft integration details

Source review at [81bfeb0](https://github.com/NeoTech/Camcraft/tree/81bfeb042377d9e5a3306d5f6107bfd2876c8793). I did not build or run CamCraft.

1. **Check importer agreement.** CamCraft’s [kernel](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/kernel/src/lib.rs) uses Solidcore for STEP. Ask both imports for unit scale, occurrence transforms, bounds, volume and selected geometry. Compare machining mesh deviation against a declared tolerance. Hold on disagreement. Never transplant OCCT face numbers or use the display GLB as stock.
2. **Start with one prepared project.** [The CLI](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/app/src/cli.rs) processes a project. STEP alone omits machining choices. Use a reviewed adapter to turn a typed setup into a project, validating the actual operation order. For the first experiment use a fixed project and compare its inputs against the plan. Package executable posts as reviewed dependencies.
3. **Inspect actual findings.** [The process implementation](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/app/src/cli_run.rs) can write a post before returning the final verification report. Its explicit false-result exit check is conditional on no post being requested. Parse the report, refusals and post findings, and quarantine output until checks finish. [Machine checks](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/app/src/machine/mod.rs) omit unstated limits. Missing required coverage blocks approval.
4. **Distinguish planned from posted motion.** [The simulation export](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/app/src/sim_job.rs) describes one setup’s planned paths. Open workholding meshes can fall back to bounding boxes. Treat this as simulation input. Keep the [cutter-location intermediate](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/docs/CNC-INTERMEDIATE.md), NC bytes and observed motion distinct. [CamCraft readback](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/gcode/src/lib.rs) and [dialect lint](https://github.com/NeoTech/Camcraft/blob/81bfeb042377d9e5a3306d5f6107bfd2876c8793/crates/nclint/src/lib.rs) are useful producer checks. Its plan matcher explicitly limits control-flow coverage.

## Qualification and delivery sequence

**Proposed test target.** Start with one 3-axis mill, rectangular stock, a modeled fixture, reviewed tool assemblies and a single work offset. Use LinuxCNC as an offline reference unless the pilot shop chooses another control. Its standalone [rs274 interpreter](https://linuxcnc.org/docs/stable/html/man/man1/rs274.1.html) accepts tool and parameter files. Freeze those inputs since [coordinate offsets can persist](https://linuxcnc.org/docs/stable/html/gcode/coordinates.html). A successful parse covers a small part of verification.

For the first subset, require explicit units, plane, distance and feed modes, tool and offset state, a defined start state, bounded linear motion and a known program end. Refuse unsupported macros, subprograms, canned cycles, transforms, compensation, rotary motion and unknown codes until each has coverage. Compare the actual interpreted moves, including transitions and rapids, with intended motion when available. Check travel, tool and holder clearance, fixtures, remaining material and gouges. Record pass, fail or unknown per check, with NC line ranges, model, resolution and limitations. For imported NC without intended motion, report that comparison as unavailable. A successful verification job means the checker completed. A negative finding belongs in its report and blocks approval. A checker crash is a failed job with no artifacts.

| Milestone | Evidence required to advance |
| --- | --- |
| 1. Long-lived worker and archive | Pass the history test, lost submit, stale execution, cancellation race, full disk, lost ACK after expiry, corrupt archive, pin drift, worker retirement and restore. No duplicate logical request or promotion of a withdrawn revision. |
| 2. Held programmer review | Import two revisions for one setup. Reopen after restart, compare NC and tool changes, explain which decisions expired, reject stale approval and prove that no file reaches a machine. Keep public intake disabled. |
| 3. Geometry and NC checks | Match reviewed fixtures and independently seeded defects. Include unit swaps, stale WCS, wrong tools, clamp interference, missing retract, edited NC and unsupported instructions. Every seeded failure must block or explicitly report missing coverage. |
| 4. Assisted generation | Repeat one pinned CamCraft setup, compare import and posted motion to a programmer reference, exercise post drift and engine loss, measure memory and runtime. Analysis and external review must survive a disabled programming engine. |
| 5. Later shop pilot | Separately qualify machine, control version, post, workholding, inspection and operator procedure. Any future transfer requires destination readback and comparison to approved bytes. An uncertain transfer requires reconciliation. Preserve operator start at the control and first-article disposition before further release. |

Defer indexed, simultaneous five-axis and turning to separate capability trials. They introduce different kinematics, limits, tool orientation and verification needs. Keep telemetry and transfer distinct. [OPC UA for Machine Tools](https://reference.opcfoundation.org/specs/OPC-40501-1/full) models jobs, programs and parts. An observed program name does not establish byte identity or approval. Controller aids also have specific limits, as illustrated by [Haas Safe Run](https://haascnc.com/service/online-operator-s-manuals/mill-operator-s-manual/mill---operation.html).

### Scope of local verification

The existing release worker and pinned Python environment passed repeated-occurrence geometry, four-fixture stdio replay, missing-pack and pin-drift checks. Core’s native socket test restarted DBOS and Hiram after admission, checked ACK and rejected a damaged archive. The CAM vectors, IPC, workflow compatibility, CNC review route and manufacturing subject tests passed. The additional probes used temporary journals, test databases and Go overlays. No customer model, generated NC, physical controller or machining trial was involved.
