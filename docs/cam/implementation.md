# Durable CAM implementation plan

[Delivery targets](README.md) · [Work packages](work-packages.csv) · [Research findings](../research/cam-programming.md)

This plan proposes an admin-only workflow on top of Faenor Core’s held CNC operations and Hiram’s local worker protocol. Names for new tables, endpoints, jobs and flags below are proposals. Preserve the [current vectors](../../spec/v1/README.md) and the existing Core probe throughout rollout.

## The first complete case

Use `BASE` and `FIXTURES` to build a repeatable test in two temporary homes. Follow Core’s `internal/service/cnc_test.go` to seed a CNC quote, a held job and an online test mill. Call `PlanCNC` for operation 10, process `mfg.cnc.mill.3axis`, setup A. The seeded machine is a record with no controller connection. Keep fixture creation out of public and production handlers.

1. Register one approved STEP revision, rectangular stock, one work coordinate system (WCS), fixture geometry, tool assemblies and a bounded machine profile. Document each source and its units. Keep one NC file per setup in this pilot.
2. Import program A from an external CAM system. Stop and reopen Core. Compare its archived bytes to the original. Edit the program into B under the same setup. Keep A readable and show the exact differences.
3. Force A’s late result to arrive after B becomes current. Archive it under A. An attempt to accept A must conflict. An unsupported instruction in B must block approval and identify its line.
4. Repeat with a reviewed, supported fixture variant. Interrupt collection after publication and before ACK. Reopen, reverify the private copy, finish collection, accept the current evidence set and restore the site in isolation.
5. Assert one current program, immutable prior revisions, one decision per command and no changes to the parent job’s hold, assignment or scheduling. No controller calls, public downloads or release events occur.

This example is the integration contract. The import milestone stops after revision comparison. Review adds verification and decisions. Generation later supplies the same program record through another producer.

## Ownership and contracts

| Owner | Owns | Calls or publishes |
| --- | --- | --- |
| Core service and SQLite | Held operation, revisions, permissions, work requests, current heads, decisions, audit and outbox | Enqueue a reconciliation tick in the same transaction that admits work. |
| Core DBOS runtime | Recoverable, short execution steps and durable transaction checkpoints | Call Hiram through `internal/workeripc`. Return IDs and small status codes. |
| Hiram runtime | Authority, key binding, staged uploads, execution attempts, cancellation and terminal publication | Return a receipt and bounded artifacts. One journal per profile. |
| Core private archive | Original inputs, plan, manifest, receipt, reports and exact program bytes | Supply verified, scoped reads. Sync content before committing references. |
| Core outbox and NATS | Redacted notifications and rebuildable review projections | Fetch current SQLite state on replay. No work dispatch from KV. |
| Programmer | Setup and program revisions, resolution of unknowns and engineering review | Issue authenticated commands against the expected head and evidence digest. |

### Wire boundaries

Use the existing [frame codec](../../crates/runtime/src/protocol.rs), key rules and [retention semantics](../../workers/orca/spec/v1/README.md). The proposed kinds share the v1 envelope. Keep separate supervised profiles because [the adapter](../../crates/runtime/src/journal.rs) has one static wire and [the supervisor](../../crates/runtime/src/service.rs) has one readiness gate. Old clients must still be able to read an unchanged greeting.

| Kind | Input roles and context | Successful artifact roles | Consumer |
| --- | --- | --- | --- |
| Existing `analyze.v1` | Approved STEP, worker and B-Rep pins | `metrics`, `features`, `glb`, `face_map` | Existing diagnostic and recovery fixture |
| Proposed `verify.v1` | `program`, `context`, optional `reference`. Pin worker, interpreter, rules, simulator, machine and tools. | `findings`, `coverage`, `motion` | Shared by imported and generated candidates |
| Proposed `analyze.v2` | Approved STEP with explicit occurrence policy. Pin worker and extended B-Rep pack. | Original four roles plus `occurrences` and `pmi`, with versioned feature data | Extended geometry review |
| Proposed service for `cam.v1` | Existing STEP, plan, operation, analysis receipt digest and six [program pins](../../workers/cam/src/lib.rs) | Exactly `program`, `setup`, `simulation` | Candidate producer for independent verification |

`SPEC`, `VWIRE` and `VCLIENT` own parity between Rust and Go. Put new manifest, success, rejection and malformed vectors in separate directories. Include original bytes, descriptor hashes, expected roles, caps and a case list. Exercise version mismatch, extra and duplicate fields, duplicate roles, wrong peer, byte count overflow, hash substitution, stale job and unsupported kinds. Match every raw digest before parsing. Keep the Orca gateway limited to its existing worker.

`BIND` adds an endpoint registry separate from the diagnostic settings. Each entry binds a profile, absolute socket, peer UID, expected authority, supported kinds, admitted pins and resource limits. Match all fields before sending data. Configure a new authority as a new binding. Keep retired bindings usable only for authorized lookup, cancellation and collection. Preserve same-user socket checks.

Use the existing 65,536-byte frame ceiling. Start with 64 MiB aggregate input and 128 MiB aggregate output for new CAM profiles, with each child-written file at most 64 MiB. Sum descriptors even when hashes repeat. The context is a bounded, schema-checked blob containing the setup snapshot, target part geometry, fixture, tool and stock definitions or references to installed pinned resources. Reject unresolved references, arbitrary paths, URLs, executable snippets and implicit defaults. Split large inputs into a new reviewed contract if measurements require it.

## Core persistence

`SCHEMA` owns the next reviewed migration from the current baseline, schema 7 at the time of research. Recheck the version at merge. Update `internal/db/schema.sql`, `migrate.go`, `reconcile.go`, schema digests, preflight and migration fixtures together. Keep `job_operations` and the CNC hold triggers intact. Use a composite foreign key to the held job and operation number. Avoid cascading away reviewed evidence.

| Proposed storage | Durable fields and constraints |
| --- | --- |
| `cam_part_revisions`, `cam_setup_revisions` | Immutable IDs, parent revision, site and job scope, part descriptors, drawing and material, operation, schema, plan digest, actor and time. Unique revision number per scope. |
| `cam_program_revisions`, `cam_heads` | Setup, parent program, origin, exact NC and setup sheet digests, known post provenance, optional producer request. One mutable head and monotonic version per operation. Hand edits create new external revisions. |
| `cam_requests`, `cam_bindings` | Stage, input revision, attempt, desired action, condition, next due time, dispatch generation, deadline, last error and frozen policy. One immutable binding per request with original manifest, opaque key, authority, peer, pins and endpoint. Unique logical stage/input/attempt and authority/key pairs. |
| `cam_observations`, `cam_artifacts` | Last accepted snapshot and terminal identity, receipt hash, archive state and ACK state. Immutable descriptors by owner and role with digest, byte count and private object ID. Persist failure and cancellation receipts. |
| `cam_commands`, `cam_decisions` | Command ID unique within installation and actor scope, command digest and saved result. Append decision with subject revision, evidence digest, policy, actor, reason and time. Retain superseded decisions. |
| `cam_dependencies`, `cam_feature_bindings` | Parent evidence digest, dependent setup, stock and transform, or an occurrence and face selection tied to an analysis receipt. Reject cycles and cross-site edges. |

Index due work by condition and next due time, outstanding ACKs, current operation heads and parent evidence references. Store exact source bytes in the vault and use descriptors in SQL. A complete request includes immutable manifest bytes or a durable vault reference to them. Never rebuild a previously submitted manifest from live configuration.

`SETUP` freezes the part revision, machine profile and process, ordered machining steps, units, stock material and pose, model-to-setup and setup-to-machine transforms, WCS, fixture and keep-outs, tool and holder geometry, stick-out, clearances and predecessor stock. Define reference frames, handedness, matrix convention and length units in the schema. Reject missing, mirrored or singular transforms for the pilot. Require a human to confirm imported units and setup orientation. The preview GLB is in metres with a different up axis.

`REVISE` performs a conditional update on the expected head version. A lost-response retry with the same command digest returns its saved result. A reused command ID with different input or a stale head conflicts. Commit the new revision, invalidation, withdrawal intent for obsolete work and audit together. An eligibility query must reject stale evidence immediately, even before a downstream projection refreshes.

## Orchestration

`BOOT` keeps `faenor.cam.probe.v1` intact. Register `faenor.cam.reconcile.v1`, its queues and a datasource on the exact `store.SQL` handle in `internal/app/app.go` before `Launch`. Extend the pending-name list and restart fixtures in `internal/workflows/compatibility.go`. Preserve the configured replay version. Register handlers even when new admission is disabled so prior work can reach a controlled hold or drain.

Use queues per profile, initially with one active tick per profile. A tick performs one bounded action and exits. The worker journal owns actual execution capacity. A long analysis, unavailable engine or programmer review must not occupy a running Go workflow waiting for a reply.

```mermaid
sequenceDiagram
    participant P as Programmer
    participant C as Core service
    participant D as SQLite and DBOS
    participant H as Hiram
    participant A as Private archive
    P->>C: Submit expected revision and command ID
    C->>A: Freeze input bytes and manifest
    C->>D: Commit request, binding, audit and enqueue
    D->>H: Lookup original key on bound authority
    alt Never observed and still wanted
        D->>H: Put verified inputs and submit same key
    else Previously observed
        H-->>D: Existing snapshot or identity error
    end
    D->>D: Save observation and next action
    Note over D,H: Later ticks reconcile until terminal
    D->>H: Fetch receipt and missing roles
    D->>A: Verify, sync, publish and recheck
    D->>D: Commit evidence, eligibility, outbox and ACK intent
    D->>H: ACK original receipt
    P->>C: Decide against current revision and evidence
    C->>D: Recheck eligibility and append decision
```

### Transaction boundaries

1. **Admit outside a workflow.** `ADMIT` validates the operator, enrollment, classification, current revision and capability. Store files before acquiring the writer. In one service-owned `*sql.Tx`, recheck mutable facts, reserve the command ID, write the binding, request and audit, then call [dbos.Enqueue with WithEnqueueTransaction](https://docs.dbos.dev/golang/reference/methods#withenqueuetransaction). Use a workflow ID derived from the installation, request and dispatch generation. Roll back the entire transaction on enqueue failure. Return the saved request after commit. Never wait on a workflow handle inside the transaction.
2. **Perform external work in a step.** `RECON` loads frozen context by ID inside [RunAsStep](https://docs.dbos.dev/golang/tutorials/step-tutorial). Recheck desired state and permissions immediately before new uploads or submission. Use the same worker key across transport retries and DBOS replay. Reconcile a late submit with the cancellation intent. Return a small observation or private staged-object reference. Keep raw files out of workflow inputs, step results and errors.
3. **Commit a checkpoint.** Use [RunAsTransaction](https://docs.dbos.dev/golang/tutorials/transaction-tutorial) on the shared datasource to compare dispatch generation and snapshot, persist the observation, choose the next action and commit eligible audit and outbox rows. An obsolete tick cannot change the head. Preserve late evidence against the original request. A rollback leaves the previous action recoverable.
4. **Schedule the next action.** `RESUME` persists `next_due_at` in that checkpoint. Wake a Core dispatcher after commit and scan due rows on startup and periodically. In a short transaction outside workflows, conditionally advance the generation, record a lease and atomically enqueue the next tick. Competing dispatchers must observe one winning update. On an overdue lease, consult the recorded workflow ID before replacement. Fence a replacement with a new generation and the same worker key. Never enqueue from a step. A persisted due row covers a lost wake-up.
5. **End at human review.** Close the compute request after collection. A review command is a fresh transaction. If it requires further work, enqueue that request with the same admission rule. Never keep a review open by polling the worker.

Core’s existing `InsertOutboxEventTx` takes `*sql.Tx` and `InsertAudit` expects a database/sql executor. A DBOS transaction exposes a different `Exec` signature. Factor shared row construction and a narrow write interface with adapters for each transaction. Keep every write on the transaction supplied by the caller. Avoid opening a second writer from a DBOS callback. Test rollback of state, audit and event as a unit.

### State and retry rules

Keep the desired action (`run` or `withdraw`), reconciliation state, observed worker state, artifact availability and review verdict separate. A successful worker job may contain a failed verification verdict.

| Observation | Next durable action |
| --- | --- |
| Never observed, lookup returns `unknown_key` | If still authorized and wanted, recheck pins and readiness, put original bytes and submit. If withdrawn, cancel by original key and manifest. |
| Lost submit, busy or unavailable | Lookup first. Use bounded backoff with a persisted due time. Never generate another logical attempt automatically. |
| Queued, running or cancelling | Persist job ID, revision and execution. An execution can increase on recovery. Reject regressions, changed immutable labels, ID or terminal identity. |
| Previously observed key disappears, peer changes or key conflicts | Hold for identity investigation. No new binding or replacement submission. |
| Withdrawal, retirement or changed revision | Stop promotion in the same transaction. Cancel original work where authorized. Reconcile any late outcome into history. Quarantine if recovery access is revoked. |
| Terminal outcome | Verify and archive the receipt. Fetch declared roles only for success. Reconcile ACK independently of program review. |
| Temporary pressure or a missed tick | Back off up to the profile deadline. Surface the last reason, next check and authorized resume. Permanent history exhaustion requires operator intervention. |
| Failed, cancelled or exhausted attempt | Preserve history. Explicit retry creates a new attempt, key and binding. Resume of an uncertain active attempt keeps its identity. |

For the pilot, propose a 1, 2, 4, 8, 16 then 30 second polling delay, a one-minute fallback scan and a profile-specific elapsed budget. Bound each RPC and make the dispatch lease longer than the entire bounded step. Measure before widening limits. Deadline expiry marks the request stalled and prevents promotion. Keep a separate path for late result collection.

## Recovery and publication

### Worker journal

- `HISTORY` and `QUOTA` change [CAM admission](../../workers/cam/src/cli.rs) and [journal hooks](../../crates/runtime/src/journal.rs). Maintain separate byte counters for staging, outstanding reservations, retained outputs and history. Charge unfinished work conservatively and convert to actual usage at terminal commit. Include metadata growth on later ACK and expiry. Preserve enough headroom to finish admitted jobs. Keep a separate free-disk guard for WAL and temporary growth.
- Backfill from the existing journal under the spool lock in one reviewed migration. Reconcile counters on startup. Ensure a prior writer cannot silently invalidate new accounting. Keep Orca’s historical layout readable. Adjust the current CAM test that assumes four output reservations overflow solely due to metadata.
- `GC` drains [expired uploads and artifacts](../../crates/runtime/src/collect.sql) with bounded passes, yielding to requests between batches. Surface temporary pressure separately from exhausted history. Preserve the binding, receipt and cancellation tombstone. Rotate only after draining and archiving the old authority, with read access for prior keys.
- `PUBLISH` validates roles, uniqueness, size and budget at the shared terminal boundary before inserting anything. Verify the claim token and cancellation first. Convert an invalid engine result into a failed receipt with zero roles. Roll back on database failure. Test both adapters and a second lost owner.
- `LIMITS` meters aggregate in-flight bytes before allocation, per-file output, scratch, CPU, memory and elapsed time. Apply bounds to startup probes as well as runs. Enforce read-only packs and isolated offline execution without controller credentials. Exercise process group termination, inherited spool locks and restart on both supported operating systems.

### Core archive and acknowledgment

`EXPIRY` and `ARCHIVE` split receipt validity from remote availability. Validate the exact manifest, receipt, authority, job, execution, outcome, pins and role descriptors. For a cancellation before admission, require the corresponding zero-execution and null-pin shape.

`VAULT` and `COLLECT` publish to a private, site-scoped root separate from buyer uploads and worker scratch. Use generated names, exclusive files, aggregate bounds and regular-file checks. Stream to a temporary directory on the target volume, hash and sync each file, verify references, sync the directory, rename without replacing an existing object and sync its parent. If the destination already exists, verify every byte against the frozen descriptors. Reconcile unreferenced staging files with a grace period and a live-reference check.

| Crash boundary | Required recovery |
| --- | --- |
| Before publication | Ignore incomplete staging and resume fetching available roles. |
| After rename, before metadata commit | Rehash the published object and adopt it once. |
| After metadata commit, before ACK | Resume from durable `ack_pending`. Verify the archive again. |
| ACK reply lost | Lookup the original key. Retry only if still retained. Record observed acknowledgment or expiry separately. |
| Expired and local bytes match | Close collection as locally verified. Never infer that the worker received ACK. |
| Expired and local bytes are missing or wrong | Hold and recover verified backup or explicitly request a new computation. Never approve partial evidence. |

## External programs and review

`INGEST`, `API` and `IMPORTUI` build on Core’s authenticated admin gateway and schedule. Add commands to `internal/gateway/{catalog,paths}.go`, `internal/routes/admin.go`, `internal/app/abi.go` and the service layer. Use the existing actor injection and permission checks. Keep binary transport local to the authenticated upload/download handler. Only opaque handles cross RPC. Regenerate OpenAPI and exercise CLI parity.

Proposed routes below are under `/api/admin/cam`. Require operation access at the active site for every read. Restrict modifications to authorized queue editors and review to designated reviewers. Validate the actor from the authenticated session. Bind file handles to site, actor, purpose and expiry.

| Command | Contract |
| --- | --- |
| `POST /objects` | Stream one approved input role with a byte cap. Return a private handle, digest and length. Deny public routes, path arguments and executable assets. |
| `POST /setups` | Require job ID, operation, expected head, part and setup descriptors, command ID. Return immutable setup revision and new head version. |
| `POST /programs` | Consume external NC and setup handles, tool and post provenance, setup revision, expected head and command ID. Create a candidate. |
| `GET /operations/{job}/{op}` | Read revision history, current head, comparison, verification coverage, pending requests and reasons for holds. |
| `POST /requests` | Admit an allowed stage against an exact revision and policy. Return request ID and observable state. Generation remains separately disabled. |
| `POST /requests/{id}/actions` | Accept withdraw, resume or explicit retry with expected version and reason. Return the original or new attempt ID as applicable. |
| `POST /decisions` | Require subject revision, expected head, evidence digest, command ID, reason and decision. Return the durable decision ID or a conflict. |

`VERDICT` and `REVIEWUI` add findings to the schedule’s held-operation view. Show origin, compared revisions, machine, setup, changed tools, NC line ranges, incomplete checks and invalidation reason. The only review actions are accept, request changes and reject. Recheck current revision, role, evidence integrity, verification policy and machine eligibility in the acceptance path. Rehash files before entering the transaction and recheck immutable references inside it. Never copy a prior acceptance onto new bytes.

`EVENTS` uses Core’s existing `mfg.cnc` registry. Emit `program_ready` for a candidate ready for human review, `verification_failed` for a blocking result and `program_approved` for an engineering decision only. Record an audit entry for edits and rejections. Do not emit `dnc_staged` or `fai_recorded`. Deduplicate by event ID. Rebuild the minimal `faenor_mfg` projection from current SQLite state on replay and clear cancelled reviews. Keep customer data, filenames, NC, tooling and offsets out of events.

## Independent verification

`PARSE` starts with an offline interpreter adapter, using LinuxCNC as a proposed reference dialect. Validate the interpreter and machine configuration for the actual pilot before treating a dialect as supported. Use the original posted program, tool table, coordinate parameters, machine profile and setup snapshot. Do not reuse the generator’s parser as the independent check.

1. Require explicit units, plane, distance and feed modes, work offset, initial state, tool selection, bounded linear moves and a known program end. Bound line size, blocks and expanded motion. Flag unsupported macros, unmodeled compensation, cycles, transforms, subprograms and rotary motion. Keep the original line map.
2. `SWEEP` checks travel, tool and holder envelopes, stock, part and fixture clearance across cuts, transitions and rapids. Provide the method, tolerances, resolution, missing limits and assumptions for each check. Compare intended and observed motion only when a compatible reference exists.
3. `VERIFIER` publishes a structured report on completion, including negative findings. Bind each role to the program digest and context digest. Include the policy revision, interpreter and simulation pins, stable check IDs, status, line spans, measured values and units. Distinguish a completed check with a negative verdict from engine failure.
4. Core recomputes eligibility from its pinned policy. Require exactly one result per required check and all mandatory results passing. Reject missing, duplicate, unknown or mismatched required checks. Explicitly mark unavailable optional comparisons. A missing machine limit cannot count as a pass.

For the external pilot, require supported syntax and state, motion limits, tool identity, modeled clearance, material checks and a complete report. Reference-motion comparison may be absent only if the profile makes it optional. A generated reference must itself be identified and independently parsed before comparison. Persist the required check set alongside the decision.

## Geometry and feature bindings

- `CORPUS` preserves the [four STEP fixtures](../../workers/cam/examples/README.md) and adds reviewed positives and negatives. `XDE` uses the pinned OCCT pack to read occurrence transforms and PMI. Compare CTC 03 labels with reviewed associations. Label counts alone cannot resolve tolerances or datums.
- `BORES` derives trimmed angular and axial spans, shared edges, material side, opening and termination from B-Rep geometry. Group adjacent coaxial patches within a declared tolerance. Record supporting faces, ambiguous cases and setup-dependent access separately. Include bosses, blends, through and blind holes, counterbores, intersections and partial cylinders.
- `FEATURES` and `ANALYZER` version the roles and pin the extended pack. Add malformed-map and repeated-occurrence vectors to both readers. Keep semantic PMI, graphical annotations and human corrections distinguishable.
- `GCLIENT` stores a pick as receipt, occurrence path, transform and local face set. Suggest correspondence by geometric and adjacency signatures. Require explicit rebinding after an ambiguous split, merge or revision. A confirmed feature may inform setup authoring. A feature guess cannot authorize a toolpath.

## Assisted generation

`GENPLAN` maps one reviewed setup to `cam.v1`. Resolve the analysis digest to an archived successful receipt, check STEP identity, approved B-Rep pack, occurrence and setup revision, and include the necessary bounded evidence in the plan. Reject a digest without accessible provenance. Version new external inputs instead of smuggling them through paths or labels.

`PACK` and `ADAPTER` evaluate the [CamCraft integration described in the research](../research/cam-programming.md#camcraft-integration-details) with a prepared single-setup project. Pin the reviewed build and dependencies. Record planner selection, actual ordered operations, active tools, post options, machine definition and workholding. Compare importer units, placement, bounds, volume and selected geometry against OCCT. An unexplained deviation blocks the candidate.

Run the engine in private scratch. Validate exit status, structured findings, explicit machine limits, setup identity and actual output bytes before terminal publication. A simulation bundle containing planned paths is input to a simulator. Never represent it as a completed simulation. Withhold the capability if the required report cannot be produced. Use a separate versioned contract for reusable motion or stock artifacts beyond the existing three roles.

`GENERATE` archives the result as a new candidate. In the checkpoint transaction, record a unique downstream verification intent for its exact bytes. The external dispatcher admits that intent through the same transactional path as an imported program. A duplicate completion must find the existing intent. Shadow results remain separate from an accepted revision until a programmer selects a candidate for a new review. A disabled or drifting pack affects generation only.

## Dependent setups

`CHAIN` adds operation 20 to the example. Bind its input stock to operation 10’s reviewed stock description, source classification and repositioning transform. External stock evidence can supply this dependency. Require a lower operation number in the same job and a current predecessor digest. Scope invalidation to reachable descendants.

| Change | Preserve | Recompute or reopen |
| --- | --- | --- |
| NC edit | Archived original and provenance | New external revision, verification and decision |
| Tool assembly, WCS, stock or fixture | Unchanged part measurements | Setup, affected paths, posted program, checks and downstream stock |
| Post or control profile | Identified compatible intermediate if available | Posting and readback, affected simulation and decision. Regenerate if the intermediate is unavailable. |
| Part, drawing or geometric tolerance | Prior history | Affected analysis and selections, setup, checks, inspection requirements and review |
| Predecessor disposition | Unaffected branches | Descendant setup confirmation, verification and any stale approvals |

Published stock predictions and measured stock are different evidence classes. Keep the human disposition attached to its source. Block a dependent decision if a parent changes while a review is open.

## Verification matrix

| Gate | Inject or demonstrate | Pass condition |
| --- | --- | --- |
| `RECOVER` | Historical keys, mass expiry, disk-full rollback, stale token, lost submit, DBOS restart, dropped ACK, changed pins, worker retirement, competing cancellation | Every admitted key reconciles or has an explicit hold. No duplicate candidate, false ACK, lost receipt or late promotion. |
| `IMPORT` | Two revisions, stale head, duplicate command, foreign handle, corrupted file, no optional engines | Exact bytes survive reopen. History and differences are available only to authorized staff. No scheduling or controller path. |
| `REVIEW` | Known-good fixture, wrong units, changed WCS, wrong tool, clamp interference, missing retract, unsupported instruction, incomplete coverage, superseded evidence | The reference reaches engineering review. Every seeded defect blocks acceptance. One decision and one outbox record per accepted change. |
| `GEOMETRY` | AP203 and AP242, inch conversion, repeated occurrences, split bores, negative controls and missing associations | Counts, identities and uncertainty agree with reviewed fixtures. Record false positives, misses and unknowns separately. |
| `SEQUENCE` | Two setups, changed stock, changed registration, stale parent and independent control job | Only dependent approvals become inapplicable. No inferred physical completion. |
| `SHADOW` | Repeat runs, false report with successful exit, post drift, missing machine limits, importer discrepancy and lost generation engine | A valid candidate follows the independent path. Explain drift or hold it. Existing external workflow remains usable. |
| `PILOT` | Review the paired release evidence and uncovered risks with engineering and shop staff | A documented recommendation and open blockers. No production enablement. |

### Run the checks

From the Hiram root with the prepared [CAM environment](../../workers/cam/README.md#run-the-examples) and an adjacent Core checkout, use these existing entry points. Adjust the checkout paths for the test host.

```sh
export HIRAM_REPO="$PWD"
export CORE="$PWD/../../faenor-workspace/faenor-core"
python3 -B docs/cam/check_plan.py --core "$CORE" --target REVIEW
make check
make check-cam
make check-verify

export FAENOR_TEST_HIRAM_CAM_BINARY="$HIRAM_REPO/target/release/hiram-cam"
export FAENOR_TEST_HIRAM_CAM_FIXTURES="$HIRAM_REPO/workers/cam/examples/fixtures"
export FAENOR_TEST_HIRAM_CAM_SPEC="$HIRAM_REPO/workers/cam/spec/v1"
(
  cd "$CORE" || exit 1
  go test -count=1 ./internal/workflows ./internal/workeripc ./internal/service ./internal/natskv
  task test:hiram:cam
  go test -tags=integration -count=1 -run '^Test(HiramCAMAnalyzer|HiramCAMVerifyRecoveryGate|CAMReviewGateWithHiramVerifier|CAMAPIAndRBACParity)$' ./internal/cam ./internal/app
  task check
)
```

Run `task openapi` in Core when changing contracts and inspect the generated diff. Extend both suites with the cases above. The existing commands alone cover only the baseline. Require native tests to run with explicit binary, fixture and spec paths. Keep a separate fixture runner for each new optional profile. Verify public fixture checksums before trusting comparisons.

Log the paired commits, pack identities, scenario, pass/fail/skip, attempt count, archive digest checks, stalled requests and replay outcomes. Measure per-stage wall time, peak memory, disk high-water mark, WAL size, queue wait and collection lag. Keep raw NC, customer metadata and production paths out of shared logs.

## Qualification and rollback

1. Land compatible readers, vectors, migrations, replay registration and recovery paths before enabling new writers. Deploy profiles separately, disabled by default. Use disposable sites first. Record the last known compatible binaries and pins.
2. `RESTORE` takes a stopped, consistent copy of the Core tree including private evidence and a coordinated copy of each drained Hiram journal and authority. Preserve the site’s external key material under its existing backup policy. Rehearse restoration with dispatch and outbound effects disabled. Rehash referenced bytes, verify identities, inspect pending workflows and reconcile before resuming.
3. If a profile regresses, stop new admissions, keep authorized collection active and drain or hold outstanding bindings. Revert the profile only when pending requests can still be reconciled. Never run a prior schema writer on an upgraded database. Prefer a forward repair when new work exists. A full rollback requires matching stopped snapshots and explicit reconciliation of work since the snapshot.
4. For the later pilot proposal, document a machine, firmware, controller dialect, post, tool and fixture qualification matrix. Include destination readback, handling of uncertain transfers, operator-controlled start and first-article inspection disposition as separate future work. Keep physical actions outside DBOS retries and outside this implementation.
