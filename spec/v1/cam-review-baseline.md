# Held 3-axis CAM external program review baseline (`BASE`)

This document freezes the contract baseline for the `REVIEW` milestone across Hiram and Faenor Core.

## Paired source revisions and public fixtures

| Artifact | Identity |
| --- | --- |
| Hiram baseline commit | `d22a820` |
| Faenor Core baseline commit | `c4f19a8` |
| `nist_ctc_02_asme1_rc.stp` | `e6df6d0ed68fd8a91bd3f8360c7047f2af3d61068b89050d84423fe8ddb93bcf` |
| `nist_ctc_03_asme1_ap242-e2.stp` | `196b665776e759282f80fc8fb27d7bceb995df77cf78b7ce48347535a4d6cb5f` |
| `nist_ftc_07_asme1_rd.stp` | `a0bc551656780b26d7a0ee1beedbc07d43f41efa092f74f3c2d8383417f04481` |
| `nist_ftc_09_asme1_rd.stp` (held 3-axis reference part) | `e29c09bd2d454601ff1a0d77c4c4ffaf2ed78eee71031ce49f7b7bb5a6d1d4e8` |

## Held 3-axis reference case

- Operation: operation `10`, process `mfg.cnc.mill.3axis`, setup `setup_a` on one held CNC job (`status = 'on_hold'`, `machine_id IS NULL`) linked to an enrolled online 3-axis mill record with no controller connection.
- Part & setup: approved STEP revision (`nist_ftc_09_asme1_rd.stp`, units `mm`), rectangular stock, explicit right-handed `modelToSetup` and `setupToMachine` 4x4 transforms, work coordinate system `G54`, modeled fixture keep-outs, tool assemblies with holder/stick-out geometry, bounded machine travel/feed/spindle profile, and ordered machining steps.
- External revision A: programmer uploads exact external NC bytes, setup sheet, tool list, and provenance under an opaque upload handle. No `cam.v1` generation receipt or six generation pins are fabricated.
- Supersession to revision B: programmer edits or uploads revision B against the expected head version (compare-and-swap). Revision A remains immutable and readable; any late result for A archives against A without promoting over B; any prior approval on A becomes immediately inapplicable.
- Invariants: parent CNC job stays `on_hold`, `machine_id IS NULL`, absent from machine queues, with zero public intake, zero buyer downloads, and zero controller calls.

## Data ownership and boundaries

| Component | Authoritative state | Raw bytes / secrets boundary |
| --- | --- | --- |
| Core SQLite & service | Held operation, part/setup/program revisions, current heads, requests, frozen bindings, artifacts metadata, idempotent commands, append-only decisions, audit, outbox | Descriptors (SHA-256, byte length, private object ID) only; never raw NC/STEP in DBOS inputs, RPC payloads, events, or logs |
| Core private vault | Immutable staged and published inputs (`program`, `context`, `setup_sheet`, `tool_list`, `step`), receipts, and verified checker reports | Private site-scoped directory (`0700` dirs, `0600` files), separate from buyer uploads and worker scratch |
| Core DBOS runtime | Durable reconciliation workflow (`faenor.cam.reconcile.v1`) and queues on shared SQLite datasource | Pass request IDs and small status codes only; never enqueue inside a step |
| Hiram worker runtime | Per-profile journal, authority, key binding, staging, bounded execution, cancellation, terminal receipt publication | Dedicated journal/socket/scratch per profile (`analyze.v1`, `verify.v1`, `cam.v1`); never shares authorities |
| Core outbox & NATS KV | Redacted manufacturing events (`mfg.cnc.program_ready`, `mfg.cnc.verification_failed`, `mfg.cnc.program_approved`) and rebuildable review KV | Recomputed from SQLite; zero NC bytes, paths, work offsets, or tooling parameters |
| Programmer / reviewer | Setup authoring, external NC revision uploads, explicit withdraw/resume/retry, engineering review decisions | Authenticated admin commands with expected head version, evidence digest, and command ID |

## Request identity and review policy

- Logical request identity: `(installation_id, job_id, op_number, stage, input_revision_id, attempt)` mapped to one immutable worker binding `(authority, key, manifest_sha256, peer_uid, pins, profile, endpoint)`.
- Idempotent command identity: `(installation_id, actor_id, command_id)` with exact request digest; identical retries return the saved result, changed inputs conflict (`409`).
- Verification policy (`3axis-external-v1`):
  - Required checks: `syntax_state`, `motion_limits`, `tool_identity`, `clearance`, `material_gouge`, `report_complete`.
  - Optional checks: `reference_motion` (marked `unavailable` when no independent reference motion is supplied).
  - Verdict rule: `fail` if any required check is `fail`; `unknown` if any required check is `unknown` or missing (including missing machine travel/feed limits); `pass` only when every required check appears once with status `pass` and report digests match the current program, setup context, policy revision, and pinned verifier deployment.
  - Review actions: `accept`, `request_changes`, `reject`. Only a current, non-superseded revision with intact locally verified evidence and an overall `pass` verdict under the active policy can be accepted. Acceptance never clears the CNC hold or schedules a machine.
