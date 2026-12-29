# Formal verification of Hiram operations

**First question** — Can two callers using the same operation key obtain different work, even when each worker correctly deduplicates requests? Yes, if a gateway retries on a new authority. The gateway must persist the winning route before submitting. The models below cover bounded abstractions. The [source preview review](../../docs/releases/v0.0.3-beta.md) covers separate tests of the implemented gateway.

[API design](../../docs/forward-deployed/api.md) · [Delivery tasks](../../docs/forward-deployed/README.md#first-developer-integration) · [Journal implementation](../../crates/runtime/src/journal.rs) · [v1 contract](../v1/README.md)

## Run the checks

From the Hiram root with Python 3.9 or newer, the first five commands use only the standard library and repository files. Build the standalone CAM release binary to enable the final command. It runs in a private temporary home.

```sh
python3 -B spec/models/operation.py
python3 -B spec/models/publication.py
python3 -B spec/models/geometry.py
python3 -B spec/models/deposition.py
python3 -B spec/models/replay.py
make build-cam
python3 -B spec/models/replay.py --live
```

[operation.py](operation.py) defines three finite transition systems. For each, start from the empty state, apply every enabled action and continue breadth first until no new state appears. Check the safety predicate on **every edge**, including edges returning to known states. For a seeded error, require the expected violation and print a shortest trace. No depth cutoff or random sampling is used. Each system is checked separately.

| Model and scope | Safety properties checked | Reachable states | Transitions examined |
| --- | --- | ---: | ---: |
| Route. One principal and key, two overlapping request slots, two authorities, volume and area using identical manifest bytes. | The first reservation is immutable. Each accepted operation agrees with it. Submissions use only the bound authority. | 626 | 3,130 |
| Journal. One key and manifest, up to two claims, terminal outcome, verified archive flag, ACK and expiry. | At most two claims, one revision per save, current claimant only, cancellation wins from cancelling, terminal outcome stable, archive precedes ACK. | 60 | 63 |
| Watch. One authenticated job, revisions 0–4, one delayed update, loss and authoritative resync. | Cursor never regresses or exceeds the committed head. A completed resync sees the head at that step. | 55 | 164 |

No counterexample was found for these properties within the stated models. These are counts of abstract states and labeled transitions. They are neither a test count nor a proof about arbitrary deployments. The five deliberate faults below all produced counterexamples.

| Disabled rule | Example failure | Required implementation test |
| --- | --- | --- |
| Bind the requested projection | Reserve volume, then accept area on the same key because the manifest matches. | Race both projections. Return conflict to the loser even with the same STEP and pins. |
| Preserve authority on retry | A commits, the reply is lost, a retry admits a second job on B. | Rotate the registry between dispatch and reply. Recover on A or report a hold. |
| Check the claim token | Submit, claim 1, recover, claim 2, finish 1. | Inject the first completion after reclaim. Require `stale_execution` and unchanged job and artifacts. |
| Archive before ACK | Pre-admission cancel, then ACK without saving the receipt. | Cut power between archive and client checkpoint. Recover and verify the archive before ACK, even when no artifacts exist. |
| Ignore delayed older events | Buffer revision 1, resync to 2, deliver 1. | Inject out-of-order delivery across reconnect. Keep revision 2 and its receipt identity. |

### Principal isolation, object lifetime and publication

[publication.py](publication.py) reuses the same fixed-point search. Its three independent models add 213 states, 572 transitions and seven detected mutations. Across all six models the sums are **954 states, 3,929 transitions and 12 detected mutations**. The combined state space has not been checked.

| Model | States | Edges | Safety check and seeded counterexamples |
| --- | ---: | ---: | --- |
| Bindings · two principals share an external key, two pin sets, observation and record loss | 194 | 546 | Aliasing internal keys reveals the other principal's result. Rebinding changes pins. Replacing a missing observed job admits it again. |
| Objects · one file, one reference and one reader | 8 | 16 | Publishing a reference before directory sync permits a dangling reference on crash. Ignoring the reader allows collection during a lease. |
| Epochs · one key, two epochs, at most one claim per epoch | 11 | 10 | Removing the epoch fence permits a stale publication. Omitting the terminal guard permits a publication in each epoch. |

The binding model assumes stable authenticated principal IDs and loss only after an observation. The object model assumes atomic no-replace publication, a working durability barrier and serialized lease and collection decisions. The epoch model **assumes an agreed epoch register**. It has no consensus protocol, clock or partition model. Replay each failure on a disposable implementation before using it to justify ROUTE, OBJECTS or FLEET.

### Numerical controls

[geometry.py](geometry.py) exercises the [continuous penetration test](../../docs/research/forward-algorithms.md#continuous-cnc-verification), including 729 oriented endpoint pairs, time reversal, direct witness evaluation and 17 samples per negative case. Samples can expose a missed violation. Only the analytic argument covers the spaces between them. The script also checks a full-circle support bound, a polygon sagitta example, storage arithmetic and every pair of three-cell stock and cut enclosures.

[deposition.py](deposition.py) checks retraction through a coordinate reset, additive conservation and reversal on 600 directed grid chords, equal-total local errors and unsupported cases. Coordinates and material splits use rational arithmetic. There is no firmware interpreter, speed planner, bead shape or physical thermal model here. Neither script changes a worker verdict.

### What the models assume

- The route table provides atomic insert-or-read and durable retention. The binding abstracts pins and worker key into an authority. Rotation does not destroy the old journal. A request can vanish before dispatch. Once a job commits, the caller may retry without knowing the outcome. The model does not distinguish a returned reply from a lost reply.
- [Journal::intent, claim, finish, recover and handle](../../crates/runtime/src/journal.rs) inform the worker transitions. Treat each commit as atomic. A token is represented by a unique claim number. Replays with no state change, input staging, file durability and clock time are abstracted away. An explicit expiry step can occur before ACK. An archive is a client obligation. The worker can check only the receipt supplied to ACK.
- A Watch item represents a committed snapshot for a fixed identity. Dropped revisions are allowed. The model establishes cursor ordering under these assumptions. It omits wire parsing, authorization, buffering limits and contradictory events with the same revision.
- An unavailable authority, repeated crashes or a stalled stream can prevent progress. There is no unconditional completion guarantee. A proof that the separate models compose would need a mapping from real transactions and messages to model steps.

## Compare with the implementation

[replay.py](replay.py) follows explicit journal paths and checks state, execution, revision, outcome and availability against [frozen verification snapshots](../../workers/cam/spec/v1/verify/) for success, engine failure and cancellation before admission. It also checks the three receipt hashes.

The live trace used the [recorded standalone binary](../../docs/research/forward-deployed.md#reproductions) on Apple silicon. It closed one key by cancellation before uploading anything. Another key ran FTC 09. The test consumed and discarded the submit and ACK replies, reconciled by key, checked same-key replay and a changed-manifest conflict, rejected a wrong receipt, verified all four roles, wrote and read back a temporary archive, restarted the worker and compared the receipt and artifacts again. The success path had execution 1, terminal revision 3 and ACK revision 4. The 285-byte metrics digest matched the [earlier demo](../../docs/research/forward-deployed.md#smallest-useful-client).

This exercises **v1 stdio**. It simulates the caller losing knowledge of a successful response. It leaves HTTP disconnection, interrupted writes, power loss, fsync durability, concurrent gateway handlers, v2 and SSE untested. A few matching traces cannot establish full refinement.

### Independent conformance controls

```sh
cargo test --frozen -p hiram-conformance --test contracts
go -C workers/orca/gateway test -count=1 ./...
shasum -a 256 -c spec/v1/SHA256SUMS workers/cam/spec/v1/verify/SHA256SUMS
# Set CORE to a clean checkout of cfb296b3a084953658d3da9db94dd2a9215ce356.
go -C "$CORE" test -count=1 -v -run '^(TestHiramCAMVectors|TestVerifyV1VectorsAndCases)$' ./internal/cam
```

The three Rust contract tests, Go gateway suite, two named Core tests and 41 pinned digests passed. The [Rust suite](../tests/contracts.rs) consumes [52 shared edits](../v1/cases.json) plus [48 verification edits](../../workers/cam/spec/v1/verify/cases.json). Each set includes six valid edits. The [gateway's Go test](../../workers/orca/gateway/contracts_test.go) reads the first set. Core's `internal/cam/contract_test.go` checks its copy of the second, verified byte-identical at the pinned revision. Keep independent acceptance expectations when replacing duplicated production types. A passing gateway test alone does not cover all 100 edits.

## Next verification work

| Priority and task | Property and method | Evidence required |
| --- | --- | --- |
| 1 · `INVARIANTS → ROUTE` | Combine competing retries and the two-principal model. Record the reservation and admission linearization points separately. | No cross-principal disclosure. A missing observed key blocks. Replay generated failure traces against the gateway and original worker. Include a conflicting simultaneous request. |
| 2 · `WIRE → BOUNDS` | Use [Kani](https://model-checking.github.io/kani/tutorial-loop-unwinding.html) on pure Rust predicates extracted from [protocol.rs](../../crates/runtime/src/protocol.rs). Check positive lengths, checked aggregate sums and exact required roles. | Cover each profile's maximum descriptors and integer boundaries on supported word sizes. Publish bounds, assumptions and reachable valid cases. Treat an unwinding failure as inconclusive. |
| 3 · `SSE` and `WATCH` research | Model subscription before and after snapshot read, replay windows, queue overflow and resync. For progress, assume a stable reachable authority, a quiescent head, fair retries and eventual successful delivery. | Under those assumptions every remaining observer eventually sees the final snapshot. Compare fair and unfair runs using a temporal checker such as [TLC](https://lamport.azurewebsites.net/tla/tools.html?unhideBut=hide-tlc&unhideDiv=tlc). The current Python checker tests safety only. |
| 4 · `ABI` and `WIT` | Model resource ownership and release. Test explicit error paths, process death and host survival on actual targets. | Reject invalid handles. Show bounded resources on reconnect, successful use after child SIGSEGV and no engine linkage in the host. Keep measured isolation distinct from a memory-safety proof. |
| 5 · `LINE`, `ARC` and `PROOF` | Separate numerical verification from API verification. Specify the permitted error for each supported geometry, then prove conservative coverage of the whole path or return unknown. | Independent witnesses for positive findings and justified exclusion bounds for negatives. Include tangency, tight arcs, transformed extrema and an omitted accelerator candidate. [Reproduce the current defects](../../docs/research/forward-deployed.md#nc-verdicts) before claiming improvement. |

The priority order is for API assurance. Geometry and process recovery can proceed in parallel. Passing the models supplies evidence for individual design decisions. G4, G9 and G13 require their own numerical, hardware and interoperability results.
