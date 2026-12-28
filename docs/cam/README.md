# CAM programming delivery plan

**First outcome** — A programmer imports two revisions of an externally posted NC file for one held 3-axis operation, compares them, verifies the current revision and records an engineering decision. After a restart the same files and decision are available. The order stays on hold and unassigned.

[Technical task list](work-packages.csv) · [Implementation plan](implementation.md) · [Research and baseline tests](../research/cam-programming.md)

For follow-up work on the native profiles, use the [forward-deployed delivery plan](../forward-deployed/README.md) and its [reproducible findings](../research/forward-deployed.md).

The original plan targets Hiram `d22a820` and Faenor Core `c4f19a8`.
The [native worker](../../workers/cam/README.md) now supports `analyze.v1` and
`verify.v1`. The imported NC path has passed the local recovery, API and review
tests with the qualified box. These tests do not qualify arbitrary STEP geometry,
program generation, multi-setup machining or controller release. The planner
shows dependencies. It does not infer completion from the working tree.
See the [runtime architecture](../stack.html) for process and resource limits.

## Start here

Run the following in Hiram. Python 3.9+ is enough for the planner.

```sh
# Start the first end-to-end outcome
python3 -B docs/cam/check_plan.py --target REVIEW

# Check both source trees when Core is available
python3 -B docs/cam/check_plan.py --core ../../faenor-workspace/faenor-core

# Preview the next work assuming the opening three packages pass
python3 -B docs/cam/check_plan.py --target REVIEW --after BASE HISTORY EXPIRY

# Export remaining tasks, file locations, acceptance tests and blockers
python3 -B docs/cam/check_plan.py --target REVIEW --after RECOVER --json
```

The [checker](check_plan.py) reads the [CSV](work-packages.csv). It validates the entire dependency graph and prints ready work. `--target` includes the named package and its prerequisites. Omitting it includes the whole plan. `--after` assumes the named packages **and all their prerequisites** passed. Use that option for scheduling or what-if analysis. It does not persist status, execute work or certify a gate.

Three changes can begin independently.

- [ ] **BASE · Contracts** — Pin the held operation, two revisions and review rules. Record who owns each state change and where raw bytes live.
- [ ] **HISTORY · Hiram runtime** — Reproduce the 6,144-key admission failure in a disposable journal. Pair with `QUOTA` for the first green fix.
- [ ] **EXPIRY · Core evidence** — Reproduce the lost acknowledgment and expired-archive case in Go. Pair with `ARCHIVE` for the first green fix.

## Choose a delivery target

Counts include shared prerequisites and the acceptance gate itself. Each row is a separate demonstration. Use **IMPORT** for the first operator walkthrough and **REVIEW** for the first complete engineering review.

| Target | Packages | What to demonstrate |
| --- | ---: | --- |
| [RECOVER](implementation.md#recovery-and-publication) | 19 | A worker and Core restart without losing a request, a withdrawal or a verified archive. |
| [IMPORT](implementation.md#external-programs-and-review) | 24 | Import and compare revisions on a held operation without installing a programming or verification engine. |
| [REVIEW](implementation.md#independent-verification) | 35 | Independently check posted bytes and record a revision-specific decision. Disable enhanced analysis and generation for this test. |
| [GEOMETRY](implementation.md#geometry-and-feature-bindings) | 27 | Review attributed STEP features and unresolved associations independently of NC generation. |
| [SEQUENCE](implementation.md#dependent-setups) | 37 | Changing the first setup blocks a dependent second setup. This works with external programs. |
| [SHADOW](implementation.md#assisted-generation) | 47 | Generate a candidate and compare it with the external reference through the same checker. |
| [PILOT](implementation.md#qualification-and-rollback) | 50 | Present a combined qualification proposal with unresolved risks. Any physical trial requires a separate decision. |

```mermaid
flowchart LR
    A[Recovery] --> B[External import]
    B --> C[Engineering review]
    V[Independent verifier] --> C
    A --> G[Geometry review]
    C --> S[Two setups]
    C --> H[Shadow generation]
    G --> H
    S --> P[Pilot proposal]
    H --> P
```

## Integration order

The full plan spans 14 waves. Read across for work that can proceed together. A gate records the integrated result. [The CSV](work-packages.csv) gives the direct prerequisites and acceptance criteria for every ID.

| Wave | Hiram | Faenor Core | Acceptance |
| ---: | --- | --- | --- |
| 0 | `BASE`, `HISTORY` | `EXPIRY` | — |
| 1 | `QUOTA`, `SPEC`, `CORPUS` | `ARCHIVE`, `SCHEMA`, `FIXTURES` | — |
| 2 | `GC`, `VWIRE`, `XDE` | `VAULT`, `BOOT`, `SETUP`, `VCLIENT` | — |
| 3 | `PUBLISH`, `BORES` | `ADMIT`, `BIND`, `INGEST` | — |
| 4 | `LIMITS`, `PARSE`, `FEATURES` | `RECON`, `COLLECT`, `REVISE` | — |
| 5 | `SWEEP`, `ANALYZER` | `RESUME`, `API` | — |
| 6 | `VERIFIER` | `IMPORTUI`, `GCLIENT` | `RECOVER` |
| 7 | — | `VERDICT`, `RESTORE` | `IMPORT`, `GEOMETRY` |
| 8 | `GENPLAN` | `REVIEWUI`, `EVENTS` | — |
| 9 | `PACK` | — | `REVIEW` |
| 10 | `ADAPTER` | `CHAIN` | — |
| 11 | — | `GENERATE` | `SEQUENCE` |
| 12 | — | — | `SHADOW` |
| 13 | — | — | `PILOT` |

## Coordinate the work

1. Use `depends_on` as the start rule. A wave is a suggested integration order. Independent branches can advance before unrelated work in the same wave finishes.
2. Assign one owner per package. The repository and file point to an existing starting location. Where two packages touch a shared contract, migration ledger or entry point, agree on the interface first and land those edits in sequence. Keep the two repositories independently buildable.
3. Deliver each package with its tests. Share the package ID, both source revisions where relevant, fixture and vector digests, commands, observed outcome and remaining blockers. Keep failing reproductions on the fix branch until they pass.
4. For a gate, use the [verification matrix](implementation.md#verification-matrix) on the integrated revisions. Record skipped native tests separately. Mark the gate complete only when the named behavior is demonstrated.
5. Leave the next capability disabled by default until its gate passes. Preserve old authorities, receipts and pending workflows during every rollout.

The first target excludes public CNC intake, pricing, scheduling, machine transfer and cycle start. Indexed milling, simultaneous five-axis and turning require their own verification policies and test corpora.
