# Hiram · Manufacturing toolchain

**One API for CAD file conversion, geometry analysis, 3D printing and CNC verification.**

Draft for engineering review · 27 December 2026 · Local beta `0.0.2-beta` · Source `a952c5a`

**Source update · 29 December 2026.** The [custom STEP workflow](README.md#use-your-own-step-file) adds automatic CLI worker startup and six file path operations in C99 ABI 1.2 and four SDKs. The [manufacturing corpus](docs/research/manufacturing-corpora.md) records per-file outcomes, rejection categories and remaining validation tasks. This work follows the tagged review. G13 still has six open checks.

**Implementation update · 28 December 2026.** The [v0.0.3-beta review](docs/releases/v0.0.3-beta.md) covers `586687c` and supersedes the [earlier review](docs/forward-deployed/review.md) for the paths retested. The local gateway, C99 client and four SDKs support a supervised pilot. Live slicer recovery failed and G13 remains open. The checklist and estimates below retain the original planning baseline.

[Product contract](#product-contract) · [Technical primitives](#technical-primitives) · [Formal verification](#formal-verification) · [Task breakdown](#task-breakdown) · [Reproduce the evidence](#reproduce-the-evidence)

Hiram runs manufacturing computations locally. A developer submits a model or program, identifies the intended operation and settings, then retrieves a result they can check against the original inputs. The same operation should work from a terminal, a web application, a native CAD plugin or an agent.

The **toolchain** is the product. The **runtime** runs jobs in separate processes and keeps their records. The **Hiram API** defines the operations. The **C client ABI** lets native applications invoke jobs across a process boundary.

**Readiness.** The [roadmap assessment](docs/research/forward-options.md#readiness-by-requirement) maps all 30 requirements to 65 proposed tasks. None of the 13 release gates has complete passing evidence. Start with 18 shared tasks for a recoverable STEP preview, a held NC review and automatic print queue recovery. The broader Phase 1 plan has 40 tasks including those 18. Task counts measure scope. Effort and completion need separate estimates and acceptance records.

## Product contract

### Who needs it

| User | Job to be done | Demonstration of value |
| --- | --- | --- |
| CAD developer | Show a customer a part and quote its material usage. | Obtain the preview, source dimensions, area and volume from one analysis. Reopen the same evidence after a lost response. |
| Print farm operator | Prepare an approved plate and inspect the resulting toolpath. | Recover from a lost slicer process without manual cleanup. Show independent verification coverage separately from slice success. |
| CNC programmer | Compare two posted programs under a fixed setup. | Distinguish contact from a gouge, flag an out-of-travel arc at its source line and preserve the review hold. |
| Integrator or research lab | Run the same operation from different languages. | Recover one job by key, reproduce the receipt and score pass, fail and unknown separately. A worker fault leaves the calling application alive. |

### Scope and status

The [current executable](cli/main.rs) dispatches three profiles. They share [v1 framing](spec/v1/README.md), run separate journals and expose local sockets or stdio. The [existing HTTP adapter](workers/orca/gateway/main.go) serves Orca. The beta supports four approved STEP files, approved 3MF projects and a restricted three-axis NC dialect. It has no public C library or top-level `hiram serve`.

The commands and routes below are **proposed**. A capability ships only for tested inputs, operations, hosts and engine versions. The first public API demonstration is an approved STEP analysis with a recoverable GLB preview. Independent CNC correctness and slicer recovery remain release priorities in parallel.

| Capability | CLI client | REST under `/v1` | First output | Later scope |
| --- | --- | --- | --- | --- |
| CAD file conversion | `hiram file convert` | `POST /file/convert` | STEP to GLB preview, source link and face map | Additional format pairs, each qualified for explicit losses and units |
| Geometry analysis | `hiram file analyze`, `volume`, `surface-area` | `POST /file/{analyze,volume,surface-area}` | Dimensions, bounds, volume, area, features and preview | `/file/mass`, `/file/center-of-mass`, assemblies and semantic annotations |
| 3D printing | `hiram fdm slice`, `hiram fdm verify` | `POST /fdm/{slice,verify}` | Sliced package and estimates | Independent toolpath findings, coverage and printer-specific qualification |
| CNC verification | `hiram cam verify --program … --context …` | `POST /cam/verify` | Findings, coverage and motion for an external program | More controllers, stock, fixtures, multi-setup and multi-axis checks |

A worker's presence does not imply support for every operation. Keep unsupported pairs unavailable. Keep CAD authoring, autonomous machining, machine control, physical inspection and regulatory certification outside the first release. A completed computation never authorizes production.

### One service and one native client

```sh
# Proposed CLI. Start the authenticated service on loopback.
hiram serve --listen 127.0.0.1:8080

# From a second terminal, using the configured connection.
hiram api GET /v1/capabilities
hiram file analyze part.step --key quote-001
hiram api GET /v1/async/operations/quote-001
hiram file convert part.step --to glb --out part.glb --key preview-002
```

The last command illustrates an independent request. When the caller already has an analysis, fetch its `glb` role by receipt instead of submitting a second job. Resolve `--out` on the client.

- **One entry point.** `hiram serve` exposes REST and discovery over configured worker sockets. `hiram api` is a client. Preserve `hiram cam serve`, `hiram cam verify serve` and `hiram orca serve` for operators. Each profile retains its queue, authority, limits and release pins. A stopped slicer must leave geometry usable.
- **One catalog.** Extract pure request types, validation rules and role definitions into `crates/wire`. Give each operation a stable ID, supported input/output pairs, units, limits, evidence requirements and error vocabulary. Advertise only caller-authorized capabilities, readiness and fidelity at `GET /v1/capabilities`.
- **One job identity.** The CLI, HTTP routes, SDKs, MCP server and native client share the same reservation mechanism. Direct legacy worker keys remain local to a journal. A client cannot resume a public key through a different worker by guessing its route.
- **One native ABI.** Expose a versioned `hiram.h` and static/shared `libhiram_client`. Use opaque handles, explicit byte lengths, documented buffer ownership, timeouts and typed errors. Cover submit, lookup, cancel, read, acknowledge and release. No CAD or slicer engine is linked into the caller. WIT describes component resources with its own calling convention. Both bindings follow the same operation semantics.

## Technical primitives

Each primitive has an input, a transformation, an observable result and a way to falsify the claim. **Measured** describes a fixture or prototype. **Required** describes behavior that still needs implementation or qualification.

### 1. Bytes, identity and durable work

A file name can be reused. A digest identifies a byte sequence but does not specify the computation. Volume and surface area can share the same STEP bytes and worker manifest. Their API requests are different.

**Required.** Resolve a unique `(principal, external key)` to the operation, normalized options, source descriptors, authority, profile, worker key, pins, policy and exact manifest bytes. Authenticate and authorize before admission or observation. Commit that binding before dispatch. A concurrent caller reads the winner. Reusing the key with a changed request returns conflict. Never route a retry to a newly selected worker after an upgrade.

The gateway reservation and worker admission are distinct commits. Reconcile uncertain writes by lookup at the original authority. A previously observed key disappearing must block. Expose pending admission separately from a queued worker job. Preserve the original binding and journal throughout rollback.

```text
put inputs → put manifest → submit → lookup → get receipt → get roles → archive → ack
                                 ↘ cancel or recover by the same key
```

The [journal](crates/runtime/src/journal.rs) assigns claims, checks the active token on completion and permits one re-execution after owner loss. Promise one logical job and at most one terminal publication per retained binding. Physical computation may run twice. A cancellation can close the key before submit. ACK changes retention, never the verification verdict. Output expiry preserves the receipt. The archive owner verifies and saves the original bytes before acknowledging.

**Measured.** [Live stdio replay](spec/models/replay.py) discarded submit and ACK results, recovered the original job, rejected changed manifest bytes and a wrong receipt, and verified all four analysis artifacts again after restart. Actual HTTP drops, concurrent reservations and power loss remain open.

### 2. Geometry and physical quantities

A boundary representation describes a solid using surfaces, trimmed faces and topology. Resolve model units, coordinate frames, occurrence transforms and validity before integration. For a closed, consistently oriented solid, volume is the integral of enclosed space. Area is the integral over its boundary. Measure volume in mm³ and area in mm². [Hiram's STEP bridge](workers/cam/native/step.cpp) uses [OCCT volume and surface properties](https://occt3d.com/dev/doc/refman/html/class_b_rep_g_prop.html) before preview meshing.

For homogeneous components with volume `Vᵢ`, centroid `cᵢ` and density `ρᵢ` in g/mm³,

```text
mass = Σ ρᵢ Vᵢ
center of mass = Σ (ρᵢ Vᵢ cᵢ) / mass
```

**Measured.** The [native moment probe](docs/research/probes/moments.cpp) compared two STEP fixtures against independently calculated values using [OCCT first moments](https://occt3d.com/dev/doc/refman/html/class_g_prop___g_props.html).

| Analytic control | Expected | Observed |
| --- | --- | --- |
| 100 × 80 × 18 mm box with top at Z = −2 | 144,000 mm³, 22,480 mm², centroid (50, 40, −11) mm | Matched within 10⁻⁶ in each reported unit |
| Two 10 × 20 × 30 mm boxes centered at X = 5 and 45 mm | 12,000 mm³, 4,400 mm², geometric centroid X = 25 mm | Matched, both occurrences included |
| Same pair, synthetic densities 0.001 and 0.003 g/mm³ | Masses 6 and 18 g, combined center X = 35 mm | 24 g, X = 35 mm |

**Required.** Record density source and occurrence assignment. Reject missing or nonpositive density for mass. Distinguish geometric centroid from weighted center. Declare whether coincident bodies are counted as occurrences or measured as a union. Flag open shells, unsupported material models and unresolved units. The current metrics role lacks the first moments needed by new clients.

For semantic PMI, require a chain from annotation to datum feature to located geometry. The [native XDE probe](docs/research/forward-deployed.md#native-ap242-associations) found 26 datum labels through tolerances but zero reverse links from shapes on CTC 03. Unresolved associations must stay visible.

### 3. Representation change and loss

A CAD solid and a display mesh answer different questions. Tessellation replaces curved surfaces with triangles. Hiram's [mesh writer](workers/cam/src/native.rs) maps model millimetres to [glTF metres](https://registry.khronos.org/glTF/specs/2.0/glTF-2.0.html) using `(x, z, −y) / 1000`, then stores float32 positions and triangle indices. Preserve handedness and apply each transform once.

**Measured.** The [primitive probe](benchmarks/probe_primitives.py) decoded the FTC 09 GLB, reversed the coordinate transform, checked contiguous face ranges and compared the artifact to the receipt and face map. It summed triangle areas and signed tetrahedral volumes using `a · ((b−a) × (c−a)) / 6` per oriented triangle.

| FTC 09 | Source B-Rep integration | Preview mesh sum |
| --- | ---: | ---: |
| Volume, mm³ | 136445.104825 | 136471.699089 |
| Surface area, mm² | 96614.233801 | 96628.157831 |

The preview had 158 face entries and 6,628 triangles. The largest bounds difference was under 0.000005 mm, yet the signed volume sum differed by **26.59 mm³**. Matching extents cannot certify surface fidelity. The signed sum is a diagnostic. A physical volume claim also requires closure, orientation and topology checks.

**Required.** Return the existing `glb` artifact unchanged for preview export. Identify source, target, units, coordinate convention, writer, fidelity class and known losses. Verify the face map against the exact mesh. A changed tessellation policy or new writer needs a versioned job and independent golden cases. Never silently repair the part or claim a machining tolerance from display settings.

### 4. Slicing and commanded deposition

Slicing intersects a transformed model with layer planes, forms contours, chooses walls, infill and supports, then emits ordered motion and extrusion commands. Geometry, process settings and the final path are distinct inputs to verification. Honor [3MF units and object transforms](https://github.com/3MFConsortium/spec_core/blob/master/3MF%20Core%20Specification.md) and separately interpret slicer-specific modifier metadata.

**Measured.** The baseline and reinforced fixtures have identical 512-triangle bodies. The second adds a 12-triangle modifier. For a regular 64-sided annulus of radii 14 and 4 mm and height 6 mm, `V = 64/2 × (14²−4²) × sin(2π/64) × 6` gives 3387.472370 mm³. The independent triangle sum gave 3387.472371 mm³. An ideal circular ring gives 3392.920066 mm³. The modifier changes infill intent without adding a second solid to the part.

**Required.** For a supported filament-length dialect, recover XYZ, extrusion mode, resets, retraction debt, temperature commands and feed in sequence. Apply the pinned flow policy. For filament diameter `d` and net depositing filament advance `ΔE`, commanded volume is `π(d/2)² ΔE`. Divide by modeled elapsed time for mean flow over a segment. An instantaneous limit needs a velocity profile. [Klipper mode semantics](https://www.klipper3d.org/G-Codes.html) and [junction planning](https://www.klipper3d.org/Kinematics.html) show why firmware matters.

The [existing motion tests](workers/orca/src/tools/proof/motion.rs) detect flow changes on fixed windows with identical path lengths. They do not establish independent production verification. Require clean controls and injected defects for each supported firmware. Keep physical deposition, temperature and dimensional accuracy unknown without independent evidence.

### 5. Continuous CNC motion

Decode the supported controller modes into lines and arcs with source lines. Transform the full path into machine coordinates. Test axis travel and swept tool, holder, fixture and material constraints separately. A pass requires complete coverage of every mandatory check.

**Measured failures.** The control program touches the top face when edited to Z = −2.000 mm. The current sampler reports 0.250 mm possible penetration against a 0.050 mm policy. A true 0.060 mm gouge also fails, with a 0.295 mm upper estimate. These cases require separate contact and violation witnesses.

For a [full I/J arc](https://linuxcnc.org/docs/stable/html/gcode/g-code.html) at machine X center 499.83 mm and radius about 0.2 mm, the continuous maximum is 500.03 mm. Four chord endpoints reach only 499.971421 mm. Both clockwise and counterclockwise live cases passed `motion_limits` incorrectly. Overall verification stayed **unknown** because material coverage was incomplete.

**Required.** Preserve analytic curves. Evaluate endpoints and included stationary points of each transformed coordinate. Use conservative enclosures for unresolved intervals. For a maximum allowed penetration `L` and certified interval `[lo, hi]`, pass only when coverage is complete and `hi ≤ L`. Fail with a witness when `lo > L`. Otherwise return unknown. Keep engineering review separate from execution success. GPU acceleration must account for omitted candidates as well as detected ones.

### 6. Resources, failure and isolation

A durable receipt is useful only if the system can admit the next request and recover unfinished work. Budget staging, queue, retained output, journal history, scratch, memory and disk separately. The [SQLite journal](crates/runtime/src/schema.sql) owns state. A transaction cannot atomically commit a separate gateway or file system by itself.

- **Measured staging failure.** After two 44 MiB programs completed and were acknowledged, the third received retryable storage pressure with zero live input links. Reclaim eligible consumed uploads in a transaction and protect pending or re-staged inputs.
- **Measured restart failure.** The [live Orca test](docs/research/forward-deployed.md#live-orca-recovery-failed) exhausted its 330 s recovery deadline with a surviving slicer holding the lock. A trusted monitor must establish descendant exit before cleanup and reclaim.
- **Measured process boundary.** A [C99/POSIX harness](docs/research/probes/client.c) used a private synthetic child that raised SIGSEGV after one byte. The parent detected the partial reply and [signal termination](https://man7.org/linux/man-pages/man2/waitpid.2.html), then completed a second exchange. This checks the OS primitive. The real shim still needs fault, ownership and recovery tests.

## API technology decisions

| Layer | Proposed choice | Qualification before default use |
| --- | --- | --- |
| Schemas and SDKs | One Rust catalog, generated JSON Schema and OpenAPI. Preserve the PRD's 3.1 contract at `/` and `/openapi.json`. Offer a 3.2 stream description at `/openapi-3.2.json`. | Offline regeneration twice, identical shared semantics, compilation and behavioral parity for Rust, Python, Go and TypeScript. |
| Live status | Authoritative `GET /v1/async/operations/{key}`, optional read-only SSE at its `/events` subpath. | [OpenAPI 3.2](https://spec.openapis.org/oas/v3.2.0.html#special-considerations-for-server-sent-events) defines `itemSchema` for each parsed event. Check revision ordering, reconnect, missing updates and slow consumers independently. |
| CLI and agents | `hiram api`, typed commands and `hiram mcp serve` share the same client. | Scope input handles and tool discovery. Disconnecting an observer must never cancel or acknowledge a durable operation. |
| Native and component bindings | C99 client plus versioned WIT resources. Engines stay in separate processes. | Compile C and C++ consumers, test release and invalid handles, verify actual host survival and subsequent retry. |
| Large payloads | Retain v1. Evaluate immutable storage, resumable UDS v2, descriptor passing, WebSocket Watch and Arrow Flight independently. | Prove descriptor lifetime and identity, recover after partial transfer and measure peak memory. Qualify geometry fidelity separately from transfer speed. |

The [Rust emission experiment](docs/forward-deployed/api.md#emission-experiment) reproduced 3.1 and 3.2 output. Streaming attributes alone left a 3.1 header. Explicit version selection was necessary. SDK streaming support remains to be measured.

## Formal verification

The [executable models](spec/models/README.md) explored six **separate finite abstractions** of routing, journal lifecycle, watcher ordering, principal isolation, blob publication and authority changes. They examined 954 states and 3,929 transitions in total. All 12 seeded faults produced counterexamples. This checks the specified safety properties within each model. The deployed implementation and eventual completion require additional evidence.

The [algorithm specifications](docs/research/forward-algorithms.md) derive the penetration threshold, transformed arc extrema, stock bounds and spatial deposition tests. The [geometry](spec/models/geometry.py) and [deposition](spec/models/deposition.py) examples give independent numerical controls for restricted inputs.

| Property | Next verification obligation | Failure that must block |
| --- | --- | --- |
| Identity | Combine the separate principal and concurrency models. Replay competing reservations, pin drift and loss of observed state through HTTP. | Wrong projection, job, principal or authority |
| Publication | Inject lost owners, stale claims, cancellation and interrupted archive writes. | A second terminal result, missing evidence or premature ACK |
| Wire bounds | Prove bounded Rust validation of lengths, aggregate sizes and role uniqueness with explicit loop bounds. | Overflow, duplicated roles or incomplete unwinding |
| Observation | Model the subscribe/read race, fair retry and eventual delivery after quiescence. | Regression, conflicting snapshots or missed stable final state |
| Numerical soundness | Require independent witnesses for violations and coverage of every excluded region for passes. | A hidden uncertain interval, unsupported motion or unaccounted approximation |

## Task breakdown

The checklist groups work by deliverable. Use each ID to find its owner, prerequisites, output, acceptance evidence and value in the [task register](docs/forward-deployed/README.md#task-contracts). The [engineering methods](docs/forward-deployed/methods.md) give each task an algorithm, technology choice and failure test. The planner checks all three lists. All release tasks remain open.

### A. First usable API and preview

Run `BASE` first. Then start `FENCE`, `SPACE`, `WIRE` and `INVARIANTS` concurrently. The [planner](docs/forward-deployed/check_plan.py) resolves all dependencies for `CONVERT`.

- [ ] `BASE` — Pin both revisions, host, worker builds, fixtures and observed failures.
- [ ] `FENCE` — Prove process ownership before job recovery.
- [ ] `SPACE` — Admit three sequential 44 MiB inputs while preserving active uploads.
- [ ] `QUOTAS` — Reserve output and storage for both workers.
- [ ] `HANDOFF` — Reconcile interrupted admission with the original Core binding.
- [ ] `IO` — Bound uploads and downloads through the last byte or disconnect.
- [ ] `WIRE` — Extract pure contracts and retain independent v1 readers.
- [ ] `INVARIANTS` — Extend the executable models and replay failure traces.
- [ ] `SCHEMA` — Generate and compare both OpenAPI descriptions offline.
- [ ] `ROUTE` — Bind the public key to one request and authority before dispatch.
- [ ] `SERVE` — Start one authenticated listener and discover enabled capabilities.
- [ ] `HTTP` — Implement analysis, measurements, lookup, cancel, receipt, roles and ACK.
- [ ] `CLIENTS` — Generate four SDKs and provide CLI access.
- [ ] `CONVERT` — Export the exact STEP preview and check its lineage after restart.

**Exit test.** Submit FTC 09, discard the HTTP reply, restart the listener, recover by key from another client, verify volume, area and GLB bytes, then ACK after archival. Reject changed options and a second principal's read. The same-job preview must match its receipt.

### B. CNC and print correctness

- [ ] `LINE` — Separate tangency from penetration with continuous bounds.
- [ ] `ARC` — Detect both directions of the 0.03 mm travel violation.
- [ ] `HELD` — Reopen a held Core review after a program revision and restart.
- [ ] `NCAPI` — Preserve pass, fail and unknown through the public clients.
- [ ] `RECOVERY` — Recover the interrupted live Orca job without manual cleanup.
- [ ] `ZIP` — Isolate project validation and output package inspection.
- [ ] `SLICEAPI` — Expose slicing with one pinned printer and project policy.
- [ ] `MODAL` — Define the independent FDM command interpreter and reference trace.
- [ ] `PLATE` — Reproduce ten defect classes and clean controls for one dialect.
- [ ] `PLATEAPI` — Expose independent print verification as a distinct operation.

### C. Geometry and trustworthy extensions

- [ ] `LABELS` — Freeze independently reviewed feature and PMI expectations.
- [ ] `XDE` — Trace datum associations to located geometry or mark unresolved.
- [ ] `GEOMETRY` — Qualify a new STEP profile with assemblies and bore controls.
- [ ] `FILES` — Add density-aware properties and separately qualified format pairs.
- [ ] `MODEL` — Bind verification to the actual model, stock and tool envelopes.
- [ ] `DIALECT` — Compare each controller decoder against independent motion traces.
- [ ] `CHAIN` — Invalidate dependent setups after part or stock changes.
- [ ] `SHADOW` — Evaluate generated programs under independent verification and hold.

### D. Platform and deployment

- [ ] `RIGHTS` — Record component rights and distribution materials per artifact.
- [ ] `PACK` — Compare slim and offline packaging under matched conditions.
- [ ] `PINS` — Bind installation identity to the launched engines and presets.
- [ ] `EVENT` — Bound dispatch and cancellation under contention.
- [ ] `WAL` — Measure journal behavior under contention, recovery and collection.
- [ ] `HOST` — Qualify confinement and host resource limits before wider intake.
- [ ] `PORTABLE` — Separate raw receipt replay from cross-build numerical parity.
- [ ] `WASM` — Bound a pure verifier kernel and handle traps explicitly.
- [ ] `RELEASE` — Assemble platform-specific qualification and rollback evidence.
- [ ] `FARM` — Demonstrate throughput and recovery on a qualified printer set.
- [ ] `LAB` — Score an authorized corpus with an explicit failure taxonomy.
- [ ] `SITE` — Rehearse offline enrollment, revocation, restoration and rollback.

### E. Public interfaces and interoperability

- [ ] `BOUNDS` — Check bounded Rust validation and counterexamples.
- [ ] `MCP` — Expose enrolled operations to scoped agents.
- [ ] `SSE` — Test optional 3.2 live updates and polling fallback.
- [ ] `API_V1` — Score the first supported CLI, SDK, REST, MCP and local matrix.
- [ ] `ABI` — Test the real C99 client through child failure and a subsequent request.
- [ ] `WIT` — Test ownership, capabilities and resource release on a component host.
- [ ] `OBJECTS` — Publish immutable blobs with crash-safe reference handling.
- [ ] `STREAM` — Validate resumable v2 streams, descriptors and byte limits.
- [ ] `WATCH` — Deliver authenticated revision updates over UDS and WebSocket.
- [ ] `FLIGHT` — Reconstruct large typed geometry streams and verify their identity.
- [ ] `PARITY` — Run the full G13 matrix, including unavailable and negative cases.

### F. Experiments after baseline qualification

- [ ] `BULK` — Measure commit batching, profile routing and epoch rollover.
- [ ] `SLICERS` — Qualify new slicing engines and printer formats independently.
- [ ] `DEVICE` — Bound accelerator execution and detect device failure.
- [ ] `PROOF` — Compare GPU candidates with complete CPU coverage.
- [ ] `ADDITIVE` — Evaluate swept bead, direct solid slicing and placement.
- [ ] `GUEST` — Measure isolation and restore behavior on one host pair.
- [ ] `IMPLICIT` — Compare implicit and non-planar models to a known solid.
- [ ] `AXES` — Test multi-axis poses, machine limits and uncertainty.
- [ ] `EVIDENCE` — Demonstrate invalidation after simulated inspection changes.
- [ ] `FLEET` — Evaluate replicated job ownership under partition and restart.

## Reproduce the evidence

Run from Hiram. The native probes below use the existing Apple silicon OCCT build. They read only public fixtures. The baseline probe is expected to reproduce known defects on this revision.

```sh
make build-cam
python3 -B benchmarks/probe_primitives.py
python3 -B benchmarks/probe_verify.py --staging --expect baseline
python3 -B spec/models/operation.py
python3 -B spec/models/publication.py
python3 -B spec/models/geometry.py
python3 -B spec/models/deposition.py
python3 -B spec/models/replay.py --live
cargo test --frozen -p hiram-cam --lib native_analysis_matches_oracle_and_preserves_occurrences
cargo test --frozen -p hiram-orca --lib motion::tests

out=$(mktemp -d)
cc -std=c99 -Wall -Wextra -Werror docs/research/probes/client.c -o "$out/client"
"$out/client"
c++ -std=c++17 -Itarget/native/build/include/opencascade docs/research/probes/moments.cpp \
  $(find target/native/build -name 'libTK*.a') -framework Foundation -o "$out/moments"
"$out/moments"

python3 -B docs/forward-deployed/test_plan.py
python3 -B docs/forward-deployed/check_plan.py --target FIRST --details
python3 -B docs/forward-deployed/check_plan.py --target PHASE1 --after CONVERT HELD RECOVERY
python3 -B docs/forward-deployed/check_plan.py --target API_V1 --json
python3 -B docs/forward-deployed/check_plan.py --target G13
```

The planner simulates dependencies. It never dispatches a job or certifies completion. Save each measured run with source revision, build and fixture hashes, platform, settings, commands, results, failures and raw evidence. Do not count unknown or skipped cases as detections. Keep old authorities available for recovery on rollback.

[Technical research and limitations](docs/research/forward-deployed.md) · [API and binding decisions](docs/forward-deployed/api.md) · [Verification models](spec/models/README.md) · [Task register and release gates](docs/forward-deployed/README.md) · [Broader forward-deployed roadmap](FORWARD_DEPLOYED_PRD.md)
