# Forward roadmap readiness and technology decisions

[Product PRD](../../PRD.md) · [Task register](../forward-deployed/README.md) · [Methods by task](../forward-deployed/methods.md) · [Algorithms](forward-algorithms.md) · [Code audit](forward-deployed.md) · [Source roadmap](../../FORWARD_DEPLOYED_PRD.md)

**Recommendation, 27 December 2026.** Fund the first three demonstrations together. Show that a developer can export an approved STEP preview through one recoverable operation, a programmer can distinguish contact from an overtravel, and a print queue can recover a lost worker. All three use the existing worker architecture. A successful review stays held. Use those results to decide which broader profiles merit qualification.

## How much is prepared

The [baseline](forward-deployed.md#what-the-prd-audit-establishes) has three v1 workers, local job lifecycle and receipts, a restricted geometry corpus, a Go adapter for Orca and a Core review path at the tested revision. It lacks the public service, four generated SDKs, native client ABI and independent production FDM verifier. Staging, NC correctness and worker restart have reproduced failures. **Zero of 13 release gates have complete passing evidence.** The 65 planned outputs cover all 30 functional requirement IDs. Their checkboxes measure engineering acceptance separately from test and document coverage.

| Scope | Distinct tasks including prerequisites | What is gained | What stays open |
| --- | ---: | --- | --- |
| `FIRST` | 18 | `HELD`, `RECOVERY` and `CONVERT` together touch 8 of the 14 Phase 1 IDs. | Rights, packaging, release hosts, determinism, broader STEP and independent FDM coverage. |
| `PHASE1` | 40 | `RELEASE`, `FARM` and `API_V1` include the 18 above and touch all 14 Phase 1 IDs. | Full gates, customer deployments and Phase 2 dependencies inside the Phase 1 promises. |
| `PHASE1` plus `PARITY` | 48 | Add MODEL, OBJECTS, STREAM, ABI, WIT, WATCH, FLIGHT and PARITY. | Additional qualification, controller, GPU, deployment and research work. G13 still needs real transport runs. |
| `PHASE2` | 59 | Include LAB, SITE, CHAIN, SHADOW, ADDITIVE, BULK and their dependencies alongside the previous scope. | New evidence for five-axis motion, guests, implicit geometry, metrology and fleet publication. |
| `PHASE3` | 64 | Add AXES, GUEST, IMPLICIT, EVIDENCE and FLEET. | Scientific and deployment results must be independently reproduced. |
| Whole plan | 65 | Includes the optional SSE experiment, customer trials and frontier research. | Adoption, commercial rights, publication, funding and site approval require separate decisions. |

**Counting rule.** Take the union of transitive prerequisites, then intersect their FR tags with §6.1 of the original. Phase 1 includes LIC-1, RT-1–3, OS-1–3, GPU-1, CAM-1, FDM-1–2 and API-1–3. Phase 2 includes RT-4–5, OS-4–5, GPU-2–3, CAM-2–3, FDM-2–3 and API-4–5. Phase 3 includes RT-6, OS-6, GPU-4, CAM-4 and FDM-4. FDM-2 spans two phases, giving 14 + 12 + 5 − 1 = 30. Early work also touches later requirements such as retry semantics for RT-5 and Linux isolation for OS-5. A tag indicates contribution. It gives no fraction of effort or shipping confidence.

### Work that changes the original schedule

| Roadmap risk | Decision needed before reporting success |
| --- | --- |
| G1–G3 and the six P0s | Map P0-1 to PACK/PINS, P0-2 to SPACE/HANDOFF, P0-3 to FENCE/ZIP, P0-4 to LINE/ARC, P0-5 to QUOTAS/MODAL/PLATE/FARM, P0-6 to HOST/IO/EVENT/RECOVERY. Record every target host separately. The failed [Orca restart](forward-deployed.md#live-orca-recovery-failed) remains blocking. |
| G4 in Phase 1 | HELD is restricted to v1. Pull forward the relevant MODEL and DIALECT work for FTC 09 and rapid/cycle semantics, or explicitly defer that part of the gate. The planner's G4 scope also includes the later LAB trial. |
| G5 and the promised edition 4 publication | The [CTC 03 input](forward-deployed.md#native-ap242-associations) is edition 2. Six source datum definitions and 26 imported labels measure different things. Obtain rights and reviewed edition 4 associations before using that title. |
| G6 and the farm pilot | Seven examples appear in the original ten-class gate. Approve the [expanded ten](../forward-deployed/README.md#release-gates) and independent labels. One dialect cannot establish Marlin, Klipper and Bambu coverage. |
| G7–G9 | Specify the transfer timing boundary, exact replay versus cross-build parity and the authority of the CPU checker. New jobs carry distinct identities. Keep literal receipt equality open until the criterion is resolved. G8's guest matrix depends on later GUEST work. |
| G10–G12 | Secure controller traces, metrology, target GPUs, machine models, representative assemblies and independent reference outputs. Run segregated experiments with fixed resource budgets. |
| G13 across two phases | Establish the four 3.1 clients first. Freeze v2 vectors and test C99, WIT and real streaming before claiming full parity. A v1 review cannot close G13. |

## Readiness by requirement

Use the original ID with `--target` to expand a row into the full sequence. Each row identifies the strongest relevant starting evidence or the absence of a tested implementation. The named task is one useful next result. See the [source audit](forward-deployed.md#what-the-prd-audit-establishes), [execution traces](../../spec/models/README.md) and [public interface trials](../forward-deployed/api.md) for the evidence boundaries.

| Requirement | Starting point | Next result to inspect |
| --- | --- | --- |
| FR-LIC-1 | AGPL workspace and distinct packaging paths | RIGHTS · Reconcile every distributed component and right to distribute. |
| FR-RT-1 | Third large upload blocked with zero live input links | SPACE · Three sequential admissions plus a protected re-put race. |
| FR-RT-2 | CAM quota policy, Orca recount and a single SQLite writer | QUOTAS · Forced capacity failures leave terminal records and old reads available. |
| FR-RT-3 | Blocking socket service, polling and full artifact buffers | IO · Six stalled peers with bounded bytes and measured lookup latency. |
| FR-RT-4 | Inline storage and a single-object publication model | OBJECTS · No committed reference loses its bytes across the crash matrix. |
| FR-RT-5 | Local v1 snapshots and a bounded Watch model | STREAM · Resume verified bytes after interruption and reconcile missed revisions. |
| FR-RT-6 | Local authority and an abstract epoch register | FLEET · Demonstrate stale-owner rejection under actual partitions. |
| FR-OS-1 | Large unified image and standalone CAM build | PACK · Matched binary comparison with an explicit image selection. |
| FR-OS-2 | Lock inheritance and a timed-out restart | FENCE · Trace trusted lock ownership and prove descendant exit before reclaim. |
| FR-OS-3 | Same-build replay with platform differences and timing fields | PORTABLE · Versioned numerical vectors and preserved original reports. |
| FR-OS-4 | Native verifier and Unix-dependent runtime | WASM · Metered compute-only guest with native differential results. |
| FR-OS-5 | Process and per-file controls without a qualified host matrix | HOST · Measured aggregate isolation and teardown on a declared Linux profile. |
| FR-OS-6 | No qualified single-use guest | GUEST · Matched fresh and restored runs with resource and leakage tests. |
| FR-GPU-1 | Live contact and travel defects, restricted rational controls | LINE · Continuous strict threshold checks against independent witnesses. |
| FR-GPU-2 | Three-cell enclosure check and memory arithmetic | PROOF · Detect a deliberately omitted accelerator interval. |
| FR-GPU-3 | No qualified accelerator process | DEVICE · Driver-loss, resource and fallback report per device. |
| FR-GPU-4 | No qualified simultaneous-axis sweep | AXES · Bound deviations against independent poses and stock. |
| FR-CAM-1 | Four approved STEP models and unresolved CTC 03 datum associations | XDE · Reviewed source-to-occurrence face links. |
| FR-CAM-2 | Restricted external three-axis programs and box material policy | MODEL · Real model binding with bounded deviations and coverage. |
| FR-CAM-3 | Existing held review and planned generation packages | CHAIN · A changed predecessor invalidates dependent operations. |
| FR-CAM-4 | No trusted learned-feature or inspection path | EVIDENCE · Reject false proposals and mismatched simulated readback. |
| FR-FDM-1 | Package inspection and a rational chord control | MODAL · Independent firmware trace, including resets and unsupported commands. |
| FR-FDM-2 | Approved A1 mini workflow with a recorded deadline miss | FARM · Matched thread, profile, deadline and second-printer results. |
| FR-FDM-3 | STEP analysis and 3MF slicing operate separately | ADDITIVE · Direct sections, volume checks and verified placement. |
| FR-FDM-4 | No qualified implicit or curved-layer solver | IMPLICIT · Bounded expression and full nozzle trajectory trials. |
| FR-API-1 | Independent v1 readers and an isolated schema emission probe | WIRE · Preserve both frozen corpora under one type catalog. |
| FR-API-2 | Orca HTTP adapter and live STEP replay through stdio | ROUTE · Recover one bound job after lost replies and deployment changes. |
| FR-API-3 | Existing CLI without four generated clients and MCP parity | CLIENTS · Cross-language retrieval of the same verified result. |
| FR-API-4 | Synthetic C99 child-failure check | ABI · Compile the real header and recover after a worker crash. |
| FR-API-5 | Snapshot lookup and a finite cursor-ordering model | WATCH · Authenticated session, loss, bounded buffering and recovery. |

## Library selection and experiments

The [vendored build](../../.cargo/config.toml) and [lockfile](../../Cargo.lock) already provide Rust serde 1.0.229, serde_json 1.0.154, libc 0.2.191, memmap2 0.9.12 and roxmltree 0.20.0. Record the actual system SQLite and libarchive versions separately. Preserve the OCCT 8.0.1 and OrcaSlicer 2.5.3 controls. New libraries below are candidates. For each, record exact version or commit, checksum, enabled features, transitive native requirements, supported targets, notices, source distribution, footprint and an offline rebuild. Compare against the current implementation on identical fixtures before changing a default.

### WIRE through PARITY

- **Contract.** Start with the proposed pure Rust `crates/wire`. Retain independent Go readers as conformance oracles. Compare schema extraction against custom validation, missing versus null, duplicate fields, integer ranges, role cardinality, discriminated variants, binary lengths and unknown fields. [Kani](https://model-checking.github.io/kani/tutorial-loop-unwinding.html) is a candidate for the bounded Rust subset. Keep the state models separate from memory and arithmetic proofs.
- **Server.** Prefer axum/Tokio with explicit utoipa version selection for the pilot. [The emission probe](../forward-deployed/api.md#emission-experiment) used utoipa 6.0.0, utoipa-gen 6.0.1 and serde_json 1.0.157 outside the workspace. Resolve dependency and vendoring differences before adoption. The inspected [Dropshot emitter](https://docs.rs/dropshot/latest/src/dropshot/api_description.rs.html#678) selects 3.0.3. Preserve 3.1 at both discovery paths and use a separate [3.2 SSE description](https://spec.openapis.org/oas/v3.2.0.html#special-considerations-for-server-sent-events). Polling remains the recovery baseline.
- **Clients.** [Progenitor](https://github.com/oxidecomputer/progenitor/blob/main/README.md) documents 3.0.x input. Trial a 3.1-capable Rust generator such as [spargen](https://docs.rs/spargen/latest/spargen/) before selection. Test [openapi-python-client](https://github.com/openapi-generators/openapi-python-client), [oapi-codegen 2.8](https://github.com/oapi-codegen/oapi-codegen/discussions/2478) and [openapi-typescript](https://openapi-ts.dev/introduction) with a typed HTTP client. Regenerate twice offline, compile, interrupt an actual response, resume in another language and verify raw roles. Reject silent downconversion and untyped fallbacks. Record event support separately.
- **Transports.** Start with JSON control frames and length-bounded binary bodies. Trial CBOR and BSON on the same vectors for numeric range, canonical interpretation, memory, copies and p95. Defer Cap'n Proto until profiling justifies another schema projection. Use scoped MCP stdio, versioned WIT resources and cbindgen for an opaque C client. Keep authentication and worker binding in one router. Apply the [interoperability tests](../forward-deployed/api.md#scoring-g13) to each binding, including exact reconstruction through Arrow Flight.

### Durable runtime and scale

**SQLite first.** Reproduce the [index regression](forward-deployed.md#measure-sqlite-and-dispatch-changes-separately) on each target. Use the current FULL writer as control. Vary one parameter at a time across statement reuse, 1/4/8 short read connections, 4/16 KiB pages, cache, mapping and maintenance. Eight suggested 64 MiB caches alone can target 512 MiB. A 256-page maintenance step at 16 KiB represents 4 MiB of pages. Measure resident and virtual memory separately. Inspect [PRAGMA behavior](https://www.sqlite.org/pragma.html) and [WAL checkpoint constraints](https://www.sqlite.org/wal.html) before changing policy. A size limit after reset cannot cap active growth under a pinned reader.

**Capacity.** G2 requires at least 4,000 MiB of distinct payload in 60 seconds, about 66.7 MiB/s, plus hashing and journal writes. Use the storage adapter for oversized cases and separately score real profile limits. For G7, reading 2 GiB in under 20 ms implies over 100 GiB/s even before copying, validation or durable publication. Benchmark a pre-positioned descriptor, same-volume clone, full stream and durable admission separately. Compare inline cutoffs around 128 KiB, group sizes 1/8/64, checkpoint stalls and tail latency. A batch of 64 transitions has one durable commit.

**Authority.** Begin with a single local owner and immutable storage. Compare sharding only when that baseline misses a measured workload. [Raft](https://raft.github.io/raft.pdf) is a reference for replicated agreement. A separate control plane needs a fenced publication condition in the data plane too. Require demonstrable correct recovery before adopting VSR, a new log or an alternate database. Evaluate [REAPI action-cache semantics](https://github.com/bazelbuild/remote-apis/blob/main/build/bazel/remote/execution/v2/remote_execution.proto) against Hiram's stricter provenance requirements. No cache entry grants access to another principal's evidence.

### Host and engine isolation

| Boundary | First experiment and rejection rule |
| --- | --- |
| Packaging and provenance | Use [CycloneDX](https://github.com/CycloneDX/cyclonedx-rust-cargo/blob/main/cargo-cyclonedx/README.md) plus an independent linked-object and installed-file inventory. Compare slim and bundled builds of the same revision. [fs-verity](https://docs.kernel.org/filesystems/fsverity.html) identity needs a distinct field from raw file SHA-256. Refuse a changed subordinate binary or preset. |
| Archive handling | Isolate existing libarchive first, then compare a bounded [Rust ZIP reader](https://docs.rs/zip/latest/zip/read/struct.ZipArchive.html) with the same XML and relationship policy. Require a complete dependency audit before claiming no unsafe code. Reject ambiguous paths, excessive expansion and incomplete output. |
| Native host | Probe [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), namespaces, filesystem policy and [Landlock](https://docs.kernel.org/userspace-api/landlock.html) at launch. Verify aggregate resources, descendants, storage and network on each OS. A Windows [Job Object](https://learn.microsoft.com/en-us/windows/desktop/ProcThread/job-objects) trial must include breakaway, handle inheritance and a separate access policy. |
| Portable verifier | Measure startup, per-call fuel, wall time, guest and host allocation under [Wasmtime limits](https://docs.wasmtime.dev/api/wasmtime/struct.StoreLimitsBuilder.html). Compare each needed [CORE-MATH function](https://core-math.gitlabpages.inria.fr/faq.html) against reference boundary values and inspect imports. Pin compiler flags on native OCCT and bridge separately. |
| Guests | Compare a fresh Linux guest with [Firecracker snapshots](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) and a separate [Apple Virtualization](https://developer.apple.com/videos/play/wwdc2023/10007/?time=298) pilot. Preserve image provenance, refresh per-instance identity and discard writable layers. Restoring a clean guest on two hosts does not guarantee identical numerical outputs. |
| Accelerator | Prototype [wgpu](https://github.com/gfx-rs/wgpu) on real Metal and Vulkan devices. Only trial native APIs after measuring a limitation. Probe actual device memory accounting and driver support, enforce buffer caps and measure timeout recovery. Restrict to dedicated devices when tenant separation is unproven. Keep CPU-only execution. |

### Geometry and fabrication

- **CAM.** Reuse [OCCT XDE](https://occt3d.com/dev/doc/refman/html/class_s_t_e_p_c_a_f_control___reader.html) and the existing [CAM research](cam-programming.md). Trial [Clipper2](https://angusj.com/clipper2/Docs/Overview.htm) for planar operations after fixing units and scaling. Controller compensation requires independent traces. Treat [CamCraft](https://github.com/NeoTech/Camcraft) as a shadow producer. Compare independent import and exact posted trajectories. Treat [AAGNet](https://github.com/whjdark/AAGNet) predictions as proposals. Use [QIF](https://qualityinformationframework.github.io/) for a schema-checked inspection fixture with separately verified identifiers.
- **FDM.** Compare approved Orca text and [binary G-code](https://github.com/prusa3d/libbgcode/blob/main/doc/specifications.md) by decoded semantics. Test preset inheritance, process thread counts, multi-body validity, self-intersections, manifold edges and orientation before comparing speed. A single Euler count cannot certify a mesh. [CuraEngine](https://github.com/Ultimaker/CuraEngine/blob/main/conanfile.py) declares AGPL and [ORNLSlicer](https://github.com/ORNLSlicer/ORNLSlicer/blob/develop/docs/reference/licenses.md) lists GPLv3. Review each pinned artifact independently.
- **Volumetric work.** Start with the [3MF extension release](https://github.com/3MFConsortium/spec_volumetric/releases) and a bounded CPU expression interpreter. [MPR](https://github.com/mkeeter/mpr) illustrates interval evaluation for rendering. [NanoVDB](https://www.openvdb.org/documentation/doxygen/NanoVDB_FAQ.html) uses static topology. Benchmark rebuilds before choosing it for changing stock. Require the [independent coverage and conservation checks](forward-algorithms.md) for every acceleration path.

## Forward deployments

Before any trial record the site's permitted data, known references, host, software inventory, current workflow, retention, owner and pass criteria. Start with public controls. Keep raw files and results at the site. Report time saved per accepted review, blocked cases, manual intervention and unsupported coverage alongside throughput. The original week-one promises are trial targets once their required profiles exist.

| Pilot | First useful handoff | Required evidence for the full original trial |
| --- | --- | --- |
| AI or CAM lab | Replay the same held evaluation from Python and an agent. Supply per-check reasons and reference witnesses. | LAB plus qualified v2 inputs, isolation and transport. Freeze 1,000 authorized rollouts. Report verify p95 <50 ms, zero host OOMs and coverage by part family. No credit for unknown or failed jobs. |
| Farm or quoting | Show RECOVERY and PLATE on an approved printer before expanding intake. | FARM, GEOMETRY, added profiles and storage. Measure 500 distinct parts with zero spurious lockouts, >150 jobs/min and every labeled defect caught. Separate successful slicing from accurate DFM findings. |
| Regulated facility | Deliver a site-specific installation, operation and restore protocol with the immutable inventory. | SITE and QA review. Execute 100 pinned trials with restart, interruption, profile drift and signed archive checks. Record deviations and approvals under the customer's quality system. |
| Offline machining | Demonstrate HELD with redacted fixtures and no path to machine actuation. | SITE, CHAIN, DIALECT and PROOF on the requested host. Score ten authorized programs and 25 independent defects, zero misses, ≤25 µm reference deviation, and audited data boundaries. |

Use the site's intended-use and risk assessment with [FDA software assurance guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/computer-software-assurance-production-and-quality-management-system-software). Determine assessment scope under [32 CFR 170.19](https://www.law.cornell.edu/cfr/text/32/170.19) and applicable export conditions under [22 CFR 120.54](https://www.law.cornell.edu/cfr/text/22/120.54) with qualified reviewers. These sources do not establish a universal cloud ban or certify a product. Map any applicable aerospace, electronic record or medical standard to the specific site and edition before making a claim.

## Research exchanges and decisions

These are prospective requests derived from §5. No affiliation, access to unpublished data, benchmark rights or agreement is assumed.

| Proposed collaborators | Ask for | Reproducible output and task |
| --- | --- | --- |
| NIST | [PMI reference definitions](https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0) and applicable [AM Bench data](https://www.nist.gov/ambench/direct-am-bench-data-links-and-referencing-guidance) with process and edition labels | LABELS/XDE association truth set. Qualify only matching materials and processes for ADDITIVE. |
| ORNL MDF | Redistributable headless builds, settings and representative commands | SLICERS adapter with command parity and unsupported LFAM/DED report. |
| Georgia Tech | Independent five-axis swept stock and reference engagement cases | PROOF/AXES report by tool, deviation and memory. |
| RWTH Aachen and TU Dortmund | Matched removal, clamping and frame data | CHAIN/AXES comparison with uncertainty and omitted-candidate controls. |
| Michigan and Penn State | Paired thermal, vibration, distortion and process observations | ADDITIVE/AXES error intervals on held-out builds. |
| CMU and Wisconsin–Madison | Non-manifold surfaces and reviewed inside/outside ambiguity | MODEL comparison of distance bounds, disagreements and unknowns. |
| Manchester, Cambridge IfM and Sheffield AMRC | Curved layers, placement and machine envelope examples | IMPLICIT pose replay with independent interference checks. |
| Ibaraki, HUST and KAIST | Engagement traces, feature proposals and revision correspondences | AXES/EVIDENCE false acceptance and ambiguity reports. |

**D1–D6 review packet.** D1 needs source ownership, distribution and relink evidence per artifact. The [workspace license](../../Cargo.toml) persists in a slim build. D2 needs signed Linux and notarized macOS matrices plus separate Windows evidence. D3 needs CPU versus device accuracy, isolation and cost. D4 needs an independently verified shadow producer. D5 needs a publishable benchmark and an eligible funding route. D6 needs a versioned operation catalog, generated SDK trial and C host test. For an offline entitlement proposal, test signed inventory, expiry, clock uncertainty, revocation imports and recovery-only access without network dependency.

**Funding check.** [NSF 26-510](https://www.nsf.gov/funding/opportunities/small-business-innovation-research-small-business-technology/nsf26-510/solicitation) requires a Project Pitch and invitation for a Phase I proposal. Prepare a research question, technical risk, evidence, customer need and eligibility check first. [NSF's notice for 24-525](https://www.nsf.gov/funding/opportunities/fm-future-manufacturing/updates/119854) says the program no longer accepts proposals. [America Makes](https://www.americamakes.us/our-focus/open-project-calls/) listed no active project calls at review. Recheck live opportunities before planning submissions. No specific open defense topic, award, partner, market size, pricing or sales cycle is verified here. Treat the commercial figures as hypotheses until supported by authorized quotes and pilot results.
