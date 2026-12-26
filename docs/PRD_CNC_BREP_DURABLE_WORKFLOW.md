# CNC, B-Rep & Durable CAM with Hiram — PRD & Technical Implementation Plan

> **[Start with HANDOFF.md](../HANDOFF.md)** for the worker implementation order and the Faenor integration contract. Core code links refer to the audited revision and may require repository access. Paths in C01–C30 are relative to Faenor Core. H01–H04 belong to this repository.
>
> **Status** · Proposed for Product & Engineering Review · 26 December 2026 · Faenor Core `1e0e92f` (schema 4). Coordinate the next migration with the multi-site plan (`docs/PRD_MULTI_SITE_MFG_CELL_NETWORKING.md` in Core).
>
> **Scope:** Extend Faenor Core's zero-CGO single-binary topology, [Hiram durable workers](#13-hiram-durable-manufacturing-workers), DBOS durable workflows, NATS JetStream (`FAENOR_FLOOR` + KV) event fabric, Gate 0 design intent, subtractive pricing/routing, multi-role B2B CRM, and machine driver hub to support **3-axis, 3+2 indexed, and simultaneous 5-axis CNC machining** with authoritative **B-Rep geometry analysis**, **`camcraft.cc` (`NeoTech/Camcraft`)** headless CAM/simulation/posting, **BYO-CAM interoperability**, **all five shop-floor CNC controller classes**, and **fail-closed ITAR / EAR / CUI export-control fencing**.
>
> **Related PRDs & Design Docs:**
> [Manufacturing Commerce PRD](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/PRD_MANUFACTURING_COMMERCE.md) · [Enterprise MRP & Finance PRD](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/PRD_ENTERPRISE_MRP_FINANCE.md) · [Gate 0 FDM Intent](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/README.md) · [Orca Worker Technical Plan](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/technical-plan.md) · [Orca Worker Handoff](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/worker-handoff.md) · [Shop Network](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/network.md) · [Integrations & Event Routing](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/integrations.md) · [Pricing & Stock](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/pricing.md)

---

## 1. Executive Summary & Confirmed Product Decisions

[**Hiram**](https://hiram.sh/) brings the existing OrcaWorker project and the new CNC workflow together under one open-source project for durable manufacturing workers. Its first two integrations are **Hiram FDM** for OrcaSlicer through the Hiram Orca worker and **Hiram CAM** for CNC geometry analysis and optional CAM programming. Shops can install either or both. Faenor Core stays a single Go binary (`CGO_ENABLED=0`) and exposes each worker as a separate integration.

The existing [Orca Worker shadow probe](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/shadow-probe.md) demonstrates local IPC, pinned packs, restart recovery and verification on synthetic FDM inputs. Hiram will reuse those mechanisms. Each process needs its own evidence before accepting customer data or authorizing production. [Section 13](#13-hiram-durable-manufacturing-workers) defines the worker deliverables and compatibility requirements.

### Confirmed Architectural Decisions

1. **Dot-Lexical Identity Everywhere (Zero Colons in NATS/KV):**
   - NATS JetStream KV maps keys onto `$KV.<bucket>.<key>` and strictly forbids `:` (`[-/_=.a-zA-Z0-9]` only). Official NATS clients reject colon-delimited keys client-side.
   - Adopt dot-delimited hierarchical process paths (`mfg.fdm`, `mfg.laser`, `mfg.cut`, `mfg.cnc.mill.3axis`, `mfg.cnc.mill.3plus2`, `mfg.cnc.mill.5axis`, `mfg.cnc.turn`) as values carried through SQLite, JSON, DBOS and ABI calls. Use the bounded event types in section 5 for JetStream subjects. Keep worker keys opaque and compatible with the v1 identifier rules.
2. **Hiram CAM with independent analysis and programming capabilities**
   - **B-Rep and DFM (`analyze.v1`).** Use Open CASCADE (OCCT) and the Analysis Situs attributed adjacency graph (AAG) to normalize STEP AP203/214/242 units, read supported semantic PMI and GD&T, identify machinable features and generate face-indexed `.glb` previews. Advertise only validated features. Missing coverage, ambiguous units or conflicting drawings require operator review.
   - **Stage 2 (`cam.v1` — `camcraft.cc` / `NeoTech/Camcraft`, Apache 2.0):** Pinned Rust CAM worker (`crates/motion`, `crates/cl`, `crates/sim`, `machine/judge.rs`, `crates/post`, `camcraft-nclint`) for shadow/assisted toolpath generation, toolpath-based cycle-time estimates, solid stock & fixture collision verification, and controller-specific `.nc` posting.
   - **BYO-CAM.** Shops using Fusion, Mastercam, ESPRIT or NX can submit external NC files and setup sheets without installing CamCraft. Apply the same evidence and release requirements in section 9 to external and generated programs.
3. **Hybrid WebUI / Client-Side Strategy (Thin Embedded 3D Viewer + Optional Operator-Only WASM Studio):**
   - **Default Customer & Operator UI:** Embed a thin (~150 KB gz, offline-bundled via Bun) Three.js WebGL viewport styled with Faenor's Helix Mono tokens ([`DESIGN.md`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/DESIGN.md)) rendering server-generated **B-Rep face-indexed `.glb` + `faces.json`** for click-to-bind Gate 0 tolerances, DFM heatmaps, and orthographic sections. Keep 100% of geometry/quoting/DFM authority on the server.
   - **Optional Operator-Only CAM Studio:** Lazy-load `CamCraft`'s `wasm32-unknown-unknown` (`eframe`/`egui-wgpu`) build **only** behind an authenticated `/admin/cam/studio/{caseId}` route served from the verified Hiram CAM pack (never bundled into base Core or customer storefronts). Every saved `.camproj` revision triggers mandatory server-side re-verification.
4. **Unified `mfg_*` domain model**
   - Generalize [docs/fdm-intent/proposal.sql](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/proposal.sql) into process-agnostic `mfg_*` tables (`mfg_cases`, `mfg_intent_revisions`, `mfg_feature_bindings`, `mfg_plans`, `mfg_requests`, `mfg_worker_bindings`, `mfg_artifacts`, `mfg_decisions`, `mfg_releases`, `mfg_starts`, `mfg_inspections`, `mfg_worker_packs`, `mfg_qualifications`) alongside `ModeCNC`, `job_operations`, billet/lot stock fields, Customer Part Master, and classification records in one reviewed migration.
5. **All Five CNC Controller Classes + Verified DNC Staging (Never Remote Cycle Start):**
   - Support **MTConnect** (Haas NGC, Mazak, Okuma, DMG Mori, Hurco, Makino), **OPC-UA UMATI 40501** (Siemens SINUMERIK, Heidenhain TNC, modern Fanuc/Hermle), **LinuxCNC / PathPilot** (Tormach, PocketNC), **grblHAL / FluidNC** (Makera Carvera, prosumer mills), and **Fanuc FOCAS** via an optional local edge adapter — keeping Core 100% `CGO_ENABLED=0`.
   - CNC dispatch ends at verified DNC staging. The machinist signs the setup checklist and starts the cycle at the control. Core binds a run only after reconciling the evidence in section 9.
6. **Fail-Closed ITAR / EAR / CUI Account Fencing:**
   - Establish the applicable controls at intake. Carry all restrictions across design versions, quotes, jobs, artifacts and derived data. Block unsupported storage, access and egress paths before admitting controlled work.

---

## 2. Research Findings: `camcraft.cc` & CNC Ecosystem Positioning

### Project Name Disambiguation

> [!WARNING]
> Two distinct open-source Rust projects share the name **CAMCraft** (plus an unrelated precision machining company, Camcraft Inc. at `camcraft.com`):
> - **`camcraft.cc` → `github.com/NeoTech/Camcraft` (Apache License 2.0):** Clean-room, HSMWorks-inspired **2.5D / 3-axis / 3+2 / 5-axis / turning / mill-turn B-Rep CAM** built on Rust + Flecs ECS + `egui`/`wgpu`. **This is the optional programming engine for Hiram CAM.**
> - **`camcraft.net` (Halyard Analytics LLC, MIT/Apache-2.0):** Small-shop **2D/2.5D CNC router & laser CAM** (`camcraft inspect/generate/simulate/view/plan/quote`, DXF/SVG → `.ngc` & LightBurn `.lbrn2`). Relevant only as a reference for sheet/router/laser nesting, not 3D/5-axis metal machining.

### Technical Assessment of `camcraft.cc` (`NeoTech/Camcraft`)

| Dimension | Finding | Engineering Implication for Faenor |
| --- | --- | --- |
| **License** | [CamCraft publishes under Apache 2.0](https://github.com/NeoTech/Camcraft/blob/main/README.md#license). | Review the license, notices and distribution terms of each bundled component, including native libraries and posts. |
| **Crate Architecture** | Modular Rust workspace: `crates/tools` (tool laws), `crates/motion` (2D/3D/drilling/`src/multiaxis`/turning), `crates/cl` (`cl/pose.rs` Cutter Location IR), `crates/sim` (stock verification), `crates/post` (`.cps`-style post engine + `camcraft-post` CLI), `crates/app` (`.camproj`, `machine/judge.rs`, `mcp/tools.rs`), `crates/gpu` (`wgpu`), `crates/ui` (`egui`), `camcraft-cli` (`sim-job`), `camcraft-nclint`. | Integrate the pinned build through a Hiram CAM adapter and prove the headless path on the target platform. |
| **Multi-Axis & Kinematics** | 2.5D, 3-axis, 4-axis rotary, **3+2 indexed**, **simultaneous 5-axis** (contour, swarf, multi-axis finishing), turning, probing; Haas NGC (`G254`/`G255` DWO, `G234` TCPC, `G93` inverse-time, `M10`–`M13` brakes, TR160/TR210/TRT100/UMC-500), Fanuc, Heidenhain, Siemens, Mazak, LinuxCNC, Tormach, Carvera, grblHAL. | Directly aligns with Faenor's target shop floor and multi-axis routing goals. |
| **Safety verification** | CamCraft includes checks in `machine/judge.rs`, `crates/sim` and `camcraft-nclint`. | Record what each check covers. Require independent review of the final posted NC program and [machine-specific simulation and dry runs](https://github.com/NeoTech/Camcraft/blob/main/README.md) before production. |
| **Pre-1.0 Maturity & Caveats** | Pre-1.0. Record the exact [release](https://github.com/NeoTech/Camcraft/releases) and source revision used for each qualification. Documented caveats include STEP `LENGTH_UNIT` scaling edge cases (meter/inch imports), secondary-pass engagement angle edge cases, tight-pocket holder clearance checks, and broken native file dialogs in its `wasm32` shell. | **Motivates our two-stage design:** rely on OCCT + Analysis Situs for authoritative B-Rep/DFM quoting (`analyze.v1`), pin exact `CamCraft` commits/manifests behind a versioned adapter (`cam.v1`), require independent `.nc` verification, and gate physical 3-axis → 3+2 → 5-axis rollout behind FAI trials. |

### Why Both B-Rep and `CamCraft` Matter

| Stage | Authoritative B-Rep (`OCCT` + `Analysis Situs` AAG) | `CamCraft` (`camcraft.cc`) |
| --- | --- | --- |
| **Quoting & DFM** | Target 1–5 seconds for a defined single-part STEP corpus. Publish the fixtures, hardware, supported features, latency distribution and review rate. | Keep analysis available when CamCraft is absent or its probe fails. |
| **Cycle time** | Label material removal estimates as provisional. | Compare cutting, travel, tool change and setup estimates with recorded machine times by operation before using them to price work. |
| **Verification & Posting** | Cannot simulate solid stock removal or post machine G-code. | Verifies tool/holder/fixture/kinematics (`crates/sim`, `judge.rs`, `nclint`) and posts `.nc` (`crates/post`) under Apache 2.0. |

---

## 3. CNC & CAM File Ecosystem: 3-Axis, 3+2 Indexed & Simultaneous 5-Axis

Today [`internal/geometry/geometry.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/geometry/geometry.go) supports meshes (`.stl`, `.3mf`, `.obj`), 2D vectors (`.svg`, `.dxf`), and rasters (`.png`, `.jpg`) in pure Go. CNC introduces **multi-artifact design packages** and **machine-coupled outputs**:

### Input, Intermediate & Output Artifacts

| Artifact Tier | Formats | Core Ownership & Handling |
| --- | --- | --- |
| **Customer Design Package (Inputs)** | **Primary B-Rep:** STEP AP203/AP214/**AP242** (`.step`, `.stp`), IGES (`.igs`, `.iges`), SolidCraft (`.sc`).<br>**Co-Primary 2D Drawing:** **PDF** (GD&T, title block, alloy/temper, `Ra`, threads, certs), DXF.<br>**Fallback Mesh:** `.stl`/`.obj`/`.3mf` (auto-flagged for manual review on precision CNC). | Stored as linked immutable `document_versions` in [`internal/documents/vault.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/documents/vault.go). STEP + PDF drawing form one revisioned case package; AP242 Semantic PMI and PDF callouts cross-checked during Gate 0. |
| **Pinned Worker Configs (Intermediate)** | `.camproj` (setups, stock, fixtures, operations), **CLData / Cutter Location IR** (`X,Y,Z,I,J,K`), **Tool & Holder Assemblies** (ISO 13399 / JSON: flute length, stickout, shank, holder 3D profile, SFM/chip-load tables), **Machine Kinematics & Post Pack** (`.cps` / `camcraft-post` config). | For generated programs, pin 6 SHA-256 digests (`worker`, `brepPack`, `camPack`, `postPack`, `kinematics`, `toolLibrary`) per machine qualification. Never supplied by browser requests. |
| **Posted Production Package (Outputs)** | ISO 6983 G-code per setup (`.nc`, `.tap`, `.ngc`, `.mpf`, `.h`), **Setup Sheet** (JSON/PDF: stock billet, WCS datum, fixture ID, tool list/stickout), **Verification Report** (cycle time, gouge/collision verdicts, `judge.rs` & `nclint` results), **Renders** (orthographic + stock-deviation heatmaps). | Archived privately under `data/cam/objects/` after independent `ncverify` inspection and before worker `Ack`. Never exposed through public upload routes. |

### 3-Axis vs. 3+2 Indexed vs. Simultaneous 5-Axis Matrix

| Process Path | Controller Codes & Features | Key Verification & Safety Gates | Routing & Commercial Profile |
| --- | --- | --- | --- |
| **`mfg.cnc.mill.3axis`** | Single Z-down WCS (`G54`–`G59`) per setup; canned drilling/tapping (`G81`–`G84`); 2.5D adaptive/pocket/contour + 3D surfacing. | Multi-flip setups (**Op 10, Op 20, Op 30**); vise/soft-jaw clearance; datum stackup across flips; deep-pocket L:D chatter. | Lowest machine hourly rate; setup/fixture cost scales linearly with part flip count. **First CAM automation target.** |
| **`mfg.cnc.mill.3plus2`** | Tilted Working Plane / DWO: **`G68.2`** (Fanuc), **`G254`/`G255`** (Haas DWO), **`CYCLE800`** (Siemens), **`PLANE SPATIAL`** (Heidenhain) + rotary brakes (**`M10`/`M11`**, **`M12`/`M13`**). | Safe clearance-sphere retract before indexing; trunnion/table/spindle collision during rapid index transitions; rotary travel limits. | **Highest ROI upgrade:** collapses 4–6 manual 3-axis setups into 1–2 setups with tighter cross-face GD&T. **Second CAM target.** |
| **`mfg.cnc.mill.5axis`** | Tool Center Point Control (**TCPC/RTCP**): **`G43.4`/`G43.5`** (Fanuc), **`G234`** (Haas), **`TRAORI`** (Siemens), **`M128`/`FUNCTION TCPM`** (Heidenhain). Track [G93 inverse-time feed](https://www.haascnc.com/content/dam/haascnc/en/service/manual/operator/english---mill-ngc---operator%27s-manual---2025.pdf#page=420) separately from [tool center point control](https://www.haascnc.com/content/dam/haascnc/en/service/manual/operator/english---mill-ngc---operator%27s-manual---2025.pdf#page=448). | **Extreme crash stakes ($25k–$150k+):** gimbal-lock **singularities** near rotary zero, rotary unwind/rewind limits, continuous shank/holder/head/fixture gouging, controller smoothing (`G187`/`G05.1`/`CYCLE832`). | **Strictly operator-assisted (never lights-out auto-posted).** Requires per-serial-number machine post qualification, full kinematic simulation, and mandatory physical dry-run + FAI. |

---

## 4. Target System Topology & Hiram Protocol

Faenor connects to each installed Hiram worker over its own peer-UID-authenticated Unix socket or a managed stdio pipe during local development. Each worker has a separate journal and authority.

```mermaid
flowchart LR
  subgraph Clients["Customers, Agents & Operators"]
    Portal["Storefront & Portal (STEP + PDF + Thin 3D WebGL)"]
    MCP["Buyer MCP / CLI / OpenAPI"]
    Ops["Operator Console (Datastar SSE + Optional CamCraft WASM Studio)"]
  end

  subgraph Core["Faenor Core Single Binary (CGO_ENABLED=0)"]
    API["Unified ABI & Service Layer"]
    Fence["ITAR / EAR / CUI Egress Fence"]
    CRM["CRM, Quotes, POs, Part Master & Vault"]
    SQL[("Site SQLite + Outbox + DBOS")]
    NATS["Embedded NATS JetStream (FAENOR_FLOOR + faenor_mfg KV)"]
    WF["DBOS Durable Workflows (cam.analyze / cam.program / cam.verify)"]
    IPC["Go IPC client (internal/workeripc, internal/orca, internal/cam)"]
    DRV["Machine Drivers Hub (MTConnect / OPC-UA / LinuxCNC / grblHAL / Fanuc Edge)"]
  end

  subgraph Workers["Hiram · independent local Rust workers"]
    OW["Hiram Orca · OrcaSlicer"]
    CW["Hiram CAM · OCCT and AAG · optional CamCraft"]
  end

  subgraph Floor["Shop Floor LAN / VLANs"]
    FDM["FDM / Laser Machines (MQTT + FTPS)"]
    CNC["3-Axis, 3+2 & 5-Axis CNC Mills (Read Telemetry + Verified DNC Stage)"]
  end

  Portal --> API
  MCP --> API
  Ops --> API
  API --> Fence
  Fence --> CRM
  CRM --> SQL
  SQL --> NATS
  NATS --> Ops
  SQL --> WF
  WF --> IPC
  IPC <-->|"slice.v1"| OW
  IPC <-->|"analyze.v1 & cam.v1"| CW
  SQL --> DRV
  DRV -->|"MQTT/FTPS"| FDM
  DRV -->|"MTConnect/OPC-UA/WS + DNC Stage (No Remote Start)"| CNC
```

### Shared Hiram transport and typed clients

Extract framing, strict JSON decoding, peer-UID and authority checks, immutable admission labels and streamed SHA-256 transfers from [`internal/orca/transport.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/orca/transport.go) and [`internal/orca/client.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/orca/client.go) into `internal/workeripc`. Keep manifest validation, deployment pins and receipt artifact rules in `internal/orca` and `internal/cam`.

| Protocol property | Hiram Orca (`slice.v1`) | Hiram CAM (`analyze.v1` and `cam.v1`) |
| --- | --- | --- |
| **Control Frame Ceiling** | `64 KiB` | `64 KiB` |
| **Input limit** | `4 MiB` per project (`MaxProject`) | `64 MiB` aggregate input blobs per request, with separate room for the manifest |
| **Output limit** | `32 MiB` aggregate (`MaxOutput`) | `128 MiB` aggregate for the declared artifact set |
| **Required pins** | `{worker, pack, profiles}` | `analyze.v1` requires `{worker, brepPack}`. `cam.v1` additionally requires `{camPack, postPack, kinematics, toolLibrary}`. |
| **Isolation target** | Separate UID and private scratch | Separate UID, private scratch, verified network isolation and cleanup on exit and crash recovery |

---

## 5. Lexical Identity, NATS JetStream Streams, KV & Event Registry

### Canonical Dot-Lexical Taxonomy

```text
faenor.site.<siteId>.events.<branch>...          FAENOR_FLOOR (JetStream stream)
├── quote.<action>                               Commercial quoting & revisions (existing)
├── invoice.<action>                             Billing & receivables (existing)
├── queue.<action>                               Orders, op_started, op_completed, fai_hold
├── machine.<action>                             Telemetry, alarm, tool_change, feed_hold, probing_complete
├── maintenance.<action>                         Intervals & lockouts (existing)
├── inventory.<action>                           Stock, billet lots & depletion (existing)
├── customer.<action>                            CRM, export-control & contacts (existing)
├── document.<action>                            Vault, STEP+PDF pairing & FTS5/vec (existing)
├── mfg.<family>.<action>                        NEW hierarchical manufacturing prep events:
│   ├── mfg.fdm.{analyzed,intent_confirmed,plan_selected,slice_ready,verified,released}
│   └── mfg.cnc.{analyzed,dfm_flagged,intent_confirmed,plan_selected,program_ready,
│                verification_failed,program_approved,dnc_staged,fai_recorded}
└── integration / notification / ai / copilot / settings / site (existing)

JetStream KV Buckets (WatchKV paths)             Cardinality & Retention Policy
├── machines.<machineId>       (faenor_machines) O(fleet) live telemetry incl. CNCTelemetry
├── inventory.<materialId>     (faenor_inventory)O(SKUs) verified stock & billet snapshots
├── state.version              (faenor_state)    O(1) Datastar UI invalidation counters
├── events.<type>              (faenor_events)   O(canonical types <250) latest event per type
├── mfg.<family>.<caseId>      (faenor_mfg)      NEW: O(active WIP only), History=1, purge on terminal
└── tooling.<machineId>.<pckt> (faenor_tooling)  NEW (Phase 1): O(machines × ATC pockets)
```

### Scalability & Safety Rules

1. **Bounded Stream Cardinality:** Keep unique subjects in `FAENOR_FLOOR` strictly bounded (<250) and measure retention against `MaxMemMB=32` / `MaxFileMB=256` ([`internal/natskv/hub.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/natskv/hub.go)). Put high-cardinality IDs (`quoteId`, `jobId`, `caseId`) and sub-axis qualifiers (`Faenor-Process-Path: mfg.cnc.mill.5axis`, `Faenor-Export-Control: controlled`) in NATS headers and payloads.
2. **Multi-Segment Selector Validation:** Extend `ParseSelectors` in [`internal/natskv/topics.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/natskv/topics.go) to validate one- to three-token selectors (`mfg`, `mfg.cnc`, `mfg.cnc.>`, `mfg.cnc.program_ready`) while rejecting `:` and unknown branches.
3. **Floor Bridge Zero-Leak Guarantee:** Extend [`internal/natskv/bridge.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/natskv/bridge.go) allowlist to include `"mfg"` — still emitting strictly 4-field opaque refresh hints (`siteId`, `seq`, `type`, `at`) with zero payload leakage onto the LAN/leaf broker.

---

## 6. Durable Workflows (DBOS) & Unified `mfg_*` Schema

### DBOS Workflow Catalog ([`internal/workflows/compatibility.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/workflows/compatibility.go))

All workflows register before `wf.Launch()` in [`internal/app/app.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/app/app.go), hold no queue slot or SQLite writer across native compute or human waits, and use deterministic workflow IDs for crash-safe replay:

| Workflow Name | Queue (Concurrency) | Responsibility & Human Exit State |
| --- | --- | --- |
| `faenor.cam.probe.v1` | `faenor.cam.probe` (`1`) | Report separate readiness for `analyze.v1`, `cam.v1` and the Core verifier. Run a STEP fixture for analysis and separate programming fixtures for installed packs. Missing CamCraft blocks only programming. |
| `faenor.cam.analyze.v1` | `faenor.cam.analyze` (`2`) | Pins uploaded STEP/IGES version in Vault, runs `analyze.v1`, persists B-Rep metrics, AAG features, AP242 PMI, DFM findings, and face-indexed `.glb`. Exits to preview or `operator_review`. |
| `faenor.cam.intake.v1` | `faenor.cam.intake` (`2`) | Gate 0 extraction across text/voice + companion PDF drawing + AP242 PMI (respecting `export_control` AI fence). Exits to `awaiting_customer` or `operator_review`. |
| `faenor.cam.plan.v1` | `faenor.cam.plan` (`2`) | Evaluates 3-axis N-setup vs. 3+2 vs. 5-axis routes, billet sizing, tool reach/ATC fit, cycle time, NRE, and COGS. Exits to `operator_review`. |
| `faenor.cam.program.v1` | `faenor.cam.program` (`1`) | Reconcile `submit` → `wait` → `import` → `ack` using delayed ticks (2s, 15s, 30s). Cancellation is a separate branch. Persist the verification request before ACK. Exit to review only after verification. |
| `faenor.cam.verify.v1` | `faenor.cam.verify` (`2`) | Runs independent pure-Go `internal/cam/ncverify` modal/bounds/TCPC verification + optional local/authorized VLM review of stock-deviation renders. Exits to `cam_review` or `blocked`. |

### Coordinated schema migration

Use [schema 4](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/db/migrate.go) at `1e0e92f` as the reviewed baseline. The earlier `f0e5f20` targets schema 3. The multi-site plan (`docs/PRD_MULTI_SITE_MFG_CELL_NETWORKING.md` in Core) also proposes v5 and requires an additive migration. CNC changes existing constraints. Agree on migration order before C04, assign each version a single digest and reconstruct every previous version in upgrade tests.

1. **Unified `mfg_*` Domain Tables** (superseding `docs/fdm-intent/proposal.sql` before migration):
   - `mfg_worker_packs`, `mfg_qualifications`, `mfg_cases` (with `process_mode`, `process_path`, `export_control`), `mfg_intent_revisions`, `mfg_feature_bindings` (supporting mesh barycentric OR B-Rep face ID + PDF drawing zone), `mfg_plans`, `mfg_requests`, `mfg_worker_bindings`, `mfg_artifacts`, `mfg_decisions`, `mfg_receipts`, `mfg_releases` (supporting `release_kind IN ('fdm_plate','cnc_dnc_program')`), `mfg_starts`, `mfg_inspections`, and `mfg_start_candidates` view.
2. **CNC Core Extensions:**
   - Allow `cnc` on `materials`, `quotes` and `jobs`. Extend `qty_unit` with `mm3`, `cm3`, `in`, `ft`, `bar` and `billet`. Store alloy, temper, stock form and nominal dimensions on materials. Track individual lots and remnants with dimensions, heat number, MTR version and transactional allocations per job and operation.
   - Add `job_operations` (`id`, `job_id`, `op_number`, `work_center_id`, `machine_id`, `process_path`, `setup_ref`, `program_artifact_id`, `est_setup_min`, `est_cycle_sec`, `status`, `subcontract_vendor`, `fai_required`). Add nullable `operation_id` and `stage_mode` (`remote_start` or `dnc_stage`) to `dispatch_attempts` and `job_runs`. Require an operation and `dnc_stage` for CNC. Extend the [machine checks](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/db/schema.sql#L105), [dispatch checks, leases and triggers](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/db/schema.sql#L1453) and restart reconciliation to cover every supported driver and both `staging` and `staged`.
   - Add `customer_parts` & `customer_part_revisions` (Customer Part Master pinning `(customer_id, part_number, rev)` to immutable STEP + PDF + qualified `.nc` and optional `.camproj` + fixture ID for **$0 CAM NRE** controlled repeats).
3. **Export Control Columns:**
   - Record classification status (`pending`, `unrestricted`, `controlled`) and a set of applicable restrictions, policy version and decision provenance. Cover upload sessions, customers, quotes, jobs, cases, document versions, artifacts and derived data. Require a recorded decision to mark a submission unrestricted. Preserve existing shops through explicit migration rules.
   - `us_person_verified INTEGER NOT NULL DEFAULT 0` and `export_clearance` on operator directory & `customer_users`; `export_control_authorized` on webhook endpoints & AI provider configs.

---

## 7. Fail-Closed ITAR / EAR / CUI Account Fencing

The shop's compliance owner must approve the policy and deployment for controlled work. [The National Archives CUI registry](https://www.archives.gov/cui/registry/category-detail/export-control.html) includes information subject to EAR and ITAR. Preserve overlapping designations and apply every applicable restriction. A local deployment alone cannot establish compliance.

| Boundary | Codebase seam | Required controls for restricted data |
| --- | --- | --- |
| **Classification & RBAC** | [`internal/access/policy.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/access/policy.go), [`internal/handler/upload.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/handler/upload.go) | Resolve scope before accepting bytes. Reject unknown scope or quarantine it in protected storage with indexing and egress disabled. Inherit the union of restrictions across links and revisions. Require scoped access, verified eligibility under shop policy and current membership. Disable anonymous access. |
| **AI, Copilot & Embeddings** | [`internal/ai/service.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/ai/service.go), [`internal/copilot/loop.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/copilot/loop.go), `internal/documents/vector.go` | Hard-block all external/cloud chat, vision, speech, and embedding APIs. Permit **only** loopback/approved local models (`exportControlApproved: true`, e.g., local Ollama) or fall back to deterministic rules + SQLite FTS5-only search. |
| **Vault & artifact storage** | [`internal/documents/vault.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/documents/vault.go), `internal/secretbox/` | Protect staging, Vault objects, worker journals, `data/cam/objects/`, extracted text, indexes, logs and backups. Envelope-encrypt restricted objects before writing them. Disable unsupported storage or search paths. Set `Cache-Control: no-store, private` for previews and downloads. |
| **External delivery** | [`internal/notifier/workflow.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/notifier/workflow.go), [`internal/payments/stripe.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/payments/stripe.go), [`internal/routes/buyer_mcp.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/routes/buyer_mcp.go) | Reauthorize at send time, including replay. Allow webhooks only to approved private endpoints with opaque references. Exclude technical details and filenames from email and payment metadata, omit attachments, and block cloud agents from accessing controlled files or derived technical data. |
| **Workers, Network & Audit** | [`internal/natskv/bridge.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/natskv/bridge.go), [`internal/db/audit.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/db/audit.go), `cmd/faenor/` | Run both Hiram workers offline (`CLONE_NEWNET` on Linux) with scratch wipe on exit. Record immutable `audit_log` entry on every read, 3D preview, download, AI inference, worker submit, and DNC stage. Add ITAR posture checks (`NATS_HOST`, leaf remotes, cloud AI) to `faenor doctor`. |

---

## 8. Gate 0 CNC Intent, Subtractive Pricing, Routing & CRM

- **Multi-Artifact Intake:** Accept STEP/IGES + companion 2D PDF drawing as one revisioned package. Pin both versions, assembly instance, normalized units, analyzer digest and face map to the confirmation. Resolve conflicting callouts before approval. Changes to either document or the face mapping invalidate affected confirmations, offers and releases. Keep customer estimates advisory.
- **Gate 0 `intent-v2` Schema (`docs/mfg-intent/intent-v2.schema.json`):** Extends `intent-v1` with CNC feature kinds (`tight_bore`, `thread`, `datum_face`, `pocket_floor`, `chamfer_deburr`, `cosmetic_face`, `clamping_prohibited`, `part_mark`), B-Rep face + PDF balloon anchors, alloy/temper (`6061-T651`, `7075-T6`, `316L`, `Ti-6Al-4V`), default tolerance standard (`ISO 2768-mK` / `ASME ±0.005"`), surface finish (`Ra`), post-finish (anodize dimensional buildup conflicts on tight bores), and certifications (`MTR`, `CoC`, `FAI / AS9102`).
- **Subtractive Billet & NRE Pricing ([`internal/pricing/cost.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/pricing/cost.go)):**
  - Raw billet demand = `(L + saw_kerf) × (W + allowance) × (H + workholding_grip)` linked to stock lots/remnants (aligning with commerce Q25–Q26).
  - Bottom-up COGS buckets inside `PricingBreakdown` & `MarginEconomics`: **Billet Material** + **CAM Programming NRE** (1× per revision, **$0 on qualified Part Master repeats**) + **Per-Setup Fixturing & Changeover** (amortized across qty) + **Cutting Cycle Time × Machine Rate** + **Tool Wear** + **FAI/CMM Inspection** + **Outside Finishing** (lot min + per-piece).
- **3-Axis vs. 3+2 vs. 5-Axis Fleet Routing ([`internal/pricing/fleet.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/pricing/fleet.go)):**
  - Use `analyze.v1` accessibility vectors and feature tolerances to compare multi-setup 3-axis costs and datum error against 3+2 indexing. Require a feasible setup for undercuts and continuous surfaces. Reserve simultaneous motion for qualified machines. Record `job_operations` for each setup and outside process, including anodizing or heat treatment. Link to work centers and subcontracting when the [Finance plan](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/PRD_ENTERPRISE_MRP_FINANCE.md) supports them.
- **CRM & Multi-Role Workflow ([`internal/db/customers.go`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/db/customers.go)):** Customer **Engineer** uploads STEP+PDF, binds tolerances on the 3D viewer, resolves DFM questions, and reviews FAI reports; Customer **Buyer** approves pricing/lead time and releases POs against Net terms & credit limits.

---

## 9. Multi-Controller CNC Drivers & Verified DNC Staging

Qualify each driver in [`internal/drivers/`](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/drivers/driver.go) separately for telemetry, transfer, loaded-file identification and automatic run binding. The table lists target capabilities. Discovery alone grants no staging authority. Core remains `CGO_ENABLED=0`.

| `MachineDriverType` | Target Hardware / Controls | Discovery (`discover.go`) | Telemetry Transport (Read-Only) | Verified DNC Staging (No Remote Cycle Start) | Core Footprint |
| --- | --- | --- | --- | --- | --- |
| **`mtconnect`** | **Haas NGC** ([MTConnect on 8082, Setting 143 is for MDC](https://www.haascnc.com/service/troubleshooting-and-how-to/how-to/machine-data-collection---ngc.html)), Mazak Smooth, Okuma OSP, DMG Mori, Hurco, Makino | CIDR probe `:5000` / `:8082` `/probe` | Pure-Go HTTP `/probe`, `/current`, `/sample` (XML/JSON) | Qualified DNC share with exact-byte verification and a separate attempt record | 100% Pure Go |
| **`opcua_umati`** | **Siemens SINUMERIK** (840D sl / ONE), **Heidenhain** (TNC 640 / TNC7), modern Fanuc / Hermle | CIDR probe TCP `:4840` `GetEndpoints` | Pure-Go OPC-UA (`gopcua/opcua`) reading **UMATI OPC 40501** nodes | SFTP / SMB / SINUMERIK Share / Heidenhain DNC | 100% Pure Go |
| **`linuxcnc`** | **Tormach** (PCNC 440/770/1100/1500MX PathPilot), **LinuxCNC**, **PocketNC / Penta** | mDNS + CIDR `:8080` / SSH banner | HTTP/WebSocket poll or local HAL→MQTT status bridge | SFTP/HTTP upload to pinned `nc_files/faenor/` | Pure Go + optional tiny controller script |
| **`grblhal`** | **Makera Carvera / Carvera Air**, 3/4/5-axis grblHAL & FluidNC mills | mDNS `_http._tcp` + CIDR `:80`/`:81` | WebSocket / HTTP / Telnet `?` status polling or an authenticated machine MQTT adapter | HTTP SD-card / WebDAV staging + physical operator confirm gate | 100% Pure Go |
| **`fanuc_edge`** | Legacy & production **Fanuc 0i / 30i / 31i / 32i / Robodrill** (FOCAS TCP 8193) | Configured edge endpoint | Local **Fanuc Edge Adapter** (`fwlib32` / `mtconnect-fanuc-adapter`) pushing MTConnect or authenticated HTTP telemetry | Controller FTP / Data Server / CF-card staging via edge adapter | Optional local edge adapter (zero CGO/DLL in Core) |

### Safe CNC Dispatch State Machine

1. **Verify the final program.** Use the same checks for BYO-CAM and generated NC. Require supported controller semantics, independent `ncverify` results and machine-specific simulation of the final posted bytes with the actual tooling, work offsets, stock and fixtures. Unknown instructions, missing evidence or unsupported kinematics block release.
2. **Approve one attempt.** Bind `mfg_releases` to the current design and drawing versions, final file SHA-256, operation, machine serial and firmware, post qualification, setup sheet, tool list, fixture, stock allocation, scope, quantity and expiry. Keep the attempt ID outside the NC file. Any required controller comment must already be in the verified bytes. Consume the release and acquire job and machine leases in the same transaction as the `requested` attempt.
3. **Stage without starting.** Recheck release eligibility and transfer exactly those bytes. Advance `requested` → `staging` → `staged` only after destination readback or a trusted receipt confirms the digest. After a lost reply, partial transfer, restart or withdrawal, retain the lease and reconcile the original attempt. Block retries until the old copy is accounted for. A new attempt requires a new approval.
4. **Confirm physical setup.** Record the machinist, machine, attempt, loaded program, stock, workholding, WCS and tool stickout. Invalidate sign-off on change. Only the machinist can initiate physical Cycle Start at the control. Separate dry runs and first-article trials from production approvals.
5. **Reconcile the run.** Require a fresh start observation tied to the signed attempt and verified loaded file. [MTConnect program name and comment](https://model.mtconnect.org/Version2.6/Profile/DataTypes/EventEnum/) are separate observations. `ActiveProgram` plus `ACTIVE`, a filename or queue position alone cannot authorize a match. Record ambiguous motion as unmatched for authorized reconciliation. Disable generic queue and manual status shortcuts for CNC.
6. **Account once.** Atomically mark the attempt `observed`, bind `job_runs` to `operation_id` and issue the applicable physical allocation once. Dry runs issue no production stock. Track trial stock separately. Record good units, scrap, rework and inspections. A failed or inconclusive first article holds the remaining quantity. Close the job only after all required operations, subcontract receipts and checks pass.

---

## 10. WebUI 3D B-Rep Viewer & Operator-Only CamCraft WASM Studio

1. **Default Embedded Viewport (`client/web/`):** Local Bun-bundled Three.js WebGL component (~150 KB gz, zero CDN, theme-matched to `--paper` `#F7F6F0` / `--ink` `#151E2B` / `--orange` `#E96122`) inside `intake.templ`, `quote_view.templ`, and `admin_queue.templ`. Renders server-generated face-indexed `.glb` + `faces.json` for click-to-bind Gate 0 tolerances, DFM severity highlights, orthographic section cuts, accessible keyboard navigation, and persistent ITAR watermarks.
2. **Optional Operator-Only CAM Studio (`/admin/cam/studio/{caseId}`):** Lazy-loaded `CamCraft` `wasm32-unknown-unknown` bundle served strictly to authenticated operators from the provisioned Hiram CAM pack (never bundled into base Core or public storefronts). Allows interactive setup/toolpath inspection and `.camproj` edits; every save commits a new generation and requires server-side `cam.v1` + `ncverify` re-verification before release.

---

## 11. Implementation plan for Faenor Core and Hiram

C01–C30 track Core changes. [H01–H04](#13-hiram-durable-manufacturing-workers) track the corresponding Rust workers, project rename and integration contracts. The first pilot requires H01–H03. H04 adds optional CAM generation.

```mermaid
flowchart TD
  P1["Phase 1 · Identity and events (C01–C03)"] --> P2["Phase 2 · Coordinated migration (C04–C06)"]
  P2 --> P3["Phase 3 · Controlled data (C07–C10)"]
  H1["H01 · Hiram naming and contracts"] --> H2["H02 · Runtime and Hiram Orca"]
  H2 --> H3["H03 · Hiram CAM analysis"]
  H3 --> H4["H04 · Optional CamCraft adapter"]
  H3 --> P4["Phase 4 · Worker integration and recovery (C11–C16)"]
  P2 --> P4
  P3 --> P5["Phase 5 · Gate 0, quotes and BYO-CAM (C17–C21)"]
  P5 --> P6["Phase 6 · Pilot driver and staging (C22–C23)"]
  P6 --> Expansion["Additional drivers (C24–C26)"]
  P4 --> P5
  P5 --> P7["Phase 7 · Viewer (C27)"]
  P7 --> Studio["Optional studio (C28)"]
  H4 --> Studio
  P5 --> P8["Phase 8 · Replay and pilot qualification (C29–C30)"]
  P6 --> P8
  P7 --> P8
```

Keep Core builds `CGO_ENABLED=0` and run `task lint:commits` on each Core commit. The worker rename requires an explicit migration for existing Orca Worker installations. Shops without a configured worker retain existing FDM, laser and cut behavior.

### Phase 1 — Dot-Lexical Identity, NATS Streams & Bounded KV

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C01** | `feat(specs): add dot-lexical process paths and CNC machine specs` | Add `internal/specs/process.go` (`ProcessPath` enum + validator rejecting `:`), add `ModeCNC` + `.step`/`.stp`/`.igs`/`.iges`/`.pdf` rules in `internal/specs/specs.go`, add `CNCSpecs`, `CNCTelemetry`, and CNC driver types (`mtconnect`, `opcua_umati`, `linuxcnc`, `grblhal`, `fanuc_edge`) in `internal/specs/machines.go` & `settings.go`. | — | `go test -race ./internal/specs/...` |
| **C02** | `feat(nats): support hierarchical mfg events and process headers` | Carry family and action separately through the SQL outbox, relay, `FloorEvent`, registry, selector parsing, publishing and matching. Preserve the dots in `mfg.cnc.program_ready` through replay, KV and webhook filtering. Keep the four-field bridge allowlist. | C01 | `go test -race ./internal/natskv/...` |
| **C03** | `feat(nats): add bounded faenor_mfg and faenor_tooling KV buckets` | Provision `faenor_mfg` (hot WIP projection, `History=1`, explicit purge helper on terminal state) and `faenor_tooling` KV buckets in `internal/natskv/hub.go`, expose them via `WatchKV` & `Registry()`, add unit tests asserting `:` rejection and terminal key cleanup. | C02 | `go test -race ./internal/natskv/... ./internal/app` |

### Phase 2 — Unified `mfg_*`, CNC and classification schema

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C04** | `docs(mfg): unify pre-migration schema proposal for FDM, CNC and ITAR` | Create `docs/mfg-intent/proposal.sql` + `docs/mfg-intent/check-plan.py` generalizing `docs/fdm-intent/proposal.sql` into process-agnostic `mfg_*` tables, `job_operations`, `customer_parts`, physical lot allocations and classification records. Exercise leases, triggers, foreign keys and conditional updates in memory. | C01 | `python3 -B docs/mfg-intent/check-plan.py` |
| **C05** | `feat(db): migrate manufacturing operations and controlled data` | Apply the coordinated migration in `schema.sql`, `migrate.go` and `reconcile.go`. Extend machine, dispatch and audit constraints. Preserve active leases, triggers and pending work. Pin the new digest, add historical writer fixtures, and check fresh installs, every upgrade path and drift rejection. | C04 | `go test -race ./internal/db/... ./internal/release/...` |
| **C06** | `feat(db): add repositories for mfg cases, job operations, billet lots and part master` | Add `internal/db/mfg.go`, `internal/db/operations.go`, `internal/db/customer_parts.go`, widen `internal/db/materials.go` & `internal/finance/planning.go` for `ModeCNC` billet/bar/lot units, and expose `export_control` / `us_person_verified` fields in `internal/db/customers.go` & `models.go`. | C05 | `go test -race ./internal/db/... ./internal/finance/...` |

### Phase 3 — Fail-Closed ITAR / EAR / CUI Account Fencing

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C07** | `feat(access): classify uploads and enforce cumulative restrictions` | Check `export_control` permissions, eligibility and scope before receiving data. Propagate restrictions across versions and linked records, prevent silent downgrades and block anonymous links. | C06 | `go test -race ./internal/access/... ./internal/auth/...` |
| **C08** | `feat(ai): block non-local AI, embeddings and Copilot egress for export-controlled data` | Enforce `exportControlApproved` loopback-only provider gate in `internal/ai/service.go`, `internal/copilot/loop.go`, and `internal/documents/vector.go` (FTS5-only fallback when no local embedder is approved); add negative egress tests with fake remote providers asserting zero outbound HTTP calls. | C07 | `go test -race ./internal/ai/... ./internal/copilot/... ./internal/documents/...` |
| **C09** | `feat(documents): protect controlled files and audit access` | Cover staging, Vault versions, derived data, worker storage and backups per section 7. Apply private no-store responses and immutable `audit_log` entries. | C07 | `go test -race ./internal/documents/... ./internal/secretbox/...` |
| **C10** | `feat(notifier): enforce controlled delivery and replay policy` | Cover webhook replay, mail, Stripe metadata, Buyer HTTP/MCP, search, logs and `faenor doctor`. Test with synthetic filenames and drawing text, including reclassification after enqueue. | C08, C09 | `go test -race ./internal/notifier/... ./internal/notifications/... ./internal/payments/... ./internal/app ./cmd/faenor/...` |

### Phase 4 — Hiram clients, verification and DBOS workflows

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C11** | `refactor(orca): extract Hiram transport and migrate local worker settings` | Extract framing, peer checks and blob transport into `internal/workeripc`. Verify the Hiram Orca config, installation paths, child environments and CI against H02. Keep `slice.v1` wire-identical. | C01, H02 | `task test:hiram:orca && go test -race ./internal/workeripc/... ./internal/orca/...` |
| **C12** | `feat(cam): implement typed Hiram CAM clients and pack verification` | Implement `internal/cam` and `internal/config/cam.go` against the H01 fixtures. Validate per-kind capability, artifact roles, pins and size budgets. Cover offline installation, negative receipts and wrong-worker responses. | C11 | `go test -race ./internal/cam/... ./internal/config/...` |
| **C13** | `feat(cam): add independent pure-Go NC modal, bounds and 5-axis TCPC verifier` | Add `internal/cam/ncverify/` parsing ISO 6983 G-code independently of `CamCraft`: checks modal units (`G20`/`G21`), spindle RPM & feed limits, work-envelope XYZ bounds, tool-number consistency vs. setup sheet, DWO (`G254`/`G68.2`/`CYCLE800`/`PLANE SPATIAL`), TCPC (`G234`/`G43.4`/`TRAORI`/`M128`), separate inverse-time feed (`G93`), rotary brakes (`M10`–`M13`), and blocks unrecognized controller semantics and unsupported macros. | C01 | `go test -race ./internal/cam/ncverify/...` |
| **C14** | `feat(cam): register DBOS probe, analyze and program tick workflows` | Add `internal/cam/workflow.go` & `evidence.go` implementing `faenor.cam.probe.v1`, `faenor.cam.analyze.v1`, `faenor.cam.intake.v1`, `faenor.cam.plan.v1`, `faenor.cam.program.v1`, and `faenor.cam.verify.v1` with bounded queues, delayed child ticks, lost-reply lookup recovery, private staging under `data/cam/objects/`, startup and periodic sweeps, generation checks, and durable ACK obligations per section 13; register in `internal/app/app.go` & `internal/workflows/compatibility.go`. | C03, C06, C12, C13 | `go test -race -tags=integration ./internal/cam/... ./internal/workflows/...` |
| **C15** | `feat(integrations): expose Hiram Orca and Hiram CAM independently` | Verify the remapped Hiram Orca integration at cutover and add `internal/integrations/cam.go`. Wire the two Settings cards, configuration, SDK, CLI, ABI, OpenAPI, status, per-capability probes and explicit qualification actions using section 13 names. Test offline upgrades and old journal recovery. | C14, H02 | `task openapi:check && go test -race ./internal/integrations/... ./internal/app` |
| **C16** | `test(cam): verify Core against the real Hiram workers` | Pin Hiram contract fixtures in `docs/cam-worker/spec-v1.md`. Add `task test:hiram:cam` to `Taskfile.yml` and CI. Require a real H03 analyzer, a clean analysis-only host, restart and lost-reply checks. Exercise H04 whenever advertised. Retain the existing Orca regression suite. | C12, C14, C15, H03 | `task test:hiram:cam && task test:hiram:orca` |

### Phase 5 — CNC Gate 0, Pricing, Multi-Op Routing, BYO-CAM & CRM

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C17** | `feat(intake): pair STEP/IGES uploads with companion 2D PDF drawings and B-Rep analysis` | Extend `internal/handler/upload.go`, `internal/geometry/geometry.go`, and `internal/service/intake.go` to accept `.step`/`.stp`/`.igs`/`.iges` + companion `.pdf` drawings as one revisioned Vault package, trigger `faenor.cam.analyze.v1` (keeping customer metadata advisory), and auto-flag mesh-only CNC uploads for manual review. | C10, C16 | `go test -race ./internal/geometry/... ./internal/service/...` |
| **C18** | `feat(mfg): implement Gate 0 intent-v2 schema with B-Rep face and drawing anchors` | Add `docs/mfg-intent/intent-v2.schema.json` + Go validator in `internal/cam/intent.go` supporting CNC features, B-Rep face + PDF balloon anchors, alloy/temper, finish buildup warnings, and MTR/FAI/CoC flags; wire `get-intent`/`revise-intent`/`confirm-intent` ABI routes for Customer Engineer & Buyer roles. | C07, C08, C17 | `go test -race ./internal/cam/... ./internal/app` |
| **C19** | `feat(pricing): add subtractive billet, CAM NRE, multi-setup and finishing COGS model` | Extend `internal/pricing/validate.go` and `cost.go` with raw billet + kerf + carrier-grip volume deduction, amortized CAM programming NRE ($0 on qualified repeats), per-setup fixturing, cutting cycle time, tool wear, FAI inspection, and outside-finish lot minimums inside `PricingBreakdown` & `MarginEconomics`. | C01, C06, C17 | `go test -race ./internal/pricing/...` |
| **C20** | `feat(routing): compare 3-axis multi-setup vs 3+2 indexed vs 5-axis fleet routes` | Upgrade `internal/pricing/fleet.go` to consume B-Rep accessibility vectors & feature tolerances: evaluate N-setup 3-axis vs. 3+2 indexed economics/stackup, hard-gate simultaneous 5-axis parts to 5-axis machines, and materialize multi-op `job_operations` (Op 10/20/30 + subcontract finish) in `internal/service/fulfillment.go`. | C18, C19 | `go test -race ./internal/pricing/... ./internal/service/...` |
| **C21** | `feat(service): bind CNC offers and releases to verified revisions` | Extend buyer design, cart, order, HTTP and MCP services beyond STL/FDM. Check revision, access and credit again at handoff. Bind external and generated files to the same section 9 evidence. Requalify changes to setup, post or tooling before waiving repeat NRE. Regenerate OpenAPI. | C10, C13, C18, C20 | `task openapi:check && go test -race ./internal/service/... ./internal/app` |

### Phase 6 — Full Multi-Controller CNC Fleet Drivers & Verified DNC Staging

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C22** | `feat(drivers): reconcile verified CNC staging and operation runs` | Implement section 9 in dispatch, controller recovery, hub, state, stock and admin job paths. Cover lease continuity, no remote start, exact bytes, ambiguous evidence, first-article holds and idempotent operation completion. | C21 | `go test -race ./internal/drivers/... ./internal/db/... ./internal/service/...` |
| **C23** | `feat(drivers): implement pure-Go MTConnect driver and discovery for Haas NGC and CNC mills` | Add `internal/drivers/mtconnect.go` (pure-Go HTTP `/probe`, `/current`, `/sample` XML/JSON parser), SMB/FTP DNC stager for Haas NGC / Mazak / Okuma / DMG Mori, and extend `internal/drivers/discover.go` to fingerprint `:5000` / `:8082` MTConnect agents. | C22 | `go test -race ./internal/drivers -run TestMTConnect` |
| **C24** | `feat(drivers): implement pure-Go OPC-UA UMATI 40501 driver for Siemens and Heidenhain` | Add `internal/drivers/opcua_umati.go` using pure-Go `gopcua/opcua` reading UMATI OPC 40501 machine-tool nodes, SFTP/SMB DNC staging for Siemens SINUMERIK & Heidenhain TNC, and `:4840` discovery probe; verify `CGO_ENABLED=0` across all builds. | C22 | `go test -race ./internal/drivers -run TestOPCUA && task build:linux-amd64` |
| **C25** | `feat(drivers): implement LinuxCNC/PathPilot and grblHAL/Carvera CNC drivers` | Add `internal/drivers/linuxcnc.go` (HTTP/WS/MQTT telemetry + SFTP `nc_files/faenor/` DNC staging + optional controller bridge script under `examples/linuxcnc-bridge/`) and `internal/drivers/grblhal.go` (WS/HTTP/Telnet `?` real-time parser + SD/WebDAV staging with physical confirm gate) plus mDNS/CIDR discovery. | C22 | `go test -race ./internal/drivers -run 'TestLinuxCNC\|TestGrblHAL'` |
| **C26** | `feat(drivers): add Fanuc FOCAS local edge adapter contract and telemetry ingestion` | Add `internal/drivers/fanuc_edge.go` + authenticated edge telemetry/DNC-ack endpoint + reference local edge-adapter spec (`docs/drivers/fanuc-edge.md`) bridging legacy Fanuc TCP 8193 FOCAS into Faenor's MTConnect/HTTP push contract without adding CGO or proprietary DLLs to Core. | C22, C23 | `go test -race ./internal/drivers -run TestFanucEdge && task build:all` |

### Phase 7 — Thin Embedded WebGL 3D Viewer & Operator-Only CamCraft WASM Studio

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C27** | `feat(web): embed lightweight Three.js B-Rep face-indexed viewer for Gate 0 and DFM` | Bundle a local ~150 KB gz Three.js viewport via Bun (`client/web/scripts/build-viewer.mjs`, `task generate`), styled with Helix Mono `--paper`/`--ink`/`--orange` tokens (`DESIGN.md`), rendering server-produced face-indexed `.glb` + `faces.json` inside `intake.templ`, `quote_view.templ`, and `admin_queue.templ` with click-to-bind Gate 0 faces, DFM highlights, orthographic sections, keyboard focus, and ITAR watermark (`no-store`). | C09, C17, C18 | `task generate && go test -race ./client/web/... ./internal/app` |
| **C28** | `feat(web): add lazy-loaded operator-only CamCraft WASM CAM studio route` | Add opt-in, operator-only `/admin/cam/studio/{caseId}` route loading `camcraft-ui` WASM on demand from the verified Hiram CAM pack (never bundled into base Core or customer origins); loads `.camproj` via authenticated fetch and saves revised `.camproj` as a new generation that triggers mandatory server-side `cam.v1` + `ncverify` re-verification. | C15, C27, H04 | `task generate && go test -race ./internal/handler/... ./internal/app -run TestAdmin` |

### Phase 8 — End-to-End Qualification, Replay Drills & Release Engineering

| ID | Atomic Conventional Commit | Exact Scope & Files | Depends On | Verification Gate |
| --- | --- | --- | --- | --- |
| **C29** | `test(cam): exercise restart, staging, inspection and egress failures` | Run the section 13 regressions against the pilot configuration. For each added driver, require its own replay and ambiguity tests before activation. Test generated programs and studio saves when enabled. | C10, C16, C21, C22, C23, C27 | `task check && task test:hiram:cam && task lint` |
| **C30** | `chore(release): qualify Hiram packs and CNC pilots` | Extend `.github/scripts/release-artifacts.py` and `docs/cnc-pilot.md` with signed releases, native SBOMs, isolation checks, recovery drills and per-serial qualification records. Repeat the applicable gates before activating another pack, controller or process. | C29 | `task check && task release:check && task build:all` |

---

## 12. Phased Rollout & Acceptance Gates

| Release gate | Required work | Proof before promotion |
| --- | --- | --- |
| **A · Foundations and migration** | C01–C10, H01–H02 | Verify upgrades and lease protection, selector replay, terminal KV cleanup, controlled-data denial and the standalone Hiram home migration on synthetic data. Cut over Faenor settings only after C11 and C15 pass. Keep customer CNC and staging disabled. |
| **B · Reviewed quoting and shadow verification** | A, H03, C11–C21, C27 | Run real STEP + PDF intake, DFM, intent confirmation, pricing and buyer handoff with programming absent. Check external NC in shadow mode. Test withdrawal, restart and blocked egress on the actual worker. No machine sends. |
| **C · One qualified three-axis mill** | B, C22, pilot driver C23, C29–C30 | Prove destination digest, physical sign-off, uncertain transfer recovery and run binding on the chosen machine. Authorize a limited trial, then require successful dry run and first-article inspection (FAI) before production. Check operation-level stock and inspection records. |
| **D · Additional machines and generated CAM** | C, applicable C24–C26, H04 for generation, C28 for optional studio | Repeat C29–C30 for every added controller and program source. Introduce generated three-axis work in shadow mode first. Qualify indexed and simultaneous work separately by machine serial, post, tooling and setup. Require operator assistance for simultaneous machining. |

Run each gate against the features actually enabled. The optional studio has its own accessibility and data protection checks. It cannot block the BYO-CAM pilot. Automated WIP journals require the [Finance posting implementation](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/manufacturing-commerce/implementation.md) and separate replay and reversal tests. Until then, report stock issues and machine runs without claiming ledger postings.

---

## 13. Hiram durable manufacturing workers

### Repository handoff

The first commit in [Hiram](https://github.com/vaquero-labs/hiram) embeds all 66 tracked files from OrcaWorker revision `1ca149287babd18b0574fc1e1b12f2834edaefd5e278060dcb0b09e56ea8ebfb` under `workers/orca/`. The import preserves file contents, executable permissions, fixtures and notices. It excludes the old Git history, installed engines, build output and live worker state. The original checkout remains intact. The root README and `docs/logo.svg` introduce Hiram.

The H01 and H02 source is available in the [workspace](../Cargo.toml).
Run `make check` from the workspace root. See the [shared contract vectors](../spec/v1/README.md),
[Orca operator guide](../workers/orca/README.md) and [offline migration guide](migration.md).
In Faenor Core, **Hiram FDM** uses the Hiram Orca worker for the synthetic
slicing probe. The [H03 analysis preview](../workers/cam/README.md) runs the
[NIST benchmark corpus](../workers/cam/examples/README.md). General STEP and
drawing intake and H04 programming remain outside this release.

### Core enrollment and routing checkpoint

Enable discovery independently at each site. An enrolled FDM capability permits Hiram FDM setup. A CNC machine needs positive travel and at least one explicit milling or turning process for Hiram CAM setup. Ignore the untouched demonstration printer and retired machines. Offline and maintenance machines allow setup only. Require an online exact process match for each operation. A mixed shop may show both cards. Laser and blade work uses neither. Recheck enrollment at admission and on replay. Preserve worker journals and evidence across fleet changes.

The Core checkout tracks progress in `docs/cam-worker/spec-v1.md`. Its current scope includes the synthetic Orca workflow, an opt-in H03 public STEP probe and a held CNC operation plan. Worker discovery and a successful probe grant no production authority. The remaining customer, pricing, programming, inspection and pilot gates below still apply.

### One project, two independently installed workers

Build **[Hiram](https://hiram.sh/)** as one Cargo workspace with shared Rust libraries and separate release artifacts. Use the existing [Hiram logo](https://hiram.sh/logo.svg) for the project, installer and Faenor integrations. Bundle the reviewed SVG locally so an offline shop never contacts the website. At launch, replace the current agent infrastructure description on the landing page and in its metadata and social previews. Publish installation and upgrade guides for both workers at `hiram.sh`.

| Worker | Install and run | Faenor integration | Contract and evidence |
| --- | --- | --- | --- |
| **Hiram FDM** (OrcaSlicer) | `hiram orca` invokes `hiram-orca` | `hiram-orca` · `faenor hiram orca status` and `probe` | OrcaSlicer uses the existing `slice.v1` manifest, approved 3MF, plate and profiles. Preserve the exact `sliced_package` and `report` receipt roles. |
| **Hiram CAM** | `hiram cam` invokes `hiram-cam` | `hiram-cam` · `faenor hiram cam status` and `probe` | `analyze.v1` produces B-Rep metrics, feature evidence, a GLB and a face map. Optional `cam.v1` produces the program, setup and simulation evidence for each operation. |

The `hiram` CLI selects a local worker. Each worker runs as its own service with a private socket, journal authority, queue, storage budget, pack versions and lifecycle. Installing or upgrading one must leave the other operational. A CNC shop can analyze geometry and review external NC without installing OrcaSlicer or CamCraft. An FDM shop needs no CAD libraries.

Share the Rust implementation of framing, authenticated transport, job identity, durable admission, lookup, cancellation, receipts, retention and recovery where both workers agree. Keep engine adapters and typed artifact validation inside their worker. Start with pinned adapters. Revisit a public plugin interface when another engine demonstrates a common contract. Neither worker receives machine credentials, starts a machine, sets a price or approves a release.

The [v1 contract](../workers/orca/spec/v1/README.md) and [Core verifier](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/orca/client.go#L124) assume one plate and two successful artifacts. The [Orca adapter](../workers/orca/src/journal.rs) caps all staged uploads at 64 MiB. Hiram CAM needs a separate storage budget for concurrent inputs, manifests, outputs and unacknowledged receipts. Reject over-budget requests before starting compute.

### Global rename and home migration

**Use `.hiram` as the shared home.** The default installed home is `~/.hiram`, the checkout-local home is `./.hiram` and the container home is `/opt/.hiram`. An absolute `HIRAM_HOME` overrides the default. Put executables under `bin/`. Resolve each worker's `data/`, `run/worker.sock`, `packs/`, `fixtures/` and private scratch beneath its own `orca/` or `cam/` directory. Give each service access only to its own state. Keep Faenor site storage and the Core evidence archive separate.

| Existing surface | Target |
| --- | --- |
| `orcaworker` repository, `orca-worker` package and executable, provisional `camworker` | Hiram workspace, `hiram` command and independently versioned `hiram-orca` and `hiram-cam` workers. Update Cargo manifests, installer, binary links, release archives, service definitions, images, gateway, CI and documentation together. |
| `.orcaworker`, `ORCA_WORKER_HOME` | `.hiram`, `HIRAM_HOME`. Migrate the existing queue and evidence to `$HIRAM_HOME/orca/`, install the new executables in `$HIRAM_HOME/bin/` and update native installs, source builds, ignore rules, Docker volumes and socket mounts. |
| `ORCA_WORKER_ROOT` in Core | `HIRAM_HOME` for the installation. Use an explicit `HIRAM_ORCA_SOURCE_ROOT` or `HIRAM_CAM_SOURCE_ROOT` for checkout builds. Remove the [directory-name layout heuristic](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/fdm/installation.go#L20). Pass the resolved home into [managed stdio](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/internal/orca/stdio.go#L31). |
| `ORCA_WORKER_CLI`, `ORCA_WORKER_CLI_SHA256`, `ORCA_WORKER_PROFILES`, `ORCA_WORKER_EMBED_IMAGE`, `ORCA_WORKER_EMBED_PATH` | `HIRAM_ORCA_CLI`, `HIRAM_ORCA_CLI_SHA256`, `HIRAM_ORCA_PROFILES`, `HIRAM_ORCA_EMBED_IMAGE`, `HIRAM_ORCA_EMBED_PATH`. Update build scripts and offline packages too. |
| `ORCA_MODE`, `ORCA_SOCKET`, `ORCA_PEER_UID`, `ORCA_AUTHORITY`, `ORCA_API_TOKEN`, `ORCA_DIAGNOSTICS` | `HIRAM_ORCA_MODE`, `HIRAM_ORCA_SOCKET`, `HIRAM_ORCA_PEER_UID`, `HIRAM_ORCA_AUTHORITY`, `HIRAM_ORCA_API_TOKEN`, `HIRAM_ORCA_DIAGNOSTICS`. Use separate `HIRAM_CAM_*` settings for CAM. Never share credentials or authority across workers. |
| `ORCA_WORKER_SHA256`, `ORCA_PACK_SHA256`, `ORCA_PROFILES_SHA256`, `ORCA_BASELINE_SHA256`, `ORCA_REINFORCED_SHA256`, `ORCA_PROBE_REVISION` | `HIRAM_ORCA_WORKER_SHA256`, `HIRAM_ORCA_PACK_SHA256`, `HIRAM_ORCA_PROFILES_SHA256`, `HIRAM_ORCA_BASELINE_SHA256`, `HIRAM_ORCA_REINFORCED_SHA256`, `HIRAM_ORCA_PROBE_REVISION`. Preserve reviewed fixture digests and probe revisions. Explicitly approve changed executables. |
| `ORCA_TEST_CRASH_SPOOL`, `ORCA_TEST_RESTART`, `FAENOR_TEST_ORCA_*`, `task test:orca` | `HIRAM_ORCA_TEST_CRASH_SPOOL`, `HIRAM_ORCA_TEST_RESTART`, `FAENOR_TEST_HIRAM_ORCA_*` and `task test:hiram:orca`. Keep the test suffixes `BINARY`, `HOME`, `FIXTURES`, `SPEC` and `SITE`. Add equivalent CAM tests. Update fixtures, CI, examples, release checks and test skips together. |
| Faenor `orca` catalog key, `get-orca-status`, `probe-orca` and `faenor.rpc.admin.orca.*` | Migrate settings to `hiram-orca`. Use `get-hiram-orca-status`, `probe-hiram-orca` and `faenor.rpc.admin.hiram.orca.*` with equivalent CAM names. Update API routes, SDK, OpenAPI, permissions, CLI help, links and both Settings cards. |

Set `HIRAM_CAM_MODE`, `HIRAM_CAM_SOCKET`, `HIRAM_CAM_PEER_UID` and `HIRAM_CAM_AUTHORITY` independently. Analysis requires `HIRAM_CAM_WORKER_SHA256` and `HIRAM_CAM_BREP_PACK_SHA256`. Programming additionally requires `HIRAM_CAM_PACK_SHA256`, `HIRAM_CAM_POST_PACK_SHA256`, `HIRAM_CAM_KINEMATICS_SHA256` and `HIRAM_CAM_TOOL_LIBRARY_SHA256`.

**Migration sequence**

1. Inventory native, checkout and container installs. Generate a dry-run mapping for paths, environment, service flags and persisted settings. Refuse conflicting roots, inconsistent pins or an unrelated occupied target. Recognize a previously completed migration by its recorded authority and verified inventory. Never silently create an empty journal when legacy state exists.
2. Stop admissions, finish or reconcile pending work against its original worker, then stop the service. Back up the complete home, journal, receipts, packs and configuration. Keep the old binary available for recovery.
3. Migrate the stopped installation once. Preserve authority, original keys, manifest bytes, receipt digests and outstanding obligations. Check ownership and pack integrity. Recreate sockets on startup. Verify the original jobs by lookup before reopening admissions. Never run both copies as writers.
4. Exercise restart, rollback before reopening, a repeated migration and an interrupted move. After new work is admitted, reconcile that work before restoring any older snapshot. A migration must cause zero new submissions, duplicate starts or stock movements.
5. Emit only canonical Hiram names. Restrict legacy names to migration input, historical references and compatibility tests. Preserve upstream OrcaSlicer names, signed payloads, `slice.v1` wire fields and existing DBOS replay identifiers. Keep historical readers available until pending work drains. Run a repository-wide check for stale defaults, environment variables, paths, branding and installer URLs.

### Hiram implementation milestones

| ID | Owner and deliverable | Depends on | Acceptance proof |
| --- | --- | --- | --- |
| **H01** | Hiram maintainers define the workspace, naming map, distribution license, upstream notices and versioned envelope plus typed fixtures for all three job kinds. | — | Rust and Go agree on valid and invalid fixtures, limits and exact receipt bytes. Publish contracts before writing the new client. |
| **H02** | Hiram maintainers extract the shared runtime, migrate the Orca worker and ship the CLI, installers, gateway and offline migration tool. | H01 | Fresh and migrated installs pass the Orca fixture and recovery suite. An old receipt remains readable. A clean install needs no CAM dependencies. |
| **H03** | Hiram CAM maintainers implement the Rust service, OCCT and AAG integration, resource limits, private spool and `analyze.v1`. | H02 | A clean host with no OrcaSlicer, CamCraft or post pack processes real STEP fixtures and recovers after restart. Verify units, repeated instances, face maps, missing features and bounded storage. |
| **H04** | Hiram CAM maintainers add the optional pinned CamCraft adapter, simulation, post packs, per-setup receipts and offline distribution. | H03 | Test generated NC against Core's independent checks, post drift and unsupported instructions. Disabling programming leaves analysis and BYO-CAM available. Production still requires section 12 qualification. |

[Analysis Situs](https://www.analysissitus.org/features/features_recognize-cnc-milling-features.html) places advanced pocket and thread recognition, accessibility checks and annotated glTF export in its commercial CNC SDK. Before H03, select licensed components with suitable deployment terms or schedule implementation and validation in Hiram. Report unavailable capabilities as unknown and route affected work to review.

### Durability and acceptance tests

Core owns business state. Hiram owns local compute and retained results. Follow the [FDM recovery design](https://github.com/vaquero-labs/faenor/blob/1e0e92faaa6723fac74a54c8b28c6fe9c3fa9419/docs/fdm-intent/technical-plan.md#one-workflow-invocation-per-due-tick) for both workers. Commit the request, authority, opaque key, manifest bytes, pins, generation, phase, tick and due time before worker I/O. Scan due work at startup and periodically. Perform I/O in named DBOS steps and condition each state change on the current generation, phase and tick. A stale completion may be archived for audit but cannot release work.

Verify receipts and stream artifacts into durable private storage. In one transaction record the evidence, verification work, audit event and ACK obligation, or record an explicit discard. Reconcile ambiguous ACKs using the original receipt digest. Disabling an integration stops new admissions while allowing lookup, cancellation, collection and ACK. Worker success never authorizes physical dispatch.

| Failure injected | Required result |
| --- | --- |
| Crash before the first DBOS tick, lost submit reply, withdrawal during compute or lost ACK | Recover the original key and authority. Import at most once, retain a disposition and prevent stale approval. |
| Replace only the drawing, renumber faces or change the approved post | Invalidate the affected bindings, offers and releases. Require renewed review. |
| Second dispatch, job reassignment, connection edit or restart during staging | Hold the machine and job leases until reconciliation. The schema 4 review reproduced all three conflicting writes when only the state enum was widened. |
| Reused program number, stale telemetry, dry run or repeated finish | Hold ambiguous runs for review. Prevent duplicate material issues and premature job completion. |
| Failed first article, replacement billet or competing allocation of the last remnant | Block downstream operations until disposition. Trace each issue to its physical allocation and permit only one winning reservation. |
| Restricted filename or drawing excerpt queued before reclassification | Recheck access at delivery and replay. No technical data reaches unauthorized providers, search results, notifications or payment metadata. |
| Replay `mfg.cnc.program_ready` through the outbox | CNC subscribers receive the event, FDM-only subscribers skip it and the floor bridge carries only the four approved fields. |
