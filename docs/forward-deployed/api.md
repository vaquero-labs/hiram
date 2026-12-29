# Hiram product and API decisions

**Hiram is a local manufacturing toolchain with one job protocol.**

**Product direction** — One API for CAD conversion, geometry analysis, 3D printing and CNC verification. Run jobs on your own machines and trace each result to the files and settings used.

**Published beta** — The [v0.0.2-beta installer](../../README.md#quick-start) measures four approved STEP models, slices supported 3MF projects and checks a limited three-axis NC dialect against a pinned setup. Three profiles share a durable job protocol over local sockets and stdio.

**Source preview** — The [v0.0.3-beta review](../releases/v0.0.3-beta.md) covers the implemented gateway, SDKs, native client and additional workers. Use that review for observed coverage and the design below for target behavior.

**Technical description** — Hiram executes versioned computational geometry, additive manufacturing and numerical control jobs in worker processes. Each journal records job identity and state transitions. A terminal receipt binds the exact manifest digest, execution and outcome to the output descriptors. A verifier reports findings and the limits of its coverage. The receipt and archived inputs let a reviewer check which bytes were submitted. Physical conformance requires independent measurement.

“Industrial file processing” describes the inputs but misses geometry, motion and evidence. “Toolchain” fits the collection of engines and developer tools. “Runtime” describes what integrators deploy and the common lifecycle they rely on. Reserve “formally verified” for an identified property, model or implementation with a published scope and assumptions.

[Task graph](README.md#first-developer-integration) · [Implementation paths](../research/forward-deployed.md#api-and-abi-integration) · [Formal models and live traces](../../spec/models/README.md)

## One Hiram API

Use **Hiram API** as the singular heading. Organize discovery around four things a user wants to do. Each row is a capability of the same service, with one client, one operation key space per principal and a common receipt envelope with profile-specific fields. A particular installation may enable only some rows.

| Capability | Proposed CLI | Proposed REST operations | First supported scope |
| --- | --- | --- | --- |
| **CAD file conversion** | `hiram file convert` | `POST /v1/file/convert` | Approved STEP to GLB preview. Disclose representation loss. |
| **Geometry analysis** | `hiram file analyze`, `hiram file volume` | `POST /v1/file/{analyze,volume,surface-area}` | STEP metrics, bounds, features and face map. Mass and center of mass need additional evidence. |
| **3D printing** | `hiram fdm slice`, `hiram fdm verify` | `POST /v1/fdm/{slice,verify}` | Approved 3MF slicing first. Advertise independent verification only when qualified. |
| **CNC verification** | `hiram cam verify --program … --context …` | `POST /v1/cam/verify` | External NC against a pinned setup. Return findings, motion and coverage. |

**Proposed command layout.** The [current dispatcher](../../cli/main.rs) has no top-level `serve`. Add it as the single REST entry point. Keep `hiram api` for discovery and raw requests. The file, FDM and CAM commands are typed clients. An agent invokes the same operations via MCP. Product documentation can group the four capabilities without creating four services or publishing engine-specific libraries.

```sh
# Proposed interface. Start the local service once.
hiram serve --listen 127.0.0.1:8080

# From a second terminal, using one configured client connection.
hiram api GET /v1/capabilities
hiram file convert part.step --to glb --out part.glb --key preview-01
hiram file analyze part.step --key analysis-01
hiram api GET /v1/async/operations/preview-01
```

- **Serve.** Start with a loopback listener and authenticated requests. Connect the router to configured local worker sockets. Check profile, authority, pins and limits before admission. Preserve `hiram cam serve`, `hiram cam verify serve`, `hiram orca serve` and their stdio modes for operators. Keep `cam verify doctor` intact. Restarting the HTTP listener must leave worker jobs recoverable.
- **Discover.** Serve one operation catalog. `GET /v1/capabilities` reports the caller's enabled operations, input/output pairs, limits, readiness and fidelity. OpenAPI describes what the software understands. An unavailable slicer should leave CAD requests usable. A programming client can choose the same operation through the C ABI.
- **Share identity.** Route every public binding through the same durable reservation logic. A CLI or native client using local IPC must reach that router to resume a REST key. Direct v1 worker connections retain their existing authority-local keys. Never silently redirect a public key to an uncoordinated worker.
- **Keep one native ABI.** Ship one `hiram.h` and one `libhiram_client` with a versioned client handle, typed operation requests, submit, lookup, cancel, read, ACK and release. A new converter adds a capability and request schema. It does not require a new driver library or expose OCCT objects to the caller.

### First conversion

For a new request, bind `file.convert`, the input descriptor, target `glb`, preview policy and worker pins before dispatch. Run the existing `analyze.v1` profile. Return the original `glb` artifact with its receipt and face-map reference. The CLI writes `--out` on the client. A server must never interpret that argument as a destination path on the server. If the caller already has a completed analysis, download its `glb` role directly to avoid a second job.

The [mesh writer](../../workers/cam/src/native.rs) emits triangulated positions in metres, mapping model coordinates from millimetres as `[x, z, -y] / 1000`. This is a visualization export. It does not preserve analytic surfaces or editable design history. Require a versioned conversion job for a different representation, geometry repair, custom tessellation or a new writer. Publish each format pair with unit, frame, fidelity and unsupported-feature checks.

The [live preview probe](../../benchmarks/probe_primitives.py) on the recorded FTC 09 build returned a 161,824-byte GLB with 6,628 triangles and 158 face-map entries. The digest `39101b90c3c1526b5c9cc02463a8e6402935da454d59363300acea07ad253c7a` matched the receipt and face map after restart. That is a fixture result for the worker. The proposed CLI and REST route still need implementation.

## One contract and several bindings

**Recommendation for D6.** Adopt one public operation model, with a stable C client ABI for native consumers. Version the job kinds, transport and ABI independently. Clients can request a capability, follow a durable job and verify the result without loading geometry or slicer engines. Preserve the separate worker journals, authorization boundaries and profile limits.

| Layer | Authority | What a change must preserve |
| --- | --- | --- |
| Domain operations | Proposed `crates/wire` plus a typed operation catalog | Operation ID, required inputs and pins, units, scope, errors, result roles, limits and schema version. Include validators for rules schemas cannot express. |
| Local protocols | [v1 frames](../../workers/orca/spec/v1/README.md), later a negotiated v2 socket | Authority, key, exact bytes, cancellation, claim ownership and receipt replay. Changing an HTTP path cannot reinterpret a stored job. |
| HTTP and SDKs | Generate OpenAPI, then client types and calls for `hiram-client`, `hiram`, `hiram-go` and `@hiram/sdk` | Identical operation semantics. Keep local binary transport, retries and streaming in small tested adapters outside generated code. |
| CLI and agents | `hiram api`, `hiram file` and `hiram mcp serve` over the same client | Scope tools to enrolled operations. Keep stdout clean for [MCP stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). Give agents scoped input handles, findings and coverage. |
| Native and component hosts | Versioned `hiram.h`, static/shared `libhiram_client` and a [WIT](https://component-model.bytecodealliance.org/design/wit.html) interface | Explicit ownership, lengths, handle lifetime, error mapping and host imports. C and WASI components have different calling conventions. Share semantic tests. |

Generate the C header from a deliberately small Rust FFI module using [cbindgen](https://github.com/mozilla/cbindgen/blob/main/docs.md). Keep handles opaque, define the allocator and release function, and prevent [unwinding across the ABI](https://doc.rust-lang.org/nomicon/ffi.html#ffi-and-unwinding). Process isolation limits a worker crash. It cannot fix a caller passing an invalid pointer. Publish ABI versions and supported target triples.

## Feature and delivery sequence

| Stage | Features and task IDs | Observable value |
| --- | --- | --- |
| Foundation | `BASE`, then `WIRE` and `INVARIANTS` alongside `FENCE` and `SPACE`. Follow with `SCHEMA`, `BOUNDS` and `ROUTE`. | A retry after a deployment still finds the original work. A changed request conflicts. |
| First integration | `SERVE → HTTP → CLIENTS`. Discovery, STEP analysis, volume and surface area, operation lookup, cancel, receipt, download and explicit ACK. Add `CONVERT` for preview export. | An estimator submits FTC 09, loses the response, then retrieves its volume and preview from another language. |
| Phase 1 coverage | `MCP`, `NCAPI` for external programs, `SLICEAPI` for approved profiles, `PLATEAPI` for independent FDM checks, `FILES` for mass, center of mass and additional conversion pairs. Score `API_V1`. | A review application can distinguish an unavailable check, a failed job, an inconclusive result and a measured violation. |
| Optional live view | `SSE` after `CLIENTS`. One-way updates over HTTP with polling fallback. | A browser can follow a job over a read-only stream. |
| Phase 2 | `ABI` and `WIT` can proceed independently. `STREAM → WATCH` adds multiplexed UDS v2 and WebSocket. `FLIGHT` handles bulk geometry. Score `PARITY`. | Plugins and remote clients can consume the same evidence without linking the engines. |

The [planner](check_plan.py) supplies all prerequisite edges. Use `--target CLIENTS` for the first integration, `--target API_V1` for the v1 review and `--target PARITY` for the complete matrix. The PRD schedules FR-API-1 through 3 in Phase 1 yet includes SDK support for the Phase 2 protocol. Publish v1 availability per operation and leave the v2 cells open until that protocol has vectors.

### What one call means

1. The client chooses the external key before upload. Authenticate the principal and bind `(principal, external key)` to a durable record. Store operation, options, input descriptors, profile, authority, worker key, resolved pins, version and exact manifest bytes. Enforce uniqueness for the internal worker key within its authority too. Keep a stable principal identity across credential rotation.
2. A gateway reservation and a worker admission are separate commits. A competing reservation must read the winner. Identical requests reconcile with the original journal. Respond with a conflict for a different operation or request, even when the worker manifest is identical. Expose pending admission explicitly. A lost binding or missing previously observed job requires investigation.
3. Return the operation location. Lookup remains authoritative. Fetch the raw receipt, verify identity, then check each output length and digest. The designated owner archives before ACK. The volume projection must link to the original `metrics` bytes. A typed JSON number alone cannot stand in for the verified file.
4. Hold a negative or uncertain verification. Never start equipment, transfer a program or record an inspection on retry. Worker loss can produce a second claim. Promise one logical job and at most one terminal publication per durable binding, conditioned on retaining that binding and its journal.

**Why bind the operation?** Volume and area both read the same `analyze.v1` metrics. The worker sees identical input bytes and manifest for both. Deduplicating solely on manifest digest can silently turn a volume retry into an area request. The [model](../../spec/models/operation.py) demonstrates this in four steps. For a client that needs both, return both fields from one analysis or let it read the same verified artifact.

## OpenAPI version decision

Use the [generator evaluation plan](../research/forward-options.md#wire-through-parity) before selecting a client generator. In particular, [Progenitor](https://github.com/oxidecomputer/progenitor/blob/main/README.md) documents 3.0.x input. Test the actual 3.1 operations, binary downloads and failure behavior in all four languages.

Keep the PRD's **3.1 compatibility contract** at `GET /` and `GET /openapi.json`. Generate **3.2.0** with the streaming operation at a proposed `GET /openapi-3.2.json`. Use a single registry to produce both. Compare operation IDs, parameters, common schemas, auth requirements, errors and examples. Publish the projection differences. Promote 3.2 to the default only after explicit D6 review and tested SDK migration.

- [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.1.html#media-type-object) can name `text/event-stream`. [OpenAPI 3.2](https://spec.openapis.org/oas/v3.2.0.html#special-considerations-for-server-sent-events) defines per-item streaming semantics with `itemSchema`. That is useful for SSE. It provides no delivery or restart guarantee.
- Prefer axum with [utoipa 6](https://docs.rs/utoipa/6.0.0/utoipa/attr.path.html) for the first experiment. [Axum supports SSE](https://docs.rs/axum/latest/axum/response/sse/struct.Sse.html). The inspected [Dropshot emitter](https://docs.rs/dropshot/latest/src/dropshot/api_description.rs.html#678) sets `3.0.3`. An independent emitter would be necessary for that implementation.
- [Zoo](https://zoo.dev/docs/developer-tools/api) documents root discovery, file endpoints and async lookup. Its [authentication guide](https://zoo.dev/docs/developer-tools/api/authentication?lang=go) shows first-message WebSocket headers. Its [Rust client](https://github.com/KittyCAD/kittycad.rs) gates releases on regeneration. Its [CLI](https://github.com/KittyCAD/cli) combines generated and bespoke commands. These are useful precedents. I could not establish a single generator for all four SDKs or a universal 25 MB cutoff.
- [Go generator 3.1 support](https://github.com/oapi-codegen/oapi-codegen/discussions/2478) and the [3.2 discussion](https://github.com/oapi-codegen/oapi-codegen/issues/2436) illustrate why each tool needs a pinned smoke test. Parsing a document, generating a compiling client and receiving typed events before EOF are separate results.

### Emission experiment

The [isolated Rust probe](../research/probes/openapi.rs) generated identical common paths and types on two runs. The streaming attribute alone emitted `itemSchema` under a **3.1.0** header. Selecting `OpenApiVersion::Version32` explicitly yielded `3.2.0` and an event schema reference. The 3.1 projection omits the optional event operation. These are small illustrative paths. The experiment checks emission only.

To reproduce from the repository root use a temporary Cargo project outside Hiram's vendored workspace. The first run needs the public crates or a populated cache. Tested with Rust 1.99.1, utoipa 6.0.0, utoipa-gen 6.0.1 and serde_json 1.0.157.

```sh
out=$(mktemp -d)
mkdir "$out/src"
cp docs/research/probes/openapi.rs "$out/src/main.rs"
cat > "$out/Cargo.toml" <<'TOML'
[package]
name = "hiram-schema-probe"
version = "0.1.0"
edition = "2024"

[dependencies]
utoipa = "=6.0.0"
utoipa-gen = "=6.0.1"
serde_json = "=1.0.157"
TOML
(cd "$out" && cargo run --quiet > first && cargo run --offline --locked --quiet > second && cmp first second && cat first)
```

## Live updates

Propose `GET /v1/async/operations/{key}/events` for SSE alongside the PRD's bidirectional `/v2/ws/session`. Resolve the PRD's other watch path, `/v1/ws/operations/{key}`, before publishing. Give one meaning to watch across transports. Phase 1 can poll the journal through its existing client with bounded fan-out. Phase 2 can subscribe to v2 Watch.

- Treat events as notifications of committed snapshots. The [events table](../../crates/runtime/src/schema.sql) stores transition metadata. It cannot reproduce every historical snapshot. Allow coalescing and fetch the latest snapshot on connection, a revision gap, reconnect or queue overflow. Register then recheck the head to close the read/subscribe race.
- Scope the cursor to one principal, binding, authority and job. Encode positive revision as a decimal SSE `id`. Send `event: snapshot` with JSON in the string `data` field. Model the parsed envelope with `itemSchema` and describe `data` using `contentMediaType` and `contentSchema`. Parse and validate the inner JSON explicitly. Ignore stale events and reject contradictory bytes at equal revision.
- Follow [EventSource framing and Last-Event-ID](https://html.spec.whatwg.org/multipage/server-sent-events.html#the-last-event-id-header). Reauthorize each connection. Choose authenticated fetch streaming when the client needs an Authorization header. Keep credentials out of the URL. A future or foreign cursor requires a fresh authorized lookup. Close the observer explicitly when done. ACK and expiry can change availability after execution finishes.
- Compare time to first event, reconnect latency, memory per idle connection and slow-reader behavior against polling. Exercise split UTF-8, comments, multiline data, disconnect and replay. Keep file bytes on the verified download path. Use [Flight tickets](https://arrow.apache.org/docs/format/Flight.html) for authorized streams of typed arrays once the data model exists.

## Scoring G13

Freeze the matrix **before** running it. Each row names the operation, vector or live fixture, transport, binding, OS, expected outcome and evidence location. A missing required row is blocked. Unsupported cases require an explicit negative test. Publish the failed and blocked rows with the pass count. Keep the optional 3.2 experiment separate from the PRD's 3.1 requirement.

1. **Generation** — Two clean, offline generations must agree, including untracked outputs. Compile all clients, compare exported names and run compatibility checks against the previous release.
2. **Behavior** — Test missing versus null, duplicate keys, exact whitespace, sizes, mixed units, raw binary roles and 64-bit revisions. Compare results on the same recorded job byte for byte. Use separately declared numerical tolerances for independent recomputation.
3. **Failure** — Lose real HTTP replies at the admission and ACK boundaries. Race two requests, swap profiles, reconnect after restart and expire outputs. Require original identity and stable receipt. Simulate child SIGSEGV in an isolated C99 harness and require a successful subsequent call.
4. **Transport** — Run the same capability matrix across CLI, SDKs, MCP, C99 and WIT using supported REST, UDS and WebSocket bindings. Require independent v2 vectors. Evaluate Flight fidelity, descriptor lifetime, process isolation and memory limits with concrete system tests.
