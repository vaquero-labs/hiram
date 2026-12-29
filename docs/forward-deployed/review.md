# Hiram implementation review

For the subsequent Wave 2 implementation, see the [v0.0.3-beta readiness review](../releases/v0.0.3-beta.md). The findings below refer to the earlier merge.

28 December 2026 · macOS arm64 · merge `3d02c1d` plus the local review changes · [PRD](../../PRD.md) · [Tasks and release gates](README.md)

**Decision.** Proceed with a local demonstration on approved fixtures. Keep unattended print recovery, general CAD intake, production machining approval and G13 client parity open. The tested product is a local manufacturing toolchain with a job API and a C client ABI. Compute workers retain their own journals and process boundaries. An operation can succeed while its machining verdict is `fail`.

## What needs attention next

| Priority | Evidence and impact | Task and acceptance check |
| --- | --- | --- |
| 1 | Real OrcaSlicer 2.5.3 restart failed on the second execution with `engine_terminated` once. Five subsequent runs passed, including a repeat with the original temporary directory layout. This differs from the original lock timeout. The cause remains unknown. | **RECOVERY, FENCE, G1/G3**. Capture the termination signal, parent and descendant exit ordering, lock handoff and scratch cleanup per attempt. Repeat fault injection on each release host with the same pack. Retain every failed attempt. Require one job ID, one terminal receipt and a successful next job. |
| 2 | [Mass and centroid algorithms](../../workers/cam/src/native.rs) and [independent FDM verification](../../workers/orca/src/verify.rs) have local tests. [Three HTTP operations](../../crates/gateway/src/http.rs) still return 501. STEP conversion supports GLB previews. | **GEOMETRY, FILES, PLATEAPI**. First bind versioned manifests, inputs, units, frames, density or printer policy, result roles and provenance to durable jobs. Check unsupported inputs, retries, restart, expiry and raw receipts before advertising each operation. Keep `fdm.slice` independent of `fdm.verify`. |
| 3 | The [catalog](../../crates/wire/src/catalog.rs) drives descriptions and metadata. The [generator](../../crates/gateway/src/codegen.rs) also contains language-specific method bodies. Worker contract types still exist outside `crates/wire`. Regeneration alone can reproduce the same mistake twice. | **WIRE, SCHEMA, CLIENTS, G13**. Reuse validated wire types at worker boundaries, retain independent readers for comparison, run positive and negative vectors through every public method and validate both OpenAPI dialects independently. Include missing headers, changed descriptors and a wrong expected receipt. |
| 4 | The C client survived a deliberately crashing transport peer. The WIT world parses. Those checks cover a subset of the requested transports. The generated SDKs buffer SSE responses, and direct UDS support differs from HTTP. | **ABI, WIT, SSE, WATCH**. Instantiate a guest with the host-provided client, test cancellation versus handle drop, and check incremental event delivery before the HTTP connection closes. Run the same recovery vectors for each supported transport. UDS v2, WebSocket and Flight remain unqualified. |
| 5 | The bounded models exercise invariants and deliberately broken variants. They do not establish equivalence to all Rust, C++ or OS behavior. | **BOUNDS, MODEL, DIALECT, PORTABLE**. Replay counterexamples against real workers, compare production controller traces and independently labeled parts, then repeat across OS and CPU targets. Treat the checks below as fixture evidence. |

## Defects corrected during review

| Area | Correction and regression coverage |
| --- | --- |
| [Gateway authorization and journal](../../crates/gateway/src/service.rs) | Recheck current profile access on existing jobs, including receipt, artifact, cancel and ACK. Check source holds and pins before preview reuse. Reject mismatched recorded ACK digests. [Tests](../../crates/gateway/tests/integration.rs) exercise revoked access and conflicting observations. |
| [Durable observations](../../crates/gateway/src/router.rs) | Compare the latest stored revision in the SQLite transaction. A delayed earlier reply returns a retryable error. A contradictory job, receipt or same-revision snapshot persists an integrity hold. Repeated observations avoid rewriting unchanged rows. |
| [Projection and client integrity](../../crates/gateway/src/service.rs) | Use the same byte length and digest verification for projected data and raw downloads. Check report input identities and reject corrupt metrics. Require the HTTP receipt digest header and respect caller-supplied digests. Generated clients reject incomplete descriptors. |
| [NC stock model](../../workers/cam/src/verifier/model.rs) | Clamping a tip below the stock floor before testing flute reach could incorrectly erase an uncut cap. Check actual reach and apply the arc uncertainty in the conservative direction. The [one-cell regression](../../workers/cam/tests/verifier.rs) distinguishes 1.5 mm from 2 mm of flute reach when the tip is 1 mm below 1 mm of stock. |
| [Events and latency](../../crates/gateway/src/http.rs) | Pending admission uses revision 0. The first admitted revision remains distinct. A readiness wait on the listener and a private shutdown socket replaces the 10 ms sleep. Upload ownership moves to the transport without cloning the whole input. |
| [Build and contract checks](../../.github/workflows/check.yml) | Regenerate clients and schemas twice and replay against a real worker in CI. Report missing live configuration as skipped. Require the Python geometry oracle. Resolve ABI outputs through Cargo. Track native floating-point build settings. Fix TypeScript import checking and invalid numeric WIT name segments. |

## Observed results

- `make check` passed the installer checks, 167 Rust workspace tests and the Go gateway tests. The ordinary Rust pass lists two opt-in tests. Both were run separately. `make check-verify` passed 31 tests without native OCCT. Counts overlap across configurations.
- [Live replay](../../sdk/test_live.py) checked FTC 09 volume and area, all four receipt roles, preview reuse, gateway restart and repeat submission. Rust, Python, Go and TypeScript replayed one receipt, fetched metrics and rejected an incorrect digest. Python also exercised both NC verdicts over HTTP with `authorizesProduction=false`.
- The release CAM probes replayed seven jobs including three distinct 44 MiB programs. Surface contact passed, a 60 µm gouge failed and both G2 and G3 detected the 0.03 mm travel violation. Live NIST and journal replay checks passed. The independent Python models and plan checks passed.
- The slim release executable (16,067,616 bytes) passed the same live STEP, NC and SDK replay checks. Both development and slim builds sliced the approved 3MF using a separately installed OrcaSlicer pack. The client verified the package and report against each receipt and acknowledged both jobs.
- **Repeatability has two meanings here.** The independent slice jobs produced different raw package hashes. Comparing every archive member found only the G-code and its MD5 sidecar changed. One G-code line differed, the generator timestamp comment. The report changes were `elapsedMs` and `gcodeSha256`. Preserve exact raw bytes for receipt replay. Use a separately versioned comparison for motion equivalence across jobs.
- The independent FDM verifier processed 50,009 lines in 25.36 ms in a separate release test, with all five tests passing. This is one synthetic timing sample.
- The native C99 and C++ tests passed, including the SIGSEGV peer and recovery check. `wit-parser` 0.240.0 resolved the `hiram-client` world separately. TypeScript strict no-emit checking passed with Node types. Stable Clippy completed with warnings. Workspace formatting still differs from rustfmt across pre-existing files.
- The 26 standalone schemas fell from 577,642 to 38,416 bytes by retaining reachable definitions only. All local references resolved. Comparing roots and retained definitions with the merge showed only the intended event ID change.
- Local debug gateway timing used five warmups and 60 sequential fresh loopback connections per run to `GET /openapi.json`, in original, revised, revised, original order. Original medians were 11.08 and 11.21 ms. Revised medians were 1.23 and 0.69 ms. This measures connection handling and a cached document. It does not measure job throughput, storage latency under load or the release SLOs.

## Reproduce

Run from the repository root with the [build prerequisites](../../README.md#build-from-source), a C/C++ compiler, Python 3, Go 1.24+ and Node 24+. The tests need local TCP and Unix socket access. The SDK check creates a temporary home, provisions worker pins and starts its own gateway.

```sh
make check check-verify check-reports check-sdk-live
make build-slim build-cam check-live
python3 -B benchmarks/probe_verify.py --staging --expect corrected
python3 -B benchmarks/probe_primitives.py
python3 -B spec/models/replay.py --live
for model in operation publication geometry deposition; do
  python3 -B "spec/models/$model.py" || exit 1
done
python3 -B docs/forward-deployed/test_plan.py
HIRAM_ORCA_EMBED_IMAGE=none cargo test --release --frozen --target-dir target/slim \
  -p hiram-orca --test verify_fdm -- --test-threads=1 --nocapture
```

For the separate restart test, set `HIRAM_HOME` to a disposable home with the reviewed OrcaSlicer pack installed. The test deliberately stops its own worker.

```sh
HIRAM_ORCA_DIAGNOSTICS=1 cargo test --frozen -p hiram-orca --test live \
  -- --ignored --exact live_restart --nocapture
```

[Original technical plan](../../FORWARD_DEPLOYED_PRD.md) · [Formal models and assumptions](../../spec/models/README.md) · [Acceptance criteria](README.md#release-gates)
