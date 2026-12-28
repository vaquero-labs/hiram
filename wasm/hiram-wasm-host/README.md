# `hiram-wasm-host` (Isolated Opt-In WASM Sandbox & WIT Conformance Workspace)

This standalone Cargo workspace lives strictly outside the root Hiram workspace (`Cargo.toml`) and root `vendor/` directory (`docs/forward-deployed/wave2-implementation-plan.md` §2.4, §3.2, §3.4).

## Offline Zero-Dep Design

- **0 external third-party crates** required to compile and run offline (`cargo test --offline --manifest-path wasm/hiram-wasm-host/Cargo.toml`).
- Depends only on the pure-Rust, `#![no_std]`, `#![forbid(unsafe_code)]` leaf crate `crates/verify-kernel`.
- Implements:
  1. **`WasmSandboxConfig`** enforcing `cranelift_nan_canonicalization: true`, `consume_fuel: true`, `epoch_interruption: true`, `store_memory_limit_bytes` in `16..=64 MiB`, and `allow_wasi_imports: false` for pure verify-kernel guests.
  2. **Pure-Rust WebAssembly 1.0 binary validator & NaN-canonicalizing MVP interpreter** (`src/wasm_vm.rs`) auditing imports (`0` WASI/env imports), enforcing linear memory `StoreLimits`, per-instruction fuel metering, cooperative epoch interruption, canonical `f32`/`f64` NaN bit patterns, and explicit traps (`unreachable`, integer divide-by-zero, OOB memory) -> `KernelFault` -> `Verdict::Unknown` (NEVER `Verdict::Pass`).
  3. **Sandboxed `verify-kernel` runner & optional `--features wasmtime` gate** (`src/kernel_runner.rs`) ready for live `wasmtime` CLI invocation (when `wasmtime` is on `PATH`) or online `wasmtime` crate embedding without polluting root `vendor/`.
  4. **Full `wit/hiram.wit` (`hiram:toolchain@1.1.0`) Host Resource State Machine & Guest Conformance Suite** (`src/wit_host.rs`, `review.md` Priority 4): verifies handle allocation across `client`, `operation`, `receipt`, `byte-stream`, and `event-stream`, proves resource drop NEVER cancels or ACKs a durable job, verifies explicit `cancel`/`ack`, stale/revoked handle rejection, capability-gated authorization, reconnect by external key, and typed `ApiError` mapping.

## Testing

```sh
cargo test --frozen --manifest-path crates/verify-kernel/Cargo.toml
cargo test --offline --manifest-path wasm/hiram-wasm-host/Cargo.toml
cargo test --offline --features wasmtime --manifest-path wasm/hiram-wasm-host/Cargo.toml
```

## Optional Online Wasmtime Crate Embedding

When online crate provisioning is enabled in a dedicated environment, uncomment `wasmtime = { version = "29", optional = true, features = ["component-model", "cranelift"] }` in `wasm/hiram-wasm-host/Cargo.toml` — root `Cargo.toml`, `Cargo.lock`, and `vendor/` remain untouched.
