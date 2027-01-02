// SPDX-License-Identifier: AGPL-3.0-only
//! Strict deterministic WASM sandbox configuration (`WasmSandboxConfig`) and
//! offline toolchain probe (`wasm32-unknown-unknown`, `wasm32-wasip2`, `wasmtime`).

use std::fmt;
use std::process::Command;

/// Minimum enforced WASM linear memory `StoreLimits` ceiling (16 MiB).
pub const MIN_STORE_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum enforced WASM linear memory `StoreLimits` ceiling (64 MiB).
pub const MAX_STORE_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// WebAssembly specification linear memory page size (64 KiB).
pub const WASM_PAGE_BYTES: usize = 65_536;

/// Sandbox configuration matching Hiram Wave 2C `WASM` hardening requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmSandboxConfig {
    /// MUST be `true`: canonicalize all NaN payloads to deterministic IEEE-754 quiet NaN.
    pub cranelift_nan_canonicalization: bool,
    /// MUST be `true`: enforce deterministic instruction fuel exhaustion.
    pub consume_fuel: bool,
    /// MUST be `true`: enforce cooperative epoch interruption deadlines.
    pub epoch_interruption: bool,
    /// Linear memory limit (`StoreLimits`) strictly bounded within `16 MiB..=64 MiB`.
    pub store_memory_limit_bytes: usize,
    /// Deterministic fuel allowance per guest execution.
    pub fuel_limit: u64,
    /// Cooperative epoch deadline per guest execution.
    pub epoch_deadline: u64,
    /// Pure `verify-kernel` guests MUST set `false` (0 WASI / env imports).
    pub allow_wasi_imports: bool,
    /// Maximum call stack depth inside the WASM interpreter.
    pub max_call_depth: usize,
}

impl Default for WasmSandboxConfig {
    fn default() -> Self {
        Self::strict_default()
    }
}

impl WasmSandboxConfig {
    /// Strict hardened default configuration (16 MiB `StoreLimits`, canonical NaN, fuel + epoch).
    pub const fn strict_default() -> Self {
        Self {
            cranelift_nan_canonicalization: true,
            consume_fuel: true,
            epoch_interruption: true,
            store_memory_limit_bytes: MIN_STORE_MEMORY_BYTES,
            fuel_limit: 5_000_000,
            epoch_deadline: 1_000_000,
            allow_wasi_imports: false,
            max_call_depth: 128,
        }
    }

    /// Maximum legal WASM linear memory pages (`64 KiB` each) allowed by `store_memory_limit_bytes`.
    pub const fn max_memory_pages(&self) -> u32 {
        (self.store_memory_limit_bytes / WASM_PAGE_BYTES) as u32
    }

    /// Fail-closed validation of sandbox invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !self.cranelift_nan_canonicalization {
            return Err(SandboxError::InsecureConfig(
                "cranelift_nan_canonicalization must be true for deterministic G8 execution",
            ));
        }
        if !self.consume_fuel {
            return Err(SandboxError::InsecureConfig(
                "consume_fuel must be true to bound guest execution",
            ));
        }
        if !self.epoch_interruption {
            return Err(SandboxError::InsecureConfig(
                "epoch_interruption must be true for cooperative host preemption",
            ));
        }
        if !(MIN_STORE_MEMORY_BYTES..=MAX_STORE_MEMORY_BYTES)
            .contains(&self.store_memory_limit_bytes)
        {
            return Err(SandboxError::InsecureConfig(
                "store_memory_limit_bytes must be within 16 MiB..=64 MiB",
            ));
        }
        if self.fuel_limit == 0 {
            return Err(SandboxError::InsecureConfig("fuel_limit must be > 0"));
        }
        if self.epoch_deadline == 0 {
            return Err(SandboxError::InsecureConfig("epoch_deadline must be > 0"));
        }
        if self.max_call_depth == 0 {
            return Err(SandboxError::InsecureConfig("max_call_depth must be > 0"));
        }
        Ok(())
    }
}

/// Host sandbox configuration or tooling error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxError {
    InsecureConfig(&'static str),
    WasmtimeUnavailable(String),
    Io(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureConfig(msg) => write!(f, "insecure_sandbox_config: {msg}"),
            Self::WasmtimeUnavailable(msg) => write!(f, "wasmtime_unavailable: {msg}"),
            Self::Io(msg) => write!(f, "sandbox_io_error: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Translate `WasmSandboxConfig` to canonical `wasmtime` CLI hardening flags.
pub fn wasmtime_cli_args(cfg: &WasmSandboxConfig) -> Result<Vec<String>, SandboxError> {
    cfg.validate()?;
    Ok(vec![
        "-C".to_string(),
        "cranelift-nan-canonicalization=y".to_string(),
        "-W".to_string(),
        format!("max-memory-size={}", cfg.store_memory_limit_bytes),
        "-W".to_string(),
        "epoch-interruption=y".to_string(),
        "--fuel".to_string(),
        cfg.fuel_limit.to_string(),
    ])
}

/// Offline inspection of installed WebAssembly compilation & runtime tools on this host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmToolchainStatus {
    pub has_wasm32_unknown_unknown: bool,
    pub has_wasm32_wasip2: bool,
    pub wasmtime_path: Option<String>,
    pub installed_targets: Vec<String>,
}

/// Probe `rustup target list --installed` and `which wasmtime` honestly without network calls.
pub fn detect_wasm_toolchain() -> WasmToolchainStatus {
    let installed_targets = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let has_wasm32_unknown_unknown = installed_targets
        .iter()
        .any(|t| t == "wasm32-unknown-unknown");
    let has_wasm32_wasip2 = installed_targets.iter().any(|t| t == "wasm32-wasip2");

    let probe_cmd = if cfg!(windows) { "where" } else { "which" };
    let wasmtime_path = Command::new(probe_cmd)
        .arg("wasmtime")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .find(|s| !s.is_empty())
                .map(ToString::to_string)
        });

    WasmToolchainStatus {
        has_wasm32_unknown_unknown,
        has_wasm32_wasip2,
        wasmtime_path,
        installed_targets,
    }
}
