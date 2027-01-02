// SPDX-License-Identifier: AGPL-3.0-only
//! Sandboxed execution runner binding `WasmSandboxConfig` to both:
//! 1. Pure-Rust `hiram-verify-kernel` NC/FDM checks (`FuelMeter`, `MemoryBudget`,
//!    epoch deadlines, trap injection), and
//! 2. WebAssembly `.wasm` binary modules via our pure-Rust NaN-canonicalizing
//!    interpreter (plus optional live `wasmtime` CLI execution when installed
//!    and/or `--features wasmtime` is enabled).
//!
//! Invariant: ZERO trap, fuel exhaustion, epoch interruption, memory limit, or
//! forbidden import can EVER produce `Verdict::Pass` — every fault fails closed
//! to `Verdict::Unknown`.

use std::path::Path;
use std::process::Command;

use hiram_verify_kernel::{
    FdmPhysicsOptions, FdmPhysicsReport, FdmPolicy, FdmReferenceField, FdmVerifyReport,
    KernelBudget, KernelFault, MachineProfile, MotionSegment, NcContext, NcVerifyReport,
    TrapInjection, Verdict, verify_fdm_bounded_fail_closed, verify_fdm_physics,
    verify_nc_bounded_fail_closed,
};

use crate::config::{SandboxError, WasmSandboxConfig, detect_wasm_toolchain, wasmtime_cli_args};
use crate::wasm_vm::{WasmModule, WasmVal, WasmVm};

/// Result of running a sandboxed NC verification check.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxedNcResult {
    pub report: NcVerifyReport,
    pub verdict: Verdict,
    pub fault: Option<KernelFault>,
}

/// Result of running a sandboxed FDM verification check.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxedFdmResult {
    pub report: FdmVerifyReport,
    pub verdict: Verdict,
    pub fault: Option<KernelFault>,
}

/// Result of running a sandboxed FDM v2 physics verification check.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxedFdmPhysicsResult {
    pub report: FdmPhysicsReport,
    pub verdict: Verdict,
    pub fault: Option<KernelFault>,
}

/// Result of executing a `.wasm` binary export under strict `WasmSandboxConfig`.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxedWasmResult {
    pub verdict: Verdict,
    pub outputs: Vec<WasmVal>,
    pub fault: Option<KernelFault>,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
}

/// Hardened sandbox host executing pure verification kernels & `.wasm` guests.
#[derive(Clone, Debug)]
pub struct KernelSandbox {
    config: WasmSandboxConfig,
}

impl KernelSandbox {
    /// Validate `WasmSandboxConfig` fail-closed and construct a sandbox host.
    pub fn new(config: WasmSandboxConfig) -> Result<Self, SandboxError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &WasmSandboxConfig {
        &self.config
    }

    fn make_budget(&self, trap: TrapInjection) -> KernelBudget {
        KernelBudget::with_epoch(
            self.config.fuel_limit,
            self.config.epoch_deadline,
            self.config.store_memory_limit_bytes,
        )
        .with_trap(trap)
    }

    /// Execute `verify_nc_bounded` under `WasmSandboxConfig` limits (fail-closed -> `Unknown`).
    pub fn run_nc(
        &self,
        program: &str,
        context: &NcContext,
        trap: TrapInjection,
    ) -> SandboxedNcResult {
        let mut budget = self.make_budget(trap);
        let report = verify_nc_bounded_fail_closed(program, context, &mut budget);
        let fault = report.fault.clone();
        // Defense-in-depth invariant: any fault MUST NEVER report Pass.
        let verdict = if fault.is_some() {
            Verdict::Unknown
        } else {
            report.verdict
        };
        SandboxedNcResult {
            report,
            verdict,
            fault,
        }
    }

    /// Execute `verify_fdm_bounded` under `WasmSandboxConfig` limits (fail-closed -> `Unknown`).
    pub fn run_fdm(
        &self,
        gcode: &str,
        policy: &FdmPolicy,
        reference: Option<&FdmReferenceField>,
        trap: TrapInjection,
    ) -> SandboxedFdmResult {
        let mut budget = self.make_budget(trap);
        let report = verify_fdm_bounded_fail_closed(gcode, policy, reference, &mut budget);
        let fault = report.fault.clone();
        let verdict = if fault.is_some() {
            Verdict::Unknown
        } else {
            report.verdict
        };
        SandboxedFdmResult {
            report,
            verdict,
            fault,
        }
    }

    /// Execute `verify_fdm_physics` under `WasmSandboxConfig` limits (fail-closed -> `Unknown`).
    pub fn run_fdm_physics(
        &self,
        segments: &[MotionSegment],
        machine: Option<&MachineProfile>,
        raw_gcode_lines: Option<&[&str]>,
        options: FdmPhysicsOptions,
        trap: TrapInjection,
    ) -> SandboxedFdmPhysicsResult {
        let mut budget = self.make_budget(trap);
        let report = verify_fdm_physics(segments, machine, raw_gcode_lines, &mut budget, options);
        let fault = report.fault.clone();
        // Defense-in-depth invariant: any fault MUST NEVER report Pass.
        let verdict = if fault.is_some() {
            Verdict::Unknown
        } else {
            report.verdict
        };
        SandboxedFdmPhysicsResult {
            report,
            verdict,
            fault,
        }
    }

    /// Execute a real WebAssembly 1.0 `.wasm` binary module inside the pure-Rust
    /// NaN-canonicalizing interpreter. Every trap / fuel exhaustion / memory limit /
    /// epoch interruption / forbidden import fails closed to `Verdict::Unknown`.
    pub fn run_wasm_module(
        &self,
        wasm_bytes: &[u8],
        export_name: &str,
        args: &[WasmVal],
    ) -> SandboxedWasmResult {
        let module = match WasmModule::parse(wasm_bytes) {
            Ok(m) => m,
            Err(fault) => {
                return SandboxedWasmResult {
                    verdict: Verdict::Unknown,
                    outputs: Vec::new(),
                    fault: Some(fault),
                    fuel_consumed: 0,
                    memory_bytes: 0,
                };
            }
        };
        let mut vm = match WasmVm::instantiate(module, self.config.clone()) {
            Ok(v) => v,
            Err(fault) => {
                return SandboxedWasmResult {
                    verdict: Verdict::Unknown,
                    outputs: Vec::new(),
                    fault: Some(fault),
                    fuel_consumed: 0,
                    memory_bytes: 0,
                };
            }
        };
        match vm.call_export(export_name, args) {
            Ok(outputs) => SandboxedWasmResult {
                verdict: Verdict::Pass,
                outputs,
                fault: None,
                fuel_consumed: vm.fuel.consumed(),
                memory_bytes: vm.memory().len(),
            },
            Err(fault) => SandboxedWasmResult {
                verdict: Verdict::Unknown,
                outputs: Vec::new(),
                fault: Some(fault),
                fuel_consumed: vm.fuel.consumed(),
                memory_bytes: vm.memory().len(),
            },
        }
    }

    /// Optional live `wasmtime` CLI invocation (available whenever `wasmtime` is
    /// installed on `PATH`, and explicitly exercised under `--features wasmtime`).
    /// Never fakes success when `wasmtime` is absent.
    pub fn invoke_wasmtime_cli(
        &self,
        wasm_path: &Path,
        export_name: &str,
        args: &[&str],
    ) -> Result<String, SandboxError> {
        let status = detect_wasm_toolchain();
        let bin = status.wasmtime_path.ok_or_else(|| {
            SandboxError::WasmtimeUnavailable(
                "wasmtime CLI not found on PATH (offline host)".to_string(),
            )
        })?;
        let mut cli_args = wasmtime_cli_args(&self.config)?;
        cli_args.push("--invoke".to_string());
        cli_args.push(export_name.to_string());
        cli_args.push(wasm_path.display().to_string());
        for a in args {
            cli_args.push((*a).to_string());
        }
        let out = Command::new(&bin)
            .args(&cli_args)
            .output()
            .map_err(|e| SandboxError::Io(e.to_string()))?;
        if !out.status.success() {
            return Err(SandboxError::Io(format!(
                "wasmtime exited non-zero: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

/// Compile-time check marker confirming `--features wasmtime` compiles cleanly offline.
#[cfg(feature = "wasmtime")]
pub const WASMTIME_FEATURE_ENABLED: bool = true;
#[cfg(not(feature = "wasmtime"))]
pub const WASMTIME_FEATURE_ENABLED: bool = false;
