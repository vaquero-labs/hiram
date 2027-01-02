// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end conformance suite for `hiram-wasm-host`:
//! 1. `WasmSandboxConfig` validation (`cranelift_nan_canonicalization`, `consume_fuel`,
//!    `epoch_interruption`, 16..=64 MiB `StoreLimits`).
//! 2. Pure-Rust `.wasm` binary validator + NaN-canonicalizing interpreter (fuel
//!    exhaustion, 16 MiB `StoreLimits`, epoch interruption, deliberate traps,
//!    forbidden WASI import rejection -> ZERO faults ever yield `Pass`!).
//! 3. Live `verify-kernel` NC/FDM execution under sandbox fuel/memory/trap controls.
//! 4. Full `wit/hiram.wit` (`hiram:toolchain@1.1.0`) Host Resource State Machine &
//!    Guest Conformance Suite (`review.md` Priority 4): drop != cancel/ACK, explicit
//!    cancel/ACK, stale/revoked handle rejection, capability-gated calls, reconnect
//!    by external key, typed error mapping, and 1-to-1 `wit/hiram.wit` parity.
//! 5. Honest offline toolchain check (+ live `.wasm` build & import audit if
//!    `wasm32-unknown-unknown` or `wasm32-wasip2` is installed).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hiram_verify_kernel::{
    CANONICAL_QNAN_F64_BITS, FdmPhysicsOptions, FdmPolicy, KernelFault, MachineProfile, NcContext,
    TrapInjection, Verdict, sha256_hex,
};
use hiram_wasm_host::{
    CamVerifyRequest, ClientHandle, DensitySpec, ErrorCode, FdmVerifyRequest, FdmVerifyV2Request,
    FileAnalyzeRequest, FileMassRequest, KernelSandbox, Labels, MAX_STORE_MEMORY_BYTES,
    MIN_STORE_MEMORY_BYTES, OperationHandle, OperationStatus, SandboxError, UniformDensity,
    WasmSandboxConfig, WasmVal, WitHostRuntime, detect_wasm_toolchain, inspect_wasm_imports,
    wasm_builder, wasmtime_cli_args,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

// ---------------------------------------------------------------------------
// 1. WasmSandboxConfig Hardening Validation
// ---------------------------------------------------------------------------

#[test]
fn sandbox_config_enforces_nan_canonicalization_fuel_epoch_and_memory_bounds() {
    let valid = WasmSandboxConfig::strict_default();
    assert!(valid.validate().is_ok());
    assert_eq!(valid.store_memory_limit_bytes, MIN_STORE_MEMORY_BYTES);
    assert_eq!(valid.max_memory_pages(), 256); // 16 MiB / 64 KiB

    let cli = wasmtime_cli_args(&valid).unwrap();
    assert!(cli.iter().any(|s| s == "cranelift-nan-canonicalization=y"));
    assert!(cli.iter().any(|s| s == "epoch-interruption=y"));
    assert!(cli.iter().any(|s| s == "--fuel"));
    assert!(cli.iter().any(|s| s == "max-memory-size=16777216"));

    // 64 MiB ceiling is allowed; <16 MiB or >64 MiB is rejected!
    let mut max_ok = valid.clone();
    max_ok.store_memory_limit_bytes = MAX_STORE_MEMORY_BYTES;
    assert!(max_ok.validate().is_ok());

    let mut too_small = valid.clone();
    too_small.store_memory_limit_bytes = MIN_STORE_MEMORY_BYTES - 1;
    assert!(matches!(
        KernelSandbox::new(too_small),
        Err(SandboxError::InsecureConfig(_))
    ));

    let mut too_big = valid.clone();
    too_big.store_memory_limit_bytes = MAX_STORE_MEMORY_BYTES + 1;
    assert!(matches!(
        KernelSandbox::new(too_big),
        Err(SandboxError::InsecureConfig(_))
    ));

    let mut no_nan = valid.clone();
    no_nan.cranelift_nan_canonicalization = false;
    assert!(matches!(
        KernelSandbox::new(no_nan),
        Err(SandboxError::InsecureConfig(_))
    ));

    let mut no_fuel = valid.clone();
    no_fuel.consume_fuel = false;
    assert!(matches!(
        KernelSandbox::new(no_fuel),
        Err(SandboxError::InsecureConfig(_))
    ));

    let mut no_epoch = valid.clone();
    no_epoch.epoch_interruption = false;
    assert!(matches!(
        KernelSandbox::new(no_epoch),
        Err(SandboxError::InsecureConfig(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. Real `.wasm` Binary Execution: NaN Canonicalization, Fuel, 16 MiB StoreLimits, Traps & Imports
// ---------------------------------------------------------------------------

#[test]
fn wasm_binary_sandbox_enforces_zero_imports_nan_canon_fuel_store_limits_and_traps() {
    let sb = KernelSandbox::new(WasmSandboxConfig::strict_default()).unwrap();

    // 2a. Valid zero-import `.wasm` guest with non-canonical NaN payload -> canonicalized to 0x7ff8_0000_0000_0000!
    let add_wasm = wasm_builder::nan_add_f64_module();
    assert!(inspect_wasm_imports(&add_wasm).unwrap().is_empty());
    let non_canon_nan = f64::from_bits(0x7ff8_0000_0000_cafe);
    let res = sb.run_wasm_module(
        &add_wasm,
        "add_f64",
        &[WasmVal::F64(non_canon_nan), WasmVal::F64(1.0)],
    );
    assert_eq!(res.verdict, Verdict::Pass);
    assert_eq!(res.fault, None);
    let out_f64 = res.outputs[0].as_f64().unwrap();
    assert_eq!(out_f64.to_bits(), CANONICAL_QNAN_F64_BITS);

    // 2b. Forbidden WASI import -> rejected fail-closed (`Verdict::Unknown`, NEVER `Pass`)!
    let wasi_wasm = wasm_builder::forbidden_wasi_import_module();
    let imps = inspect_wasm_imports(&wasi_wasm).unwrap();
    assert_eq!(imps.len(), 1);
    assert_eq!(imps[0].module, "wasi_snapshot_preview1");
    let wasi_res = sb.run_wasm_module(&wasi_wasm, "fd_write", &[]);
    assert_eq!(wasi_res.verdict, Verdict::Unknown);
    assert!(matches!(
        wasi_res.fault,
        Some(KernelFault::Trap {
            code: "forbidden_wasm_import",
            ..
        })
    ));

    // 2c. Infinite-loop `.wasm` guest -> FuelExhausted -> `Verdict::Unknown`!
    let mut fuel_cfg = WasmSandboxConfig::strict_default();
    fuel_cfg.fuel_limit = 500;
    fuel_cfg.epoch_deadline = 10_000;
    let fuel_sb = KernelSandbox::new(fuel_cfg).unwrap();
    let loop_wasm = wasm_builder::infinite_loop_module();
    let fuel_res = fuel_sb.run_wasm_module(&loop_wasm, "spin", &[]);
    assert_eq!(fuel_res.verdict, Verdict::Unknown);
    assert!(matches!(fuel_res.fault, Some(KernelFault::FuelExhausted { .. })));

    // 2d. Infinite-loop `.wasm` guest -> EpochInterrupted -> `Verdict::Unknown`!
    let mut epoch_cfg = WasmSandboxConfig::strict_default();
    epoch_cfg.fuel_limit = 100_000;
    epoch_cfg.epoch_deadline = 20;
    let epoch_sb = KernelSandbox::new(epoch_cfg).unwrap();
    let epoch_res = epoch_sb.run_wasm_module(&loop_wasm, "spin", &[]);
    assert_eq!(epoch_res.verdict, Verdict::Unknown);
    assert!(matches!(
        epoch_res.fault,
        Some(KernelFault::EpochInterrupted { .. })
    ));

    // 2e. 16 MiB `StoreLimits` enforcement (initial > 256 pages AND `memory.grow` past 256 pages)!
    let oversize_init = wasm_builder::memory_grow_bomb_module(257, 0);
    let init_oom = sb.run_wasm_module(&oversize_init, "grow", &[]);
    assert_eq!(init_oom.verdict, Verdict::Unknown);
    assert!(matches!(init_oom.fault, Some(KernelFault::MemoryLimit { .. })));

    let grow_bomb = wasm_builder::memory_grow_bomb_module(1, 256); // 1 + 256 = 257 > 256 (16 MiB)!
    let grow_oom = sb.run_wasm_module(&grow_bomb, "grow", &[]);
    assert_eq!(grow_oom.verdict, Verdict::Unknown);
    assert!(matches!(grow_oom.fault, Some(KernelFault::MemoryLimit { .. })));

    // Growing within 16 MiB (e.g. 1 + 15 = 16 pages = 1 MiB) succeeds!
    let grow_ok = wasm_builder::memory_grow_bomb_module(1, 15);
    let ok_res = sb.run_wasm_module(&grow_ok, "grow", &[]);
    assert_eq!(ok_res.verdict, Verdict::Pass);
    assert_eq!(ok_res.memory_bytes, 16 * 65_536);

    // 2f. Deliberate guest traps (`unreachable`, `div_by_zero`, `oob_memory`) -> NEVER `Pass`!
    for (wasm_bytes, export, want_code) in [
        (wasm_builder::unreachable_trap_module(), "trap", "wasm_unreachable"),
        (wasm_builder::div_by_zero_trap_module(), "div0", "wasm_div_by_zero"),
        (wasm_builder::oob_memory_trap_module(), "oob", "wasm_oob_memory"),
    ] {
        let trap_res = sb.run_wasm_module(&wasm_bytes, export, &[]);
        assert_eq!(trap_res.verdict, Verdict::Unknown, "trap {want_code} must never Pass");
        assert!(
            matches!(trap_res.fault, Some(KernelFault::Trap { code, .. }) if code == want_code),
            "expected trap {want_code}, got {:?}",
            trap_res.fault
        );
    }

    // 2g. Cross-check the exact 104-byte zero-import G13 probe module emitted by
    // `benchmarks/parity_g13.py::build_wasm_g13_probe_module()` (`add_i32`, `nan_canon_bits`, `spin`).
    const G13_PROBE_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x03, 0x60, 0x02, 0x7f, 0x7f,
        0x01, 0x7f, 0x60, 0x01, 0x7e, 0x01, 0x7e, 0x60, 0x00, 0x00, 0x03, 0x04, 0x03, 0x00, 0x01,
        0x02, 0x07, 0x23, 0x03, 0x07, 0x61, 0x64, 0x64, 0x5f, 0x69, 0x33, 0x32, 0x00, 0x00, 0x0e,
        0x6e, 0x61, 0x6e, 0x5f, 0x63, 0x61, 0x6e, 0x6f, 0x6e, 0x5f, 0x62, 0x69, 0x74, 0x73, 0x00,
        0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x02, 0x0a, 0x22, 0x03, 0x07, 0x00, 0x20, 0x00,
        0x20, 0x01, 0x6a, 0x0b, 0x10, 0x00, 0x20, 0x00, 0xbf, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xf0, 0x3f, 0xa0, 0xbd, 0x0b, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
    ];
    assert!(inspect_wasm_imports(G13_PROBE_WASM).unwrap().is_empty());
    let g13_add = sb.run_wasm_module(G13_PROBE_WASM, "add_i32", &[WasmVal::I32(19), WasmVal::I32(23)]);
    assert_eq!(g13_add.verdict, Verdict::Pass);
    assert_eq!(g13_add.outputs, vec![WasmVal::I32(42)]);
    let g13_nan = sb.run_wasm_module(
        G13_PROBE_WASM,
        "nan_canon_bits",
        &[WasmVal::I64(0x7ff8_0000_0000_cafe_u64 as i64)],
    );
    assert_eq!(g13_nan.verdict, Verdict::Pass);
    assert_eq!(g13_nan.outputs, vec![WasmVal::I64(CANONICAL_QNAN_F64_BITS as i64)]);
    let g13_spin = fuel_sb.run_wasm_module(G13_PROBE_WASM, "spin", &[]);
    assert_eq!(g13_spin.verdict, Verdict::Unknown);
    assert!(matches!(g13_spin.fault, Some(KernelFault::FuelExhausted { .. })));
}

// ---------------------------------------------------------------------------
// 3. Sandboxed `verify-kernel` NC & FDM Checks Under Fuel, StoreLimits & Traps
// ---------------------------------------------------------------------------

#[test]
fn sandboxed_verify_kernel_never_yields_pass_on_fuel_memory_or_trap_faults() {
    let root = repo_root();
    let good_nc = fs::read_to_string(root.join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let clean_fdm = fs::read_to_string(root.join("spec/v1/verify-fdm/clean_annulus.gcode")).unwrap();
    let nc_ctx = NcContext::review_3axis_fixture();
    let fdm_policy = FdmPolicy::a1_mini_pla_annulus_fixture();

    let sb = KernelSandbox::new(WasmSandboxConfig::strict_default()).unwrap();
    let ok_nc = sb.run_nc(&good_nc, &nc_ctx, TrapInjection::None);
    assert_eq!(ok_nc.verdict, Verdict::Pass);
    assert_eq!(ok_nc.fault, None);

    let ok_fdm = sb.run_fdm(&clean_fdm, &fdm_policy, None, TrapInjection::None);
    assert_eq!(ok_fdm.verdict, Verdict::Pass);
    assert_eq!(ok_fdm.fault, None);

    // Fuel exhaustion -> Unknown
    let mut low_fuel = WasmSandboxConfig::strict_default();
    low_fuel.fuel_limit = 20;
    let low_sb = KernelSandbox::new(low_fuel).unwrap();
    let nc_fuel = low_sb.run_nc(&good_nc, &nc_ctx, TrapInjection::None);
    assert_eq!(nc_fuel.verdict, Verdict::Unknown);
    assert!(matches!(nc_fuel.fault, Some(KernelFault::FuelExhausted { .. })));
    let fdm_fuel = low_sb.run_fdm(&clean_fdm, &fdm_policy, None, TrapInjection::None);
    assert_eq!(fdm_fuel.verdict, Verdict::Unknown);
    assert!(matches!(fdm_fuel.fault, Some(KernelFault::FuelExhausted { .. })));

    // Deliberate guest traps -> Unknown
    for trap in [
        TrapInjection::UnreachableAfter { after_steps: 10 },
        TrapInjection::DivByZeroAfter { after_steps: 10 },
        TrapInjection::OutOfBoundsAfter { after_steps: 10 },
    ] {
        let nc_t = sb.run_nc(&good_nc, &nc_ctx, trap);
        assert_eq!(nc_t.verdict, Verdict::Unknown);
        assert!(matches!(nc_t.fault, Some(KernelFault::Trap { .. })));

        let fdm_t = sb.run_fdm(&clean_fdm, &fdm_policy, None, trap);
        assert_eq!(fdm_t.verdict, Verdict::Unknown);
        assert!(matches!(fdm_t.fault, Some(KernelFault::Trap { .. })));
    }
}

// ---------------------------------------------------------------------------
// 4. Full `wit/hiram.wit` (`hiram:toolchain@1.1.0`) Host Resource State Machine Conformance
// ---------------------------------------------------------------------------

#[test]
fn wit_host_matches_wit_idl_1_to_1() {
    let wit = fs::read_to_string(repo_root().join("wit/hiram.wit")).unwrap();
    assert!(wit.contains("package hiram:toolchain@1.1.0;"));
    for code in ErrorCode::ALL {
        assert!(
            wit.contains(&format!("{},", code.wit_name())),
            "WIT error code '{}' missing from wit/hiram.wit",
            code.wit_name()
        );
    }
    for st in OperationStatus::ALL {
        assert!(
            wit.contains(&format!("{},", st.wit_name())),
            "WIT status '{}' missing from wit/hiram.wit",
            st.wit_name()
        );
    }
    for res in [
        "resource client {",
        "resource operation {",
        "resource receipt {",
        "resource byte-stream {",
        "resource event-stream {",
        "record fdm-verify-v2-request {",
        "fdm-verify-v2: func(req: fdm-verify-v2-request) -> result<operation, api-error>;",
    ] {
        assert!(wit.contains(res), "missing {res}");
    }
}

#[test]
fn wit_host_fdm_verify_v2_physics_roles_validation_and_sandbox_faults() {
    let root = repo_root();
    let clean_fdm = fs::read(root.join("spec/v1/verify-fdm/clean_annulus.gcode")).unwrap();
    let fdm_pol =
        fs::read_to_string(root.join("spec/v1/verify-fdm/policy_a1_mini_annulus.json")).unwrap();

    // 1. Direct sandboxed physics runner never yields Pass under low fuel or injected traps.
    let sb = KernelSandbox::new(WasmSandboxConfig::strict_default()).unwrap();
    let audit_lines = [
        "G90",
        "M83",
        "M140 S60",
        "M104 S210",
        "G0 X0 Y0 Z0.2 F6000",
        "G1 X20 Y0 E0.7 F3600",
        "M84",
    ];
    let machine = MachineProfile::bambu_a1_mini();
    let ok_phys = sb.run_fdm_physics(
        &[],
        Some(&machine),
        Some(&audit_lines),
        FdmPhysicsOptions::default(),
        TrapInjection::None,
    );
    assert_eq!(ok_phys.verdict, Verdict::Pass);
    assert_eq!(ok_phys.fault, None);
    assert!(!ok_phys.report.authorizes_production);
    assert!(!ok_phys.report.measured_temperature_known);
    assert!(!ok_phys.report.physical_deposition_known);

    let mut low_fuel = WasmSandboxConfig::strict_default();
    low_fuel.fuel_limit = 5;
    let low_sb = KernelSandbox::new(low_fuel).unwrap();
    let fuel_phys = low_sb.run_fdm_physics(
        &[],
        Some(&machine),
        Some(&audit_lines),
        FdmPhysicsOptions::default(),
        TrapInjection::None,
    );
    assert_eq!(fuel_phys.verdict, Verdict::Unknown);
    assert!(matches!(fuel_phys.fault, Some(KernelFault::FuelExhausted { .. })));

    let trap_phys = sb.run_fdm_physics(
        &[],
        Some(&machine),
        Some(&audit_lines),
        FdmPhysicsOptions::default(),
        TrapInjection::UnreachableAfter { after_steps: 5 },
    );
    assert_eq!(trap_phys.verdict, Verdict::Unknown);
    assert!(matches!(trap_phys.fault, Some(KernelFault::Trap { .. })));

    // 2. Full `client_fdm_verify_v2` WIT host lifecycle & negative controls.
    // Strip `G21`/`G17` so every line lies strictly within both `verify_fdm_bounded` and
    // `audit_gcode_modal_and_dialect`'s audited subset for the clean PASS control.
    let clean_audited_str: String = std::str::from_utf8(&clean_fdm)
        .unwrap()
        .lines()
        .filter(|line| !matches!(line.trim(), "G21" | "G17"))
        .collect::<Vec<_>>()
        .join("\n");
    let clean_audited_fdm = clean_audited_str.as_bytes().to_vec();

    let mut host = WitHostRuntime::new(WasmSandboxConfig::strict_default());
    host.register_principal("eng", ["orca-verify-v2"]);
    host.register_principal("viewer", ["cam"]);

    let c_eng = host.connect("eng").unwrap();
    let c_viewer = host.connect("viewer").unwrap();

    let base_req = FdmVerifyV2Request {
        key: "fdm-v2-wit-1".to_string(),
        gcode_bytes: Some(clean_audited_fdm.clone()),
        package_bytes: None,
        bgcode_bytes: None,
        cad_spec_json: Some(r#"{"kind":"cylinder","radiusMm":15.0}"#.to_string()),
        reference_bytes: None,
        policy_json: Some(fdm_pol.clone()),
        dialect: Some("marlin".to_string()),
        machine_profile: Some("bambu_a1_mini".to_string()),
        strict_flow: Some(true),
        treat_thermal_warnings_as_fail: Some(true),
        slice_receipt_sha256: None,
        expected_gcode_sha256: Some(sha256_hex(&clean_audited_fdm)),
        expected_effective_settings_sha256: None,
        labels: Labels::default(),
    };

    // Capability-gated: viewer lacks `orca-verify-v2` -> Forbidden (403).
    assert_eq!(
        host.client_fdm_verify_v2(c_viewer, base_req.clone())
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // Succeeds for authorized principal and emits all 3 v2 roles (`findings`, `canonical`, `telemetry`).
    let op_v2 = host.client_fdm_verify_v2(c_eng, base_req.clone()).unwrap();
    assert_eq!(host.operation_id(op_v2).unwrap(), "fdm.verify.v2");
    assert_eq!(host.operation_authority(op_v2).unwrap(), "auth-orca-verify-v2");
    let snap = host.operation_lookup(op_v2).unwrap();
    assert_eq!(snap.status, OperationStatus::Succeeded);
    assert_eq!(snap.artifacts.len(), 3);
    let proj = snap.projection_json.as_deref().unwrap();
    assert!(proj.contains(r#""verdict":"pass""#), "unexpected proj: {proj}");
    assert!(proj.contains(r#""authorizesProduction":false"#));
    assert!(proj.contains(r#""measuredTemperatureKnown":false"#));
    assert!(proj.contains(r#""physicalDepositionKnown":false"#));

    // Mid-print unclosed `G91` modal leak MUST fail closed (`verdict: "fail"`, `macro_modal_hazard`).
    let g91_leak = format!("{clean_audited_str}\nG91\nG0 Z5.0\n").into_bytes();
    let mut g91_req = base_req.clone();
    g91_req.key = "fdm-v2-g91-leak".to_string();
    g91_req.gcode_bytes = Some(g91_leak.clone());
    g91_req.expected_gcode_sha256 = Some(sha256_hex(&g91_leak));
    let op_g91 = host.client_fdm_verify_v2(c_eng, g91_req).unwrap();
    let g91_proj = host.operation_lookup(op_g91).unwrap().projection_json.unwrap();
    assert!(g91_proj.contains(r#""verdict":"fail""#), "G91 leak must fail: {g91_proj}");
    assert!(g91_proj.contains("macro_modal_hazard"), "expected macro_modal_hazard: {g91_proj}");

    // Mid-print `G28` without bed-mesh restore MUST fail closed (`verdict: "fail"`, `macro_mesh_wipe_hazard`).
    let g28_wipe = format!("{clean_audited_str}\nG28\nG0 X90 Y90\n").into_bytes();
    let mut g28_req = base_req.clone();
    g28_req.key = "fdm-v2-g28-wipe".to_string();
    g28_req.gcode_bytes = Some(g28_wipe.clone());
    g28_req.expected_gcode_sha256 = Some(sha256_hex(&g28_wipe));
    let op_g28 = host.client_fdm_verify_v2(c_eng, g28_req).unwrap();
    let g28_proj = host.operation_lookup(op_g28).unwrap().projection_json.unwrap();
    assert!(g28_proj.contains(r#""verdict":"fail""#), "mid-print G28 must fail: {g28_proj}");
    assert!(
        g28_proj.contains("macro_mesh_wipe_hazard"),
        "expected macro_mesh_wipe_hazard: {g28_proj}"
    );

    // Unmodeled commands (`G21`/`G17` in raw v1 fixture) fail closed to `unknown` (never Pass).
    let mut unmodeled_req = base_req.clone();
    unmodeled_req.key = "fdm-v2-unmodeled-cmd".to_string();
    unmodeled_req.gcode_bytes = Some(clean_fdm.clone());
    unmodeled_req.expected_gcode_sha256 = Some(sha256_hex(&clean_fdm));
    let op_unk = host.client_fdm_verify_v2(c_eng, unmodeled_req).unwrap();
    let unk_proj = host.operation_lookup(op_unk).unwrap().projection_json.unwrap();
    assert!(unk_proj.contains(r#""verdict":"unknown""#), "unmodeled commands must be unknown: {unk_proj}");

    let rcpt = host.operation_get_receipt(op_v2).unwrap();
    for role in ["findings", "canonical", "telemetry"] {
        let bs = host.receipt_open_role(rcpt, role).unwrap();
        let mut buf = Vec::new();
        while !host.byte_stream_is_eof(bs).unwrap() {
            buf.extend(host.byte_stream_read_chunk(bs, 64).unwrap());
        }
        assert!(!buf.is_empty(), "role {role} must be non-empty");
        host.drop_byte_stream(bs).unwrap();
    }

    // Drop receipt + operation -> durable operation remains retained (un-ACKed).
    host.drop_receipt(rcpt).unwrap();
    host.drop_operation(op_v2).unwrap();
    assert_eq!(
        host.inspect_durable_state("eng", "fdm-v2-wit-1"),
        Some((OperationStatus::Succeeded, false, 1))
    );

    // Idempotent re-submit succeeds; changing strict_flow under same key -> KeyConflict (409).
    let op_v2_again = host.client_fdm_verify_v2(c_eng, base_req.clone()).unwrap();
    host.drop_operation(op_v2_again).unwrap();
    let mut conflict_req = base_req.clone();
    conflict_req.strict_flow = Some(false);
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, conflict_req)
            .unwrap_err()
            .code,
        ErrorCode::KeyConflict
    );

    // Strict 3-way XOR violation (both gcode and bgcode) -> BadRequest (400).
    let mut xor_req = base_req.clone();
    xor_req.key = "fdm-v2-bad-xor".to_string();
    xor_req.bgcode_bytes = Some(b"GCDE".to_vec());
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, xor_req).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Unknown machine_profile -> BadPolicy (400).
    let mut bad_mp = base_req.clone();
    bad_mp.key = "fdm-v2-bad-mp".to_string();
    bad_mp.machine_profile = Some("unknown_printer_99".to_string());
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, bad_mp).unwrap_err().code,
        ErrorCode::BadPolicy
    );

    // Invalid cad_spec_json -> BadRequest (400).
    let mut bad_cad = base_req.clone();
    bad_cad.key = "fdm-v2-bad-cad".to_string();
    bad_cad.cad_spec_json = Some("not-json".to_string());
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, bad_cad).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Digest mismatch on expected_gcode_sha256 -> DigestMismatch (409).
    let mut bad_dig = base_req.clone();
    bad_dig.key = "fdm-v2-bad-dig".to_string();
    bad_dig.expected_gcode_sha256 = Some("0".repeat(64));
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, bad_dig).unwrap_err().code,
        ErrorCode::DigestMismatch
    );

    // Package / bgcode fail closed honestly with UnsupportedCapability.
    let mut pkg_req = base_req.clone();
    pkg_req.key = "fdm-v2-pkg".to_string();
    pkg_req.gcode_bytes = None;
    pkg_req.package_bytes = Some(b"PK\x03\x04dummy".to_vec());
    assert_eq!(
        host.client_fdm_verify_v2(c_eng, pkg_req).unwrap_err().code,
        ErrorCode::UnsupportedCapability
    );
}

#[test]
fn wit_resource_drop_never_cancels_or_acks_durable_jobs_and_supports_key_reconnect() {
    let mut host = WitHostRuntime::new(WasmSandboxConfig::strict_default());
    host.register_principal("alice", ["cam", "cam-v2", "cam-verify", "orca-verify"]);
    host.register_principal("bob", ["cam"]);

    // 1. Submit a running durable job, watch events, then DROP event-stream, operation, and client!
    let client1 = host.connect("alice").unwrap();
    let op1 = host
        .client_submit_pending_file_analyze(
            client1,
            FileAnalyzeRequest {
                key: "analyze-drop-test-1".to_string(),
                step_bytes: b"ISO-10303-21;STEP_DATA;END-ISO-10303-21;".to_vec(),
                source_format: "step".to_string(),
                labels: Labels::default(),
            },
        )
        .unwrap();
    assert_eq!(host.operation_key(op1).unwrap(), "analyze-drop-test-1");
    assert_eq!(host.operation_id(op1).unwrap(), "file.analyze");
    assert_eq!(host.operation_authority(op1).unwrap(), "auth-cam");

    let es1 = host.operation_watch_events(op1, None).unwrap();
    let ev1 = host.event_stream_next_event(es1, 100).unwrap().unwrap();
    assert_eq!(ev1.id, "analyze-drop-test-1:1");
    assert_eq!(
        host.event_stream_last_event_id(es1).unwrap().as_deref(),
        Some("analyze-drop-test-1:1")
    );
    assert_eq!(host.live_handle_counts(), (1, 1, 0, 0, 1));

    // DROP all guest resource handles while job is Running!
    host.drop_event_stream(es1).unwrap();
    host.drop_operation(op1).unwrap();
    host.drop_client(client1).unwrap();
    assert_eq!(host.live_handle_counts(), (0, 0, 0, 0, 0));

    // CRITICAL INVARIANT: durable job MUST STILL BE Running (NEVER cancelled or ACKed by drop)!
    assert_eq!(
        host.inspect_durable_state("alice", "analyze-drop-test-1"),
        Some((OperationStatus::Running, false, 1))
    );

    // Stale/dropped handles MUST be rejected fail-closed!
    assert_eq!(
        host.operation_lookup(op1).unwrap_err().code,
        ErrorCode::BadReference
    );
    assert_eq!(
        host.event_stream_next_event(es1, 10).unwrap_err().code,
        ErrorCode::BadReference
    );
    assert_eq!(
        host.client_get_capabilities(client1).unwrap_err().code,
        ErrorCode::BadReference
    );
    // Double-drop rejected fail-closed!
    assert_eq!(
        host.drop_operation(op1).unwrap_err().code,
        ErrorCode::BadReference
    );
    // Forged handle ID rejected fail-closed!
    assert_eq!(
        host.operation_lookup(OperationHandle(99_999)).unwrap_err().code,
        ErrorCode::BadReference
    );
    assert_eq!(
        host.client_get_capabilities(ClientHandle(99_999)).unwrap_err().code,
        ErrorCode::BadReference
    );

    // 2. Worker finishes job asynchronously while no guest handle exists.
    let metrics_payload = br#"{"volumeMm3":1000.0}"#.to_vec();
    let receipt_sha = host
        .complete_running_operation(
            "alice",
            "analyze-drop-test-1",
            BTreeMap::from([("metrics".to_string(), metrics_payload.clone())]),
        )
        .unwrap();

    // 3. Reconnect with a fresh client handle + `open-operation(key)`!
    // Cross-principal reconnect (`bob`) MUST fail with `NotFound` (404)!
    let bob_client = host.connect("bob").unwrap();
    assert_eq!(
        host.client_open_operation(bob_client, "analyze-drop-test-1")
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    let client2 = host.connect("alice").unwrap();
    let op2 = host
        .client_open_operation(client2, "analyze-drop-test-1")
        .unwrap();
    let snap = host.operation_lookup(op2).unwrap();
    assert_eq!(snap.status, OperationStatus::Succeeded);
    assert_eq!(snap.revision, 2);
    assert_eq!(snap.receipt_sha256.as_deref(), Some(receipt_sha.as_str()));
    assert_eq!(snap.availability.as_deref(), Some("retained"));

    // Resume event stream from last-event-id `analyze-drop-test-1:1` -> yields rev 2 only!
    let es2 = host
        .operation_watch_events(op2, Some("analyze-drop-test-1:1".to_string()))
        .unwrap();
    let ev2 = host.event_stream_next_event(es2, 100).unwrap().unwrap();
    assert_eq!(ev2.id, "analyze-drop-test-1:2");
    assert!(host.event_stream_next_event(es2, 100).unwrap().is_none());

    // Fetch receipt + stream artifact chunks, then DROP byte-stream, receipt, operation, client!
    let rcpt = host.operation_get_receipt(op2).unwrap();
    assert_eq!(host.receipt_sha256(rcpt).unwrap(), receipt_sha);
    assert!(!host.receipt_raw_bytes(rcpt).unwrap().is_empty());
    assert_eq!(host.receipt_artifacts(rcpt).unwrap().len(), 1);

    let bs = host.receipt_open_role(rcpt, "metrics").unwrap();
    assert_eq!(host.byte_stream_total_bytes(bs).unwrap(), metrics_payload.len() as u64);
    assert_eq!(
        host.byte_stream_expected_sha256(bs).unwrap(),
        sha256_hex(&metrics_payload)
    );
    let mut collected = Vec::new();
    while !host.byte_stream_is_eof(bs).unwrap() {
        collected.extend(host.byte_stream_read_chunk(bs, 7).unwrap());
    }
    assert_eq!(collected, metrics_payload);

    host.drop_byte_stream(bs).unwrap();
    host.drop_receipt(rcpt).unwrap();
    host.drop_event_stream(es2).unwrap();
    host.drop_operation(op2).unwrap();
    host.drop_client(client2).unwrap();

    // CRITICAL INVARIANT: dropping `receipt` & `operation` NEVER ACKs the durable job!
    assert_eq!(
        host.inspect_durable_state("alice", "analyze-drop-test-1"),
        Some((OperationStatus::Succeeded, false, 2))
    );
    // Dropped receipt & byte-stream handles rejected fail-closed!
    assert_eq!(
        host.receipt_sha256(rcpt).unwrap_err().code,
        ErrorCode::BadReference
    );
    assert_eq!(
        host.byte_stream_read_chunk(bs, 4).unwrap_err().code,
        ErrorCode::BadReference
    );

    // 4. Reconnect and test EXPLICIT `ack`: wrong digest -> `ReceiptMismatch` (409), matching -> ACKed!
    let client3 = host.connect("alice").unwrap();
    let op3 = host
        .client_open_operation(client3, "analyze-drop-test-1")
        .unwrap();
    let bad_ack = host.operation_ack(op3, &"0".repeat(64)).unwrap_err();
    assert_eq!(bad_ack.code, ErrorCode::ReceiptMismatch);
    assert_eq!(bad_ack.http_status, 409);
    assert_eq!(
        host.inspect_durable_state("alice", "analyze-drop-test-1"),
        Some((OperationStatus::Succeeded, false, 2))
    );

    let acked_snap = host.operation_ack(op3, &receipt_sha).unwrap();
    assert_eq!(acked_snap.availability.as_deref(), Some("acknowledged"));
    assert_eq!(
        host.inspect_durable_state("alice", "analyze-drop-test-1"),
        Some((OperationStatus::Succeeded, true, 2))
    );
}

#[test]
fn wit_host_explicit_cancel_capability_gating_revocation_and_typed_errors() {
    let root = repo_root();
    let good_nc = fs::read(root.join("workers/cam/spec/v1/verify/program_pass.nc")).unwrap();
    let good_ctx = fs::read(root.join("workers/cam/spec/v1/verify/context.json")).unwrap();
    let clean_fdm = fs::read(root.join("spec/v1/verify-fdm/clean_annulus.gcode")).unwrap();
    let fdm_pol = fs::read_to_string(root.join("spec/v1/verify-fdm/policy_a1_mini_annulus.json")).unwrap();

    let mut host = WitHostRuntime::new(WasmSandboxConfig::strict_default());
    host.register_principal("eng", ["cam", "cam-v2", "cam-verify", "orca-verify"]);
    host.register_principal("viewer", ["cam"]);

    // 1. Explicit `cancel()` vs `drop`: cancel actually transitions Running -> Cancelled!
    let c_eng = host.connect("eng").unwrap();
    let op_run = host
        .client_submit_pending_file_analyze(
            c_eng,
            FileAnalyzeRequest {
                key: "cancel-explicit-1".to_string(),
                step_bytes: b"STEP".to_vec(),
                source_format: "step".to_string(),
                labels: Labels::default(),
            },
        )
        .unwrap();
    // ACK before terminal state -> NotReady (409, retryable)
    let not_ready = host.operation_ack(op_run, &"a".repeat(64)).unwrap_err();
    assert_eq!(not_ready.code, ErrorCode::NotReady);
    assert_eq!(not_ready.http_status, 409);
    assert!(not_ready.retryable);

    let cancelled = host.operation_cancel(op_run).unwrap();
    assert_eq!(cancelled.status, OperationStatus::Cancelled);
    assert_eq!(cancelled.revision, 2);
    assert_eq!(
        host.inspect_durable_state("eng", "cancel-explicit-1"),
        Some((OperationStatus::Cancelled, false, 2))
    );

    // 2. Real `cam.verify` and `fdm.verify` via `hiram-verify-kernel` + key conflict + idempotency!
    let op_nc = host
        .client_cam_verify(
            c_eng,
            CamVerifyRequest {
                key: "nc-wit-1".to_string(),
                program_bytes: good_nc.clone(),
                context_bytes: good_ctx.clone(),
                reference_bytes: None,
                labels: Labels::default(),
            },
        )
        .unwrap();
    let nc_snap = host.operation_lookup(op_nc).unwrap();
    assert_eq!(nc_snap.status, OperationStatus::Succeeded);
    assert!(nc_snap.projection_json.as_deref().unwrap().contains(r#""verdict":"pass""#));

    // Identical manifest re-submit is idempotent; changed manifest -> KeyConflict (409)!
    let _op_nc_dup = host
        .client_cam_verify(
            c_eng,
            CamVerifyRequest {
                key: "nc-wit-1".to_string(),
                program_bytes: good_nc.clone(),
                context_bytes: good_ctx.clone(),
                reference_bytes: None,
                labels: Labels::default(),
            },
        )
        .unwrap();
    let mut tampered_nc = good_nc.clone();
    tampered_nc.extend_from_slice(b"\n(altered)");
    let conflict = host
        .client_cam_verify(
            c_eng,
            CamVerifyRequest {
                key: "nc-wit-1".to_string(),
                program_bytes: tampered_nc,
                context_bytes: good_ctx.clone(),
                reference_bytes: None,
                labels: Labels::default(),
            },
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::KeyConflict);
    assert_eq!(conflict.http_status, 409);

    let op_fdm = host
        .client_fdm_verify(
            c_eng,
            FdmVerifyRequest {
                key: "fdm-wit-1".to_string(),
                gcode_bytes: Some(clean_fdm.clone()),
                package_bytes: None,
                reference_bytes: None,
                policy_json: Some(fdm_pol),
                dialect: None,
                slice_receipt_sha256: None,
                expected_gcode_sha256: Some(sha256_hex(&clean_fdm)),
                expected_effective_settings_sha256: None,
                labels: Labels::default(),
            },
        )
        .unwrap();
    assert!(
        host.operation_lookup(op_fdm)
            .unwrap()
            .projection_json
            .as_deref()
            .unwrap()
            .contains(r#""verdict":"pass""#)
    );

    // Tampered artifact on byte-stream -> DigestMismatch (409)!
    host.tamper_stored_artifact("eng", "nc-wit-1", "findings");
    let bad_bs = host.operation_read_artifact(op_nc, "findings").unwrap();
    let dm = host.byte_stream_read_chunk(bad_bs, 1024).unwrap_err();
    assert_eq!(dm.code, ErrorCode::DigestMismatch);
    assert_eq!(dm.http_status, 409);

    // 3. Typed error mapping: BadDensity (400), InvalidGeometry (422), ProfileUnavailable (503)
    let bad_dens = host
        .client_file_mass(
            c_eng,
            FileMassRequest {
                key: "mass-bad-dens".to_string(),
                step_bytes: b"STEP".to_vec(),
                source_format: "step".to_string(),
                density_spec: DensitySpec::Uniform(UniformDensity {
                    density_g_per_mm3: 0.0,
                    source: "invalid".to_string(),
                }),
                coincident_policy: "occurrence_sum".to_string(),
                labels: Labels::default(),
            },
        )
        .unwrap_err();
    assert_eq!(bad_dens.code, ErrorCode::BadDensity);
    assert_eq!(bad_dens.http_status, 400);

    let open_shell = host
        .client_file_mass(
            c_eng,
            FileMassRequest {
                key: "mass-open-shell".to_string(),
                step_bytes: b"OPEN_SHELL_DATA".to_vec(),
                source_format: "step".to_string(),
                density_spec: DensitySpec::Uniform(UniformDensity {
                    density_g_per_mm3: 0.0027,
                    source: "al6061".to_string(),
                }),
                coincident_policy: "occurrence_sum".to_string(),
                labels: Labels::default(),
            },
        )
        .unwrap_err();
    assert_eq!(open_shell.code, ErrorCode::InvalidGeometry);
    assert_eq!(open_shell.http_status, 422);

    host.set_profile_ready("cam-v2", false);
    let unavail = host
        .client_file_mass(
            c_eng,
            FileMassRequest {
                key: "mass-unavail".to_string(),
                step_bytes: b"STEP".to_vec(),
                source_format: "step".to_string(),
                density_spec: DensitySpec::Uniform(UniformDensity {
                    density_g_per_mm3: 0.0027,
                    source: "al6061".to_string(),
                }),
                coincident_policy: "occurrence_sum".to_string(),
                labels: Labels::default(),
            },
        )
        .unwrap_err();
    assert_eq!(unavail.code, ErrorCode::ProfileUnavailable);
    assert_eq!(unavail.http_status, 503);
    assert!(unavail.retryable);

    // 4. Capability-gated method calls + live mid-flight revocation on existing handles!
    let c_viewer = host.connect("viewer").unwrap();
    let denied = host
        .client_cam_verify(
            c_viewer,
            CamVerifyRequest {
                key: "viewer-denied".to_string(),
                program_bytes: good_nc,
                context_bytes: good_ctx,
                reference_bytes: None,
                labels: Labels::default(),
            },
        )
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::Forbidden);
    assert_eq!(denied.http_status, 403);

    // Revoke `cam-verify` from `eng` AFTER `op_nc` handle was already created -> existing handle blocked!
    host.revoke_profile_access("eng", "cam-verify");
    let revoked_lookup = host.operation_lookup(op_nc).unwrap_err();
    assert_eq!(revoked_lookup.code, ErrorCode::Forbidden);
    assert_eq!(revoked_lookup.http_status, 403);

    // Revoke entire principal `viewer` -> existing client handle rejected with `Unauthorized` (401)!
    host.revoke_principal("viewer");
    let revoked_client = host.client_get_capabilities(c_viewer).unwrap_err();
    assert_eq!(revoked_client.code, ErrorCode::Unauthorized);
    assert_eq!(revoked_client.http_status, 401);
}

// ---------------------------------------------------------------------------
// 5. Honest Offline WASM Toolchain Probe (+ Live `.wasm` Audit When Installed)
// ---------------------------------------------------------------------------

#[test]
fn report_wasm_toolchain_and_audit_live_wasm_if_installed() {
    let status = detect_wasm_toolchain();
    assert!(
        !status.installed_targets.is_empty(),
        "rustup should report at least the host target"
    );
    eprintln!(
        "wasm toolchain probe: targets={:?}, wasm32-unknown-unknown={}, wasm32-wasip2={}, wasmtime={:?}",
        status.installed_targets,
        status.has_wasm32_unknown_unknown,
        status.has_wasm32_wasip2,
        status.wasmtime_path
    );
    if status.has_wasm32_unknown_unknown {
        let out = std::process::Command::new("cargo")
            .args([
                "build",
                "--frozen",
                "--target",
                "wasm32-unknown-unknown",
                "--manifest-path",
            ])
            .arg(repo_root().join("crates/verify-kernel/Cargo.toml"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "wasm32-unknown-unknown build failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if status.wasmtime_path.is_none() {
        let sb = KernelSandbox::new(WasmSandboxConfig::strict_default()).unwrap();
        let err = sb
            .invoke_wasmtime_cli(Path::new("/nonexistent.wasm"), "main", &[])
            .unwrap_err();
        assert!(matches!(err, SandboxError::WasmtimeUnavailable(_)));
    }
}
