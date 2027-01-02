// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust, `#![forbid(unsafe_code)]`, `#![no_std]` (+ `alloc`) bounded
//! verification kernel for Hiram (`WASM`, `G8`).
//!
//! Design guarantees:
//! - **Zero OS / SQLite / FFI / external crate dependencies**: compiles cleanly
//!   for native targets and `wasm32-unknown-unknown` / `wasm32-wasip2` with
//!   zero WASI or host `libm` imports.
//! - **Deterministic binary64 math (`<= 0.5 ULP`, bit-exact parity with
//!   `crates/verify-math`)**: pure-Rust non-FMA Dekker/Veltkamp double-double +
//!   256-bit software float + 1536-bit Payne-Hanek range reduction.
//! - **Strict fuel & memory metering**: every parse/step/allocation hook checks
//!   `FuelMeter` and `MemoryBudget`; every trap, OOM, epoch interruption, or
//!   fuel exhaustion yields an explicit `KernelFault` and fails closed to
//!   `Verdict::Unknown` (NEVER `Verdict::Pass`).
#![forbid(unsafe_code)]
#![no_std]

extern crate alloc;

pub mod budget;
pub mod canonical;
pub mod fdm;
pub mod fdm_physics;
pub mod math;
pub mod nc;

pub use budget::{FuelMeter, KernelBudget, KernelFault, KernelResult, MemoryBudget, TrapInjection};
pub use canonical::{CanonJson, canonical_f64, canonical_json_bytes, parse_json, sha256, sha256_hex, verification_content_sha256};
pub use fdm::{
    FdmBuildVolume, FdmCheckId, FdmDialect, FdmFinding, FdmKeepOutBore, FdmPolicy, FdmReferenceField,
    FdmSummary, FdmVerifyReport, allocate_chord_cells, consume_retraction, field_deviations,
    verify_fdm_bounded, verify_fdm_bounded_fail_closed,
};
pub use fdm_physics::{
    DepositInterval, FdmPhysicsOptions, FdmPhysicsReport, FirmwareType, KinematicResult,
    MAX_KINEMATIC_CHAIN_SEGS, MAX_OCCUPANCY_GRID_DIM, MachineExclusionZone, MachineProfile,
    MaterialProfile, MotionSegment, PhysicsFinding, PrintheadEnvelope, Role, SQRT2_MINUS_1,
    Severity, StabilityResult, ThermalCollisionResult, audit_gcode_modal_and_dialect,
    bead_thermal_tau_s, build_shroud_kernel, check_exclusion_zones, check_stability,
    convex_hull_2d, disk_offsets, equilibrium_temp_c, material_min_weld_time_s, scurve_ramp,
    segment_intersects_polygon, segment_scurve_profile, segment_trapezoid_profile,
    simulate_kinematics, stadium_area_mm2, stamp_z_interval, verify_fdm_physics,
    verify_thermal_and_collision,
};
pub use math::{
    CANONICAL_QNAN_F32_BITS, CANONICAL_QNAN_F64_BITS, canonicalize_nan_f32, canonicalize_nan_f64,
    cr_acos, cr_asin, cr_atan2, cr_ceil, cr_cos, cr_exp, cr_floor, cr_hypot, cr_ln, cr_powf_pos,
    cr_rem_euclid, cr_sin, cr_sqrt,
};
pub use nc::{
    ArcAxisExtrema, ArcGeometry, BoundVerdict, BoundsMm, CertifiedInterval, FixtureBox,
    LinearSweepReport, NcCheckResult, NcClearances, NcContext, NcMachine, NcTool, NcVerifyReport,
    NcWcs, NcWitness, Verdict, arc_machine_axis_bounds, swept_cylinder_box_penetration,
    verify_nc_bounded, verify_nc_bounded_fail_closed,
};

/// Kernel semantic version identifier bound into canonical reports.
pub const KERNEL_ABI_ID: &str = "hiram-verify-kernel-v1";
