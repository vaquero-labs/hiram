//! Integration & adversarial `G9` verification tests for `workers/cam/src/verifier/{gpu_proof.rs,canonical.rs}`
//! and supervised headless `hiram-gpu-exec`.
//!
//! Loads `canonical.rs` and `gpu_proof.rs` via `#[path = ...]` inside an explicit mirror of
//! `hiram_cam_contract::verifier` so `workers/cam/src/verifier.rs` remains untouched until `M2B`
//! merge while compiling identically both before and after `M2B`.

pub use hiram_cam_contract::{
    BoundsMm, ContextTool, VerifyCheckResult, VerifyContext, VerifyVerdict,
};

#[path = "."]
mod verifier_harness {
    pub use hiram_cam_contract::verifier::{arc_machine_axis_bounds, dialect, model};

    #[path = "../src/verifier/canonical.rs"]
    pub mod canonical;

    #[path = "../src/verifier/gpu_proof.rs"]
    pub mod gpu_proof;
}

use hiram_cam_contract::verifier::dialect::{ControllerPolicy, verify_cvm_with_model};
use hiram_cam_contract::verifier::model::{
    BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, DexelStock, ModelReference,
    SurfaceFidelity, VerifiedMesh, recheck_mesh_witness,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use verifier_harness::canonical::{
    CanonicalInputs, VerifyCanonicalV2, canonical_f64, validate_no_non_canonical_keys,
};
use verifier_harness::gpu_proof::{
    CausalStockVerdict, GpuExecMode, GpuFallbackPolicy, GpuFaultSpec, GpuProofAccelerator,
    MAX_VRAM_BUDGET_BYTES, PackedStockCell, SegmentBvh, SubprocessGpuConfig,
    coalesce_collinear_queries, encode_z_hi_10nm, encode_z_lo_10nm, pack_stock_cell, plan_z_bands,
    schedule_adaptive_tiles, verify_causal_stock_cut, verify_cvm_with_gpu_proof,
};

const IDENTITY_4X4: [f64; 16] = [
    1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
];

fn ensure_gpu_exec_binary() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let candidates = [
            repo_root.join("crates/gpu-exec/target/debug/hiram-gpu-exec"),
            repo_root.join("target/debug/hiram-gpu-exec"),
        ];
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        let manifest = repo_root.join("crates/gpu-exec/Cargo.toml");
        let status = Command::new("cargo")
            .args(["build", "--frozen", "--manifest-path"])
            .arg(&manifest)
            .args(["--bin", "hiram-gpu-exec"])
            .status()
            .expect("failed to invoke cargo build for hiram-gpu-exec");
        assert!(status.success(), "cargo build hiram-gpu-exec failed");
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        panic!("hiram-gpu-exec binary not found after build");
    })
    .clone()
}

fn base_context_bytes_and_struct() -> (Vec<u8>, VerifyContext) {
    let raw = include_bytes!("fixtures/context.json");
    let mut ctx: VerifyContext = serde_json::from_slice(raw).unwrap();
    ctx.fixtures.clear();
    let bytes = serde_json::to_vec(&ctx).unwrap();
    (bytes, ctx)
}

fn mesh_box(min: [f64; 3], max: [f64; 3]) -> (Vec<[f64; 3]>, Vec<[u32; 3]>, Vec<u32>) {
    let [x0, y0, z0] = min;
    let [x1, y1, z1] = max;
    let verts = vec![
        [x0, y0, z0],
        [x1, y0, z0],
        [x1, y1, z0],
        [x0, y1, z0],
        [x0, y0, z1],
        [x1, y0, z1],
        [x1, y1, z1],
        [x0, y1, z1],
    ];
    let tris = vec![
        [0, 2, 1],
        [0, 3, 2],
        [4, 5, 6],
        [4, 6, 7],
        [0, 1, 5],
        [0, 5, 4],
        [2, 3, 7],
        [2, 7, 6],
        [0, 4, 7],
        [0, 7, 3],
        [1, 2, 6],
        [1, 6, 5],
    ];
    let faces = vec![0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5];
    (verts, tris, faces)
}

fn make_certified_box_mesh(ctx: &VerifyContext, min: [f64; 3], max: [f64; 3]) -> VerifiedMesh {
    let (v, t, f) = mesh_box(min, max);
    VerifiedMesh::from_triangles(
        &v,
        &t,
        &f,
        ModelReference {
            step_sha256: ctx.part.step_sha256.clone(),
            step_bytes: ctx.part.step_bytes,
            glb_sha256: None,
            fidelity: SurfaceFidelity::CertifiedMesh,
            eps_chord_mm: 0.005,
            model_to_setup: IDENTITY_4X4,
        },
    )
    .unwrap()
}

fn sample_clear_program() -> &'static str {
    "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G1 Z5.0 F400.0
G1 X50.0 Y10.0 F800.0
G1 X90.0 Y10.0 F800.0
G0 Z25.0
M5
M30
"
}

fn sample_gouge_program() -> &'static str {
    // Part top is Z = -2.0; max_gouge_mm = 0.05; Z = -2.100 gouges by 100 um (> 50 um + 5 um eps_chord).
    "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X10.0 Y10.0 Z25.0
G1 Z-2.100 F400.0
G1 X90.0 Y10.0 F800.0
G0 Z25.0
M5
M30
"
}

#[test]
fn segment_bvh_coalescing_adaptive_tiles_and_z_bands_respect_4gib_cap() {
    // 20 collinear 1 mm micro-segments along +X from X=10..30 at Y=20, Z=-1.0 (inside stock Z=-20..0).
    let mut queries = Vec::new();
    for i in 0..20usize {
        queries.push(BroadPhaseOpQuery {
            task_id: i,
            op_index: i,
            line: (i + 5) as u32,
            start_setup_mm: [10.0 + i as f64, 20.0, -1.0],
            end_setup_mm: [11.0 + i as f64, 20.0, -1.0],
            arc_setup: None,
            is_dog_leg: false,
            is_cutting: true,
            tool_radius_mm: 3.0,
            flute_length_mm: 15.0,
            stickout_mm: 30.0,
            holder_radius_mm: 15.0,
            holder_length_mm: 40.0,
        });
    }
    // Add one orthogonal segment at the end (must NOT coalesce with the +X run).
    queries.push(BroadPhaseOpQuery {
        task_id: 20,
        op_index: 20,
        line: 25,
        start_setup_mm: [30.0, 20.0, -1.0],
        end_setup_mm: [30.0, 40.0, -1.0],
        arc_setup: None,
        is_dog_leg: false,
        is_cutting: true,
        tool_radius_mm: 3.0,
        flute_length_mm: 15.0,
        stickout_mm: 30.0,
        holder_radius_mm: 15.0,
        holder_length_mm: 40.0,
    });

    let bvh = SegmentBvh::build(&queries);
    assert_eq!(bvh.task_aabbs.len(), 21);
    assert!(bvh.root_aabb().is_some());

    let spans = coalesce_collinear_queries(&queries, &bvh.task_aabbs);
    assert_eq!(spans.len(), 2, "20 collinear micro-segs + 1 orthogonal => 2 spans");
    assert_eq!(spans[0].source_task_ids.len(), 20);
    assert_eq!(spans[1].source_task_ids, vec![20]);

    // 2-level adaptive 100 um -> 25 um tile scheduler on a 100x80x20 part:
    // sparse toolpath touches only a fraction of coarse/fine tiles.
    let domain = BoundsMm { min: [0.0, 0.0, -20.0], max: [100.0, 80.0, 0.0] };
    let sched = schedule_adaptive_tiles(&domain, &bvh, 0.005, 0.05);
    assert_eq!(sched.coarse_pitch_mm, 100);
    assert_eq!(sched.fine_pitch_mm, 25);
    assert!(sched.coarse_tiles_active > 0);
    assert!(sched.coarse_tiles_active < sched.coarse_tiles_total);
    assert!(sched.fine_tiles_scheduled > 0);
    assert!(sched.fine_tiles_scheduled <= sched.coarse_tiles_active * 16);

    // Out-of-core Z-band streaming for large 500x400x250 @ 25 um part (28,000 active tiles = ~5.37 GiB)
    // MUST automatically partition into >= 2 overlapping Z-bands each strictly <= 4 GiB!
    let bands = plan_z_bands(-250.0, 0.0, 10.0, 28_000, MAX_VRAM_BUDGET_BYTES);
    assert!(bands.len() >= 2, "5.37 GiB working set must stream across >=2 Z-bands");
    assert!(bands.iter().all(|b| b.estimated_vram_bytes <= MAX_VRAM_BUDGET_BYTES));
    assert!((bands.first().unwrap().z_min_mm - (-250.0)).abs() < 1e-9);
    assert!((bands.last().unwrap().z_max_mm - 0.0).abs() < 1e-9);
    for pair in bands.windows(2) {
        assert!(pair[0].z_max_mm > pair[1].z_min_mm, "adjacent Z-bands must overlap");
    }
}

#[test]
fn g9_adversarial_drop_slot_forge_normal_and_overflow_ring_zero_false_pass() {
    let bin = ensure_gpu_exec_binary();
    let (ctx_bytes, ctx) = base_context_bytes_and_struct();
    let mesh = make_certified_box_mesh(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let policy = ControllerPolicy::linuxcnc_default();
    let gouge_nc = sample_gouge_program().as_bytes();
    let tool1 = &ctx.tools[0];

    // CPU reference baseline (`accel = None`).
    let (cpu_rep, cpu_bundle) = verify_cvm_with_gpu_proof(
        gouge_nc,
        &ctx_bytes,
        &ctx,
        &policy,
        None,
        None,
        Some(&mesh),
        None,
        None,
        GpuFallbackPolicy::RecomputeOnCpu,
    )
    .unwrap();
    assert_eq!(cpu_rep.verdict, VerifyVerdict::Fail);
    let cpu_w = cpu_rep.material_witness.as_ref().expect("CPU gouge witness");
    assert!(recheck_mesh_witness(
        cpu_w,
        tool1.diameter_mm * 0.5,
        0.0,
        tool1.stickout_mm,
        &mesh,
        ctx.clearances.max_gouge_mm,
    ));

    // Exercise mandatory G9 controls #1 (DropSlot), #2 (ForgeExclusionNormal), and #4 (OverflowCandidateRing)
    // BOTH over real supervised `hiram-gpu-exec` subprocess IPC AND in-process!
    // Task 1 is the Z=-2.100 gouging plunge op.
    let faults = [
        ("DropSlot", GpuFaultSpec::DropSlot { task_id: 1 }),
        (
            "ForgeExclusionNormal",
            GpuFaultSpec::ForgeExclusionNormal { task_id: 1, normal: [0.0, 0.0, 1.0] },
        ),
        (
            "OverflowCandidateRing",
            GpuFaultSpec::OverflowCandidateRing { max_entries: 0 },
        ),
    ];

    for (label, fault) in faults {
        // A. Over real supervised headless `hiram-gpu-exec` subprocess IPC (`run_monitored_with_options`)
        let mut cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::CpuOnly);
        cfg.fault = fault;
        let sub_accel = GpuProofAccelerator::subprocess(cfg);
        let (rep_sub, bundle_sub) = verify_cvm_with_gpu_proof(
            gouge_nc,
            &ctx_bytes,
            &ctx,
            &policy,
            None,
            None,
            Some(&mesh),
            None,
            Some(&sub_accel),
            GpuFallbackPolicy::RecomputeOnCpu,
        )
        .unwrap();

        assert_eq!(
            rep_sub.verdict,
            VerifyVerdict::Fail,
            "{label} (subprocess) MUST produce 0 false Pass: {rep_sub:?}"
        );
        let w = rep_sub
            .material_witness
            .as_ref()
            .expect("must recover exact CPU <=1 um witness");
        assert!(
            recheck_mesh_witness(
                w,
                tool1.diameter_mm * 0.5,
                0.0,
                tool1.stickout_mm,
                &mesh,
                ctx.clearances.max_gouge_mm,
            ),
            "{label} witness failed independent <=1 um recheck"
        );
        assert_eq!(
            bundle_sub.verification_content_sha256, cpu_bundle.verification_content_sha256,
            "{label} subprocess recomputed canonical digest must match CPU 100% bit-identically"
        );
        assert_eq!(bundle_sub.canonical_bytes, cpu_bundle.canonical_bytes);

        let tel = &bundle_sub.telemetry;
        match fault {
            GpuFaultSpec::DropSlot { .. } => {
                assert!(tel.fallback_dropped_slots > 0, "{label}: {tel:?}");
            }
            GpuFaultSpec::ForgeExclusionNormal { .. } => {
                assert!(tel.fallback_forged_normals > 0, "{label}: {tel:?}");
            }
            GpuFaultSpec::OverflowCandidateRing { .. } => {
                assert!(tel.fallback_ring_overflows > 0, "{label}: {tel:?}");
            }
            _ => unreachable!(),
        }

        // C. When live Metal GPU is visible, ALSO run the adversarial fault on live Metal hardware!
        let doc_out = Command::new(&bin).arg("doctor").output().unwrap();
        let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
        if doc["metalAvailable"].as_bool().unwrap_or(false)
            && doc["metalSupportsAtomicUlong"].as_bool().unwrap_or(false)
        {
            let mut mcfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::MetalOnly);
            mcfg.fault = fault;
            let m_accel = GpuProofAccelerator::subprocess(mcfg);
            let (rep_m, bundle_m) = verify_cvm_with_gpu_proof(
                gouge_nc,
                &ctx_bytes,
                &ctx,
                &policy,
                None,
                None,
                Some(&mesh),
                None,
                Some(&m_accel),
                GpuFallbackPolicy::RecomputeOnCpu,
            )
            .unwrap();
            assert_eq!(rep_m.verdict, VerifyVerdict::Fail, "{label} (live Metal)");
            assert_eq!(bundle_m.telemetry.backend, "metal-tridexel-v1");
            assert_eq!(
                bundle_m.verification_content_sha256,
                cpu_bundle.verification_content_sha256,
                "{label} (live Metal) canonical digest must match CPU 100% bit-identically"
            );
        }

        // B. Direct in-process oracle with the same fault
        let inproc_accel = GpuProofAccelerator::in_process(format!("inproc-{label}"), fault);
        let (rep_in, bundle_in) = verify_cvm_with_gpu_proof(
            gouge_nc,
            &ctx_bytes,
            &ctx,
            &policy,
            None,
            None,
            Some(&mesh),
            None,
            Some(&inproc_accel),
            GpuFallbackPolicy::RecomputeOnCpu,
        )
        .unwrap();
        assert_eq!(rep_in.verdict, VerifyVerdict::Fail, "{label} (in-process)");
        assert_eq!(
            bundle_in.verification_content_sha256,
            cpu_bundle.verification_content_sha256
        );
    }
}

#[test]
fn g9_adversarial_forge_stock_cut_rejected_across_all_64bit_packed_attack_vectors() {
    let bin = ensure_gpu_exec_binary();
    let stock_bounds = BoundsMm { min: [0.0, 0.0, -20.0], max: [64.0, 64.0, 0.0] };
    let pitch = 1.0;
    let init_q = encode_z_hi_10nm(0.0, -20.0);

    // Op 0: valid cutting pass at Z = -5.0 along Y = 10.0 from X = 4..60 with R = 4.0, flute = 15.0.
    // Op 1: non-cutting rapid move at Z = 5.0.
    // Op 2: future cutting pass at Z = -10.0 (NOT yet executed at s_curr = 2!).
    // Op 3: deep plunge at Z = -18.0 with short flute = 5.0 (cannot reach stock top Z = 0.0!).
    let queries = vec![
        BroadPhaseOpQuery {
            task_id: 0,
            op_index: 0,
            line: 5,
            start_setup_mm: [4.0, 10.0, -5.0],
            end_setup_mm: [60.0, 10.0, -5.0],
            arc_setup: None,
            is_dog_leg: false,
            is_cutting: true,
            tool_radius_mm: 4.0,
            flute_length_mm: 15.0,
            stickout_mm: 30.0,
            holder_radius_mm: 15.0,
            holder_length_mm: 40.0,
        },
        BroadPhaseOpQuery {
            task_id: 1,
            op_index: 1,
            line: 6,
            start_setup_mm: [4.0, 30.0, -5.0],
            end_setup_mm: [60.0, 30.0, -5.0],
            arc_setup: None,
            is_dog_leg: false,
            is_cutting: false,
            tool_radius_mm: 4.0,
            flute_length_mm: 15.0,
            stickout_mm: 30.0,
            holder_radius_mm: 15.0,
            holder_length_mm: 40.0,
        },
        BroadPhaseOpQuery {
            task_id: 2,
            op_index: 2,
            line: 7,
            start_setup_mm: [4.0, 10.0, -10.0],
            end_setup_mm: [60.0, 10.0, -10.0],
            arc_setup: None,
            is_dog_leg: false,
            is_cutting: true,
            tool_radius_mm: 4.0,
            flute_length_mm: 15.0,
            stickout_mm: 30.0,
            holder_radius_mm: 15.0,
            holder_length_mm: 40.0,
        },
        BroadPhaseOpQuery {
            task_id: 3,
            op_index: 3,
            line: 8,
            start_setup_mm: [4.0, 10.0, -18.0],
            end_setup_mm: [60.0, 10.0, -18.0],
            arc_setup: None,
            is_dog_leg: false,
            is_cutting: true,
            tool_radius_mm: 4.0,
            flute_length_mm: 5.0,
            stickout_mm: 30.0,
            holder_radius_mm: 15.0,
            holder_length_mm: 40.0,
        },
    ];

    let z_minus5_lo = encode_z_lo_10nm(-5.0, -20.0);
    let z_minus5_hi = encode_z_hi_10nm(-5.0, -20.0);
    let z_minus10_hi = encode_z_hi_10nm(-10.0, -20.0);

    // 0. Genuine causal cut by seg 0 queried at s_curr = 2 -> CERTIFIED!
    let valid_cell = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(z_minus5_lo, 0),
        packed_hi: pack_stock_cell(z_minus5_hi, 0),
    };
    assert_eq!(
        verify_causal_stock_cut(valid_cell, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Certified
    );

    // Attack 1: Future seg_id (seg 2 >= s_curr = 2) -> FORGED!
    let future_cut = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(z_minus10_hi, 2),
        packed_hi: pack_stock_cell(z_minus10_hi, 2),
    };
    assert_eq!(
        verify_causal_stock_cut(future_cut, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("non_causal_future_or_oob_seg_id")
    );

    // Attack 2: Non-cutting rapid segment (seg 1) claimed as cut -> FORGED!
    let rapid_cut = PackedStockCell {
        cell_x: 20,
        cell_y: 30,
        packed_lo: pack_stock_cell(z_minus5_lo, 1),
        packed_hi: pack_stock_cell(z_minus5_hi, 1),
    };
    assert_eq!(
        verify_causal_stock_cut(rapid_cut, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("non_cutting_segment_claimed_cut")
    );

    // Attack 3: Cell far outside seg 0's swept flute footprint (y = 40 vs y = 10, R = 4) -> FORGED!
    let outside_footprint = PackedStockCell {
        cell_x: 20,
        cell_y: 40,
        packed_lo: pack_stock_cell(z_minus5_lo, 0),
        packed_hi: pack_stock_cell(z_minus5_hi, 0),
    };
    assert_eq!(
        verify_causal_stock_cut(outside_footprint, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("cell_outside_cutting_flute_footprint")
    );

    // Attack 4: Forged cut depth deeper than seg 0 actually cut (-10.0 vs -5.0) -> FORGED!
    let forged_depth = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(z_minus10_hi, 0),
        packed_hi: pack_stock_cell(z_minus10_hi, 0),
    };
    assert_eq!(
        verify_causal_stock_cut(forged_depth, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("forged_cut_depth_below_tool_tip")
    );

    // Attack 5: Insufficient flute reach (seg 3 at Z = -18 with 5 mm flute cannot reach Z = 0) -> FORGED!
    let z_minus18_hi = encode_z_hi_10nm(-18.0, -20.0);
    let short_flute = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(z_minus18_hi, 3),
        packed_hi: pack_stock_cell(z_minus18_hi, 3),
    };
    assert_eq!(
        verify_causal_stock_cut(short_flute, 4, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("flute_reach_insufficient_for_stock_top")
    );

    // Attack 6: Inverted dual bounds (S_lo > S_hi) -> FORGED!
    let inverted = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(init_q, u32::MAX),
        packed_hi: pack_stock_cell(z_minus5_hi, 0),
    };
    assert_eq!(
        verify_causal_stock_cut(inverted, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("inverted_dual_stock_bounds")
    );

    // Attack 7: Uncut sentinel (`u32::MAX`) claiming lowered height -> FORGED!
    let forged_sentinel = PackedStockCell {
        cell_x: 20,
        cell_y: 10,
        packed_lo: pack_stock_cell(z_minus5_lo, u32::MAX),
        packed_hi: pack_stock_cell(z_minus5_hi, u32::MAX),
    };
    assert_eq!(
        verify_causal_stock_cut(forged_sentinel, 2, &stock_bounds, pitch, &queries),
        CausalStockVerdict::Forged("uncut_sentinel_lowered_height")
    );

    // End-to-end `ForgeStockCut` via real supervised `hiram-gpu-exec` subprocess IPC:
    // GPU forges a future stock cut on cell (20, 10) -> CPU verifier rejects it, increments
    // `fallback_forged_stock_cuts`, and `screen_stock_ops` returns Fallback -> exact CPU DexelStock
    // catches the real stock collision (0 false Pass)!
    let mut cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::CpuOnly);
    cfg.fault = GpuFaultSpec::ForgeStockCut {
        cell_index: 10 * 64 + 20,
        forged_z_hi_10nm: 0,
        forged_seg_id: 99,
    };
    let accel = GpuProofAccelerator::subprocess(cfg);
    let (_, forged) = accel
        .screen_and_verify_stock_cuts(&stock_bounds, pitch, &queries, 2)
        .unwrap();
    assert_eq!(forged, 1, "subprocess forged stock cut must be detected");
    assert_eq!(accel.audit_stats().fallback_forged_stock_cuts, 1);

    // When live Metal GPU is visible, ALSO verify ForgeStockCut on real Metal 64-bit atomic_ulong output!
    let doc_out = Command::new(&bin).arg("doctor").output().unwrap();
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    if doc["metalAvailable"].as_bool().unwrap_or(false)
        && doc["metalSupportsAtomicUlong"].as_bool().unwrap_or(false)
    {
        let mut mcfg = SubprocessGpuConfig::new(bin, GpuExecMode::MetalOnly);
        mcfg.fault = GpuFaultSpec::ForgeStockCut {
            cell_index: 10 * 64 + 20,
            forged_z_hi_10nm: 0,
            forged_seg_id: 99,
        };
        let m_accel = GpuProofAccelerator::subprocess(mcfg);
        let (_, m_forged) = m_accel
            .screen_and_verify_stock_cuts(&stock_bounds, pitch, &queries, 2)
            .unwrap();
        assert_eq!(m_forged, 1, "live Metal forged stock cut must be detected");
        assert_eq!(m_accel.audit_stats().fallback_forged_stock_cuts, 1);
    }

    let stock_decisions = accel
        .screen_stock_ops(&stock_bounds, &queries)
        .unwrap()
        .unwrap();
    assert!(
        stock_decisions
            .iter()
            .all(|d| *d == BroadPhaseDecision::Fallback),
        "forged stock cut must force Fallback to exact CPU DexelStock"
    );

    // Confirm exact CPU DexelStock catches a non-cutting shank collision into uncut stock!
    let (_ctx_bytes, mut ctx) = base_context_bytes_and_struct();
    ctx.stock.bounds_mm = BoundsMm { min: [0.0, 0.0, -20.0], max: [64.0, 64.0, 0.0] };
    ctx.tools[0].flute_length_mm = 5.0;
    ctx.tools[0].stickout_mm = 30.0;
    let plunge_deep = "\
G21 G90 G17 G40 G94 G54
T1 M6
S6000 M3
G0 X20.0 Y10.0 Z10.0
G1 Z-12.0 F200.0
G0 Z10.0
M5
M30
";
    let mut dexel = DexelStock::new(ctx.stock.bounds_mm.clone(), 2.0).unwrap();
    let rep = verify_cvm_with_model(
        plunge_deep.as_bytes(),
        &ctx,
        &ControllerPolicy::linuxcnc_default(),
        None,
        Some(&mut dexel),
        Some(&accel),
    )
    .unwrap();
    assert_eq!(rep.verdict, VerifyVerdict::Fail, "CPU DexelStock fallback catches shank crash");
}

#[test]
fn verification_content_sha256_is_100pct_bit_identical_between_cpu_and_gpu_exec_and_metal() {
    let bin = ensure_gpu_exec_binary();
    let (ctx_bytes, ctx) = base_context_bytes_and_struct();
    let mesh = make_certified_box_mesh(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let policy = ControllerPolicy::linuxcnc_default();

    // Probe whether live Metal is visible outside sandbox.
    let doc_out = Command::new(&bin).arg("doctor").output().unwrap();
    assert!(doc_out.status.success());
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let live_metal_available = doc["metalAvailable"].as_bool().unwrap_or(false)
        && doc["metalSupportsAtomicUlong"].as_bool().unwrap_or(false);

    let cache_dir = std::env::temp_dir().join(format!(
        "hiram_gpu_proof_metal_cache_{}",
        std::process::id()
    ));

    for (case_name, prog, expected_verdict) in [
        ("pass-clear", sample_clear_program(), VerifyVerdict::Pass),
        ("fail-gouge", sample_gouge_program(), VerifyVerdict::Fail),
        (
            "unknown-macro",
            "G21 G90 G17 G40 G94 G54\nT1 M6\nS6000 M3\nG0 X10 Y10 Z25\n#1 = 5.0\nM5\nM30\n",
            VerifyVerdict::Unknown,
        ),
    ] {
        // 1. CPU Reference (`accel = None`)
        let (rep_cpu, bundle_cpu) = verify_cvm_with_gpu_proof(
            prog.as_bytes(),
            &ctx_bytes,
            &ctx,
            &policy,
            None,
            None,
            Some(&mesh),
            None,
            None,
            GpuFallbackPolicy::RecomputeOnCpu,
        )
        .unwrap();
        assert_eq!(rep_cpu.verdict, expected_verdict, "{case_name}");

        // 2. Real supervised `hiram-gpu-exec --cpu-only` subprocess IPC
        let sub_accel = GpuProofAccelerator::subprocess(SubprocessGpuConfig::new(
            bin.clone(),
            GpuExecMode::CpuOnly,
        ));
        let (rep_sub, bundle_sub) = verify_cvm_with_gpu_proof(
            prog.as_bytes(),
            &ctx_bytes,
            &ctx,
            &policy,
            None,
            None,
            Some(&mesh),
            None,
            Some(&sub_accel),
            GpuFallbackPolicy::RecomputeOnCpu,
        )
        .unwrap();
        assert_eq!(rep_sub.verdict, expected_verdict, "{case_name} subprocess");
        assert_eq!(
            bundle_sub.verification_content_sha256, bundle_cpu.verification_content_sha256,
            "{case_name}: verificationContentSha256 MUST be 100% bit-identical (CPU vs gpu-exec)"
        );
        assert_eq!(bundle_sub.canonical_bytes, bundle_cpu.canonical_bytes);
        // Telemetry sidecars differ cleanly by backend while referencing the exact same content digest!
        assert_eq!(bundle_cpu.telemetry.backend, "cpu-reference");
        if expected_verdict != VerifyVerdict::Unknown {
            assert_eq!(bundle_sub.telemetry.backend, "cpu-only-explicit");
        } else {
            assert_eq!(bundle_sub.telemetry.backend, "hiram-gpu-exec:cpu-only");
        }
        assert_eq!(
            bundle_sub.telemetry.verification_content_sha256,
            bundle_cpu.verification_content_sha256
        );

        // 3. In-process mock Vulkan/Metal backend label -> still 100% bit-identical content digest!
        let mock_vk = GpuProofAccelerator::in_process("vulkan-tridexel-v1", GpuFaultSpec::None);
        let (_, bundle_vk) = verify_cvm_with_gpu_proof(
            prog.as_bytes(),
            &ctx_bytes,
            &ctx,
            &policy,
            None,
            None,
            Some(&mesh),
            None,
            Some(&mock_vk),
            GpuFallbackPolicy::RecomputeOnCpu,
        )
        .unwrap();
        assert_eq!(
            bundle_vk.verification_content_sha256, bundle_cpu.verification_content_sha256,
            "{case_name}: Vulkan mock must match CPU 100% bit-identically"
        );
        assert_eq!(bundle_vk.telemetry.backend, "vulkan-tridexel-v1");

        // 4. Live Metal hardware execution if visible in environment; otherwise assert honest
        //    `device_unavailable` fail-closed behavior!
        let mut metal_cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::MetalOnly);
        metal_cfg.cache_dir = Some(cache_dir.clone());
        let metal_accel = GpuProofAccelerator::subprocess(metal_cfg);
        if live_metal_available {
            let (rep_m, bundle_m) = verify_cvm_with_gpu_proof(
                prog.as_bytes(),
                &ctx_bytes,
                &ctx,
                &policy,
                None,
                None,
                Some(&mesh),
                None,
                Some(&metal_accel),
                GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
            )
            .unwrap();
            assert_eq!(rep_m.verdict, expected_verdict, "{case_name} live Metal");
            assert_eq!(
                bundle_m.verification_content_sha256, bundle_cpu.verification_content_sha256,
                "{case_name}: live Metal verificationContentSha256 must match CPU 100% bit-identically"
            );
            if expected_verdict != VerifyVerdict::Unknown {
                assert_eq!(bundle_m.telemetry.backend, "metal-tridexel-v1");
                assert!(
                    bundle_m.telemetry.max_command_buffer_ms <= 250,
                    "live Metal CB exceeded 250 ms G9 cap: {:?}",
                    bundle_m.telemetry
                );
                // Second Metal pass against the same cache_dir MUST hit MTLBinaryArchive!
                let mut warm_cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::MetalOnly);
                warm_cfg.cache_dir = Some(cache_dir.clone());
                let warm_accel = GpuProofAccelerator::subprocess(warm_cfg);
                let (rep_warm, bundle_warm) = verify_cvm_with_gpu_proof(
                    prog.as_bytes(),
                    &ctx_bytes,
                    &ctx,
                    &policy,
                    None,
                    None,
                    Some(&mesh),
                    None,
                    Some(&warm_accel),
                    GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
                )
                .unwrap();
                assert_eq!(rep_warm.verdict, expected_verdict);
                assert_eq!(bundle_warm.telemetry.binary_archive_hit, Some(true));
                assert_eq!(
                    bundle_warm.verification_content_sha256,
                    bundle_cpu.verification_content_sha256
                );
            }
        } else if expected_verdict == VerifyVerdict::Pass {
            // Sandboxed macOS host (MTLCopyAllDevices() == 0): strict GPU policy MUST map
            // `device_unavailable` to `Unknown` (NEVER silent fake Pass)!
            let (rep_m, bundle_m) = verify_cvm_with_gpu_proof(
                prog.as_bytes(),
                &ctx_bytes,
                &ctx,
                &policy,
                None,
                None,
                Some(&mesh),
                None,
                Some(&metal_accel),
                GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
            )
            .unwrap();
            assert_eq!(
                rep_m.verdict,
                VerifyVerdict::Unknown,
                "sandboxed Metal device_unavailable must hold Unknown under strict policy"
            );
            assert!(bundle_m.telemetry.fallback_device_errors > 0);
        }
    }

    let _ = std::fs::remove_dir_all(&cache_dir);
}

#[test]
fn canonical_v2_normalizes_negative_zero_sorts_keys_and_forbids_telemetry_leakage() {
    assert_eq!(canonical_f64(-0.0).unwrap().to_bits(), 0.0f64.to_bits());
    assert!(canonical_f64(f64::NAN).is_err());
    assert!(canonical_f64(f64::INFINITY).is_err());

    let (ctx_bytes, ctx) = base_context_bytes_and_struct();
    let mesh = make_certified_box_mesh(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let policy = ControllerPolicy::linuxcnc_default();
    let prog = sample_clear_program().as_bytes();

    let (mut rep_a, _) = verify_cvm_with_gpu_proof(
        prog,
        &ctx_bytes,
        &ctx,
        &policy,
        None,
        None,
        Some(&mesh),
        None,
        None,
        GpuFallbackPolicy::RecomputeOnCpu,
    )
    .unwrap();
    let mut rep_b = rep_a.clone();
    // Reverse check order and inject -0.0 in measured value.
    rep_b.checks.reverse();
    for c in &mut rep_a.checks {
        if c.measured == Some(0.0) {
            c.measured = Some(-0.0);
        }
    }

    let inputs = CanonicalInputs {
        program_sha256: hiram_runtime::sha256(prog),
        context_sha256: hiram_runtime::sha256(&ctx_bytes),
        mesh_sha256: None,
        policy_sha256: None,
        reference_sha256: None,
    };
    let canon_a = VerifyCanonicalV2::from_report(&inputs, &rep_a).unwrap();
    let canon_b = VerifyCanonicalV2::from_report(&inputs, &rep_b).unwrap();
    let bytes_a = canon_a.to_canonical_json_bytes().unwrap();
    let bytes_b = canon_b.to_canonical_json_bytes().unwrap();
    assert_eq!(bytes_a, bytes_b, "check permutation and -0.0 must canonicalize identically");
    assert_eq!(
        canon_a.verification_content_sha256().unwrap(),
        canon_b.verification_content_sha256().unwrap()
    );

    let json_str = std::str::from_utf8(&bytes_a).unwrap();
    assert!(!json_str.contains("-0.0"), "negative zero must never survive canonicalization");
    for forbidden in [
        "jobId",
        "elapsedMs",
        "finishedAt",
        "pins",
        "backend",
        "deviceName",
        "driverVersion",
        "receiptSha256",
    ] {
        assert!(!json_str.contains(forbidden), "canonical JSON must never contain {forbidden}");
    }

    // Explicit negative control: injecting any forbidden key into canonical JSON is rejected fail-closed!
    for bad in [
        json!({"jobId": "job-1"}),
        json!({"nested": {"elapsedMs": 12}}),
        json!({"backend": "metal-tridexel-v1"}),
        json!({"pins": {"workerSha256": "abc"}}),
    ] {
        assert_eq!(validate_no_non_canonical_keys(&bad), Err("non_canonical_key_present"));
    }
}

#[test]
fn software_vulkan_icd_and_infinite_loop_gpu_timeout_fail_closed_to_unknown() {
    let bin = ensure_gpu_exec_binary();
    let (ctx_bytes, ctx) = base_context_bytes_and_struct();
    let mesh = make_certified_box_mesh(&ctx, [0.0, 0.0, -20.0], [100.0, 80.0, -2.0]);
    let policy = ControllerPolicy::linuxcnc_default();
    let clear_nc = sample_clear_program().as_bytes();

    // 1. Force software Vulkan ICD (`VK_DRIVER_FILES=lvp_icd.json`) -> rejected fail-closed -> Unknown!
    let mut lvp_cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::AutoGpu);
    lvp_cfg.extra_env.push((
        "VK_DRIVER_FILES".to_owned(),
        "/usr/share/vulkan/icd.d/lvp_icd.json".to_owned(),
    ));
    let lvp_accel = GpuProofAccelerator::subprocess(lvp_cfg);
    let (rep_lvp, bundle_lvp) = verify_cvm_with_gpu_proof(
        clear_nc,
        &ctx_bytes,
        &ctx,
        &policy,
        None,
        None,
        Some(&mesh),
        None,
        Some(&lvp_accel),
        GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
    )
    .unwrap();
    assert_eq!(
        rep_lvp.verdict,
        VerifyVerdict::Unknown,
        "software Vulkan ICD (lvp_icd.json) MUST be rejected fail-closed to Unknown: {rep_lvp:?}"
    );
    assert!(bundle_lvp.telemetry.fallback_device_errors > 0);
    let lvp_err = lvp_accel.audit_stats().last_device_error.unwrap_or_default();
    assert!(
        lvp_err.contains("software_icd_rejected") || lvp_err.contains("lvp_icd"),
        "expected software ICD rejection diagnostic, got '{lvp_err}'"
    );

    // 2. Infinite-loop / hung GPU shader killed by supervised `platform::run_monitored_with_options`
    //    deadline (`timeout_secs = 1` vs `sleep_ms = 5000`) -> MUST map to Unknown (NEVER Pass)!
    let mut hang_cfg = SubprocessGpuConfig::new(bin.clone(), GpuExecMode::CpuOnly);
    hang_cfg.timeout_secs = 1;
    hang_cfg.fault = GpuFaultSpec::InfiniteLoopTimeout { sleep_ms: 5_000 };
    let hang_accel = GpuProofAccelerator::subprocess(hang_cfg);
    let (rep_hang, bundle_hang) = verify_cvm_with_gpu_proof(
        clear_nc,
        &ctx_bytes,
        &ctx,
        &policy,
        None,
        None,
        Some(&mesh),
        None,
        Some(&hang_accel),
        GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
    )
    .unwrap();
    assert_eq!(
        rep_hang.verdict,
        VerifyVerdict::Unknown,
        "infinite-loop/timeout GPU fault MUST map to Unknown (never Pass): {rep_hang:?}"
    );
    assert!(bundle_hang.telemetry.fallback_device_errors > 0);
    let hang_err = hang_accel.audit_stats().last_device_error.unwrap_or_default();
    assert!(
        hang_err.contains("deadline") || hang_err.contains("timeout"),
        "expected deadline/timeout diagnostic, got '{hang_err}'"
    );

    // 3. Explicit VulkanOnly on a host without Vulkan compute hardware -> fail-closed Unknown (never Pass)!
    let vk_only_accel =
        GpuProofAccelerator::subprocess(SubprocessGpuConfig::new(bin, GpuExecMode::VulkanOnly));
    let (rep_vk_only, bundle_vk_only) = verify_cvm_with_gpu_proof(
        clear_nc,
        &ctx_bytes,
        &ctx,
        &policy,
        None,
        None,
        Some(&mesh),
        None,
        Some(&vk_only_accel),
        GpuFallbackPolicy::FailClosedUnknownOnDeviceFault,
    )
    .unwrap();
    assert_eq!(rep_vk_only.verdict, VerifyVerdict::Unknown);
    assert!(bundle_vk_only.telemetry.fallback_device_errors > 0);
}
