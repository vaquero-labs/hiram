//! Wave 2C `ADDITIVE` integration tests for `verify-fdm.v2` (`verify_gpu.rs`)
//! and `nest.v1` (`nest.rs`).
//!
//! Loaded via `#[path = "../src/verify_gpu.rs"]` and `#[path = "../src/nest.rs"]`
//! so `workers/orca/src/lib.rs` stays untouched until `M2C` integration merge.

// Re-export `verify` at crate root so `verify_gpu.rs`'s `use crate::verify::...`
// resolves identically here and when wired into `workers/orca/src/lib.rs`.
pub use hiram_orca::verify;

#[path = "../src/verify_gpu.rs"]
mod verify_gpu;

#[path = "../src/nest.rs"]
mod nest;

use hiram_orca::verify::{BuildVolume, KeepOutBore, Verdict, VerifyPolicy};
use nest::{
    BuildPlateUm, FleetQualificationRecord, GantryCollisionKind, GantryEnvelopeUm, NestPartSpec,
    NestRequest, PlacedPart, PointUm, PolygonUm, PromotionBlockReason, SliceReceiptRef,
    UnplacedReason, check_sequential_gantry_clearance, decompose_convex, evaluate_fleet_promotion,
    nest_plate, point_strictly_in_polygon, polygons_overlap_strict,
};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use verify_gpu::{
    CadSdfSpec, ExpectedWallSpec, FdmGpuBackend, FdmGpuExecMode, FdmV2CheckId, VerifyFdmV2Config,
    validate_no_non_canonical_keys, verify_fdm_v2,
};

fn ensure_gpu_exec_binary() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let candidates = [
            repo_root.join("target/debug/hiram-gpu-exec"),
            repo_root.join("crates/gpu-exec/target/debug/hiram-gpu-exec"),
        ];
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        let status = Command::new("cargo")
            .args(["build", "--frozen", "-p", "hiram-gpu-exec", "--bin", "hiram-gpu-exec"])
            .current_dir(&repo_root)
            .status()
            .expect("failed to build hiram-gpu-exec");
        assert!(status.success(), "cargo build hiram-gpu-exec failed");
        for c in &candidates {
            if c.is_file() {
                return c.clone();
            }
        }
        panic!("hiram-gpu-exec binary not found");
    })
    .clone()
}

fn gpu_exec_metal_visible(bin: &Path) -> bool {
    let out = Command::new(bin).arg("doctor").output();
    match out {
        Ok(o) if o.status.success() => {
            String::from_utf8_lossy(&o.stdout).contains("\"metalAvailable\":true")
        }
        _ => false,
    }
}

/// Build a valid 3-layer `40×40 mm` square hollow perimeter centered at `(90, 90)`
/// (`X in [70..110], Y in [70..110]`), staying strictly clear of a central bore at `(90, 90)` R=5 mm.
fn make_clean_square_gcode(
    layers: usize,
    omit_top_wall_on_layer: Option<usize>,
    seed_bore_intrusion_layer: Option<usize>,
    seed_floating_island_layer: Option<usize>,
) -> String {
    let policy = VerifyPolicy::a1_mini_pla();
    let fil_area = policy.filament_area_mm2();
    let bead_area = 0.42 * 0.20;
    let e_per_mm = bead_area / fil_area;

    let mut g = String::new();
    let _ = writeln!(g, "G21\nG90\nG17\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210");
    for l in 0..layers {
        let z = (l as f64 + 1.0) * 0.20;
        let _ = writeln!(g, "; LAYER:{l}");
        let _ = writeln!(g, "G0 Z{z:.3} F6000");
        let _ = writeln!(g, "G0 X70.000 Y70.000 F6000");
        // Bottom wall (70,70)->(110,70)
        let _ = writeln!(g, "G1 X110.000 Y70.000 E{:.6} F2400", 40.0 * e_per_mm);
        // Right wall (110,70)->(110,110)
        let _ = writeln!(g, "G1 X110.000 Y110.000 E{:.6} F2400", 40.0 * e_per_mm);
        // Top wall (110,110)->(70,110) — optionally omitted!
        if omit_top_wall_on_layer == Some(l) {
            let _ = writeln!(g, "G0 X70.000 Y110.000 F6000");
        } else {
            let _ = writeln!(g, "G1 X70.000 Y110.000 E{:.6} F2400", 40.0 * e_per_mm);
        }
        // Left wall (70,110)->(70,70)
        let _ = writeln!(g, "G1 X70.000 Y70.000 E{:.6} F2400", 40.0 * e_per_mm);

        if seed_bore_intrusion_layer == Some(l) {
            // Cut straight across the central forbidden bore at (90, 90) R=5 mm!
            let _ = writeln!(g, "G0 X75.000 Y90.000 F6000");
            let _ = writeln!(g, "G1 X105.000 Y90.000 E{:.6} F2400", 30.0 * e_per_mm);
        }

        if seed_floating_island_layer == Some(l) {
            // Detached mid-air island at (140, 140) with zero support on layer `l - 1`!
            let _ = writeln!(g, "G0 X135.000 Y135.000 F6000");
            let _ = writeln!(g, "G1 X145.000 Y135.000 E{:.6} F2400", 10.0 * e_per_mm);
            let _ = writeln!(g, "G1 X145.000 Y145.000 E{:.6} F2400", 10.0 * e_per_mm);
            let _ = writeln!(g, "G1 X135.000 Y145.000 E{:.6} F2400", 10.0 * e_per_mm);
            let _ = writeln!(g, "G1 X135.000 Y135.000 E{:.6} F2400", 10.0 * e_per_mm);
        }
    }
    let _ = writeln!(g, "M104 S0\nM140 S0");
    g
}

// ---------------------------------------------------------------------------
// `verify-fdm.v2` Tests (`ADDITIVE` / `G9`)
// ---------------------------------------------------------------------------

#[test]
fn verify_fdm_v2_volume_conservation_under_1ppm_and_cpu_gpu_ipc_digest_parity() {
    let gcode = make_clean_square_gcode(3, None, None, None);
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.keep_out_bores.push(KeepOutBore {
        id: "central_bore".to_owned(),
        center_xy_mm: [90.0, 90.0],
        radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 2.0,
    });
    let cad = CadSdfSpec {
        part_envelope: None,
        keep_out_bores: Vec::new(),
        keep_out_boxes: Vec::new(),
        expected_walls: vec![ExpectedWallSpec {
            id: "north_wall".to_owned(),
            start_xy_mm: [70.0, 110.0],
            end_xy_mm: [110.0, 110.0],
            z_min_mm: 0.0,
            z_max_mm: 1.0,
            min_coverage_ratio: 0.90,
            search_radius_mm: 0.5,
        }],
    };

    // 1. In-process CPU fixed-point reference.
    let cpu_bundle = verify_fdm_v2(&gcode, &policy, Some(&cad), &VerifyFdmV2Config::default())
        .expect("CPU reference verify-fdm.v2 succeeds");
    assert_eq!(cpu_bundle.baseline.verdict, Verdict::Pass);
    assert_eq!(cpu_bundle.segments.len(), 12);
    assert_eq!(
        cpu_bundle.canonical.verification_content_sha256().unwrap(),
        cpu_bundle.verification_content_sha256
    );
    assert_eq!(cpu_bundle.canonical.verdict, Verdict::Pass);
    assert_eq!(cpu_bundle.canonical.checks[&FdmV2CheckId::VolumeConservation], Verdict::Pass);
    assert_eq!(cpu_bundle.canonical.checks[&FdmV2CheckId::BoreSdfIntrusion], Verdict::Pass);
    assert_eq!(cpu_bundle.canonical.checks[&FdmV2CheckId::MissingWalls], Verdict::Pass);
    assert_eq!(cpu_bundle.canonical.checks[&FdmV2CheckId::UnsupportedIslands], Verdict::Pass);
    assert_eq!(cpu_bundle.canonical.checks[&FdmV2CheckId::BoundingEnvelope], Verdict::Pass);
    assert!(
        cpu_bundle.telemetry.extrusion_volume_error_ppm < 1.0,
        "extrusion conservation must be <1 ppm, got {:.6} ppm",
        cpu_bundle.telemetry.extrusion_volume_error_ppm
    );
    assert!(
        cpu_bundle.telemetry.gpu_field_volume_error_ppm < 1.0,
        "field volume error must be <1 ppm, got {:.6} ppm",
        cpu_bundle.telemetry.gpu_field_volume_error_ppm
    );
    let canon_json: serde_json::Value =
        serde_json::from_slice(&cpu_bundle.canonical_bytes).unwrap();
    validate_no_non_canonical_keys(&canon_json).expect("zero telemetry keys in canonical payload");

    // 2. Supervised `hiram-gpu-exec` length-framed IPC (`--cpu-only`).
    let gpu_bin = ensure_gpu_exec_binary();
    let ipc_cpu_cfg = VerifyFdmV2Config {
        backend: FdmGpuBackend::Subprocess {
            binary_path: gpu_bin.clone(),
            mode: FdmGpuExecMode::CpuOnly,
            cache_dir: None,
            timeout_secs: 15,
        },
        ..VerifyFdmV2Config::default()
    };
    let ipc_cpu_bundle = verify_fdm_v2(&gcode, &policy, Some(&cad), &ipc_cpu_cfg)
        .expect("hiram-gpu-exec --cpu-only IPC succeeds");
    assert_eq!(
        ipc_cpu_bundle.verification_content_sha256, cpu_bundle.verification_content_sha256,
        "verificationContentSha256 MUST be 100% bit-identical between CPU ref and hiram-gpu-exec IPC"
    );
    assert_eq!(
        ipc_cpu_bundle.telemetry.gpu_total_volume_0_1_pl,
        cpu_bundle.telemetry.gpu_total_volume_0_1_pl
    );
    assert!(ipc_cpu_bundle.telemetry.gpu_field_volume_error_ppm < 1.0);
    assert_eq!(ipc_cpu_bundle.telemetry.backend, "cpu-only-explicit");

    // 3. Live Apple Metal dispatch when visible (outside Seatbelt sandbox).
    if gpu_exec_metal_visible(&gpu_bin) {
        let cache_dir = std::env::temp_dir().join(format!(
            "hiram_fdm_v2_metal_cache_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&cache_dir);
        let metal_cfg = VerifyFdmV2Config {
            backend: FdmGpuBackend::Subprocess {
                binary_path: gpu_bin,
                mode: FdmGpuExecMode::MetalOnly,
                cache_dir: Some(cache_dir.clone()),
                timeout_secs: 30,
            },
            ..VerifyFdmV2Config::default()
        };
        let metal_bundle = verify_fdm_v2(&gcode, &policy, Some(&cad), &metal_cfg)
            .expect("live Metal hiram-gpu-exec verify-fdm.v2 succeeds");
        let metal_bundle_2 = verify_fdm_v2(&gcode, &policy, Some(&cad), &metal_cfg)
            .expect("second live Metal dispatch succeeds (binary archive warm)");
        assert_eq!(
            metal_bundle.verification_content_sha256, cpu_bundle.verification_content_sha256,
            "live Metal verificationContentSha256 MUST match CPU reference bit-for-bit!"
        );
        assert_eq!(
            metal_bundle.telemetry.gpu_total_volume_0_1_pl,
            metal_bundle_2.telemetry.gpu_total_volume_0_1_pl,
            "live Metal 0.1 pL stadium volume MUST be deterministic across dispatches"
        );
        let m_vol = metal_bundle.telemetry.gpu_total_volume_0_1_pl as f64;
        let c_vol = cpu_bundle.telemetry.gpu_total_volume_0_1_pl as f64;
        let metal_vs_cpu_ppm = ((m_vol - c_vol).abs() / c_vol.max(1.0)) * 1_000_000.0;
        assert!(
            metal_vs_cpu_ppm < 1.0,
            "live Metal vs CPU 0.1 pL stadium volume must agree <1 ppm, got {:.6} ppm (metal={}, cpu={})",
            metal_vs_cpu_ppm,
            metal_bundle.telemetry.gpu_total_volume_0_1_pl,
            cpu_bundle.telemetry.gpu_total_volume_0_1_pl,
        );
        assert!(metal_bundle.telemetry.gpu_field_volume_error_ppm < 1.0);
        assert_eq!(metal_bundle.telemetry.backend, "metal-fdm-bead-v1");
        let _ = std::fs::remove_dir_all(&cache_dir);
    }
}

#[test]
fn verify_fdm_v2_catches_bore_intrusion_floating_island_and_missing_wall() {
    let mut policy = VerifyPolicy::a1_mini_pla();
    policy.keep_out_bores.push(KeepOutBore {
        id: "central_bore".to_owned(),
        center_xy_mm: [90.0, 90.0],
        radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 2.0,
    });
    let cad = CadSdfSpec {
        part_envelope: None,
        keep_out_bores: Vec::new(),
        keep_out_boxes: Vec::new(),
        expected_walls: vec![ExpectedWallSpec {
            id: "north_wall".to_owned(),
            start_xy_mm: [70.0, 110.0],
            end_xy_mm: [110.0, 110.0],
            z_min_mm: 0.0,
            z_max_mm: 1.0,
            min_coverage_ratio: 0.90,
            search_radius_mm: 0.5,
        }],
    };
    let gpu_bin = ensure_gpu_exec_binary();
    let ipc_cfg = VerifyFdmV2Config {
        backend: FdmGpuBackend::Subprocess {
            binary_path: gpu_bin,
            mode: FdmGpuExecMode::CpuOnly,
            cache_dir: None,
            timeout_secs: 15,
        },
        ..VerifyFdmV2Config::default()
    };

    // 1. Seeded bore intrusion on layer 1.
    let g_bore = make_clean_square_gcode(3, None, Some(1), None);
    let r_bore = verify_fdm_v2(&g_bore, &policy, Some(&cad), &ipc_cfg).unwrap();
    assert_eq!(r_bore.canonical.verdict, Verdict::Fail);
    assert_eq!(r_bore.canonical.checks[&FdmV2CheckId::BoreSdfIntrusion], Verdict::Fail);
    assert!(r_bore.telemetry.gpu_intrusion_voxels > 0);
    assert!(
        r_bore
            .canonical
            .witnesses
            .iter()
            .any(|w| w.check == FdmV2CheckId::BoreSdfIntrusion && w.layer_idx == 1),
        "must report layer-1 bore intrusion witness"
    );

    // 2. Seeded unsupported floating island on layer 2.
    let g_island = make_clean_square_gcode(3, None, None, Some(2));
    let r_island = verify_fdm_v2(&g_island, &policy, Some(&cad), &ipc_cfg).unwrap();
    assert_eq!(r_island.canonical.verdict, Verdict::Fail);
    assert_eq!(r_island.canonical.checks[&FdmV2CheckId::UnsupportedIslands], Verdict::Fail);
    assert!(
        r_island
            .canonical
            .witnesses
            .iter()
            .any(|w| w.check == FdmV2CheckId::UnsupportedIslands && w.layer_idx == 2),
        "must catch layer-2 floating island"
    );

    // 3. Seeded missing expected north wall on layer 1.
    let g_wall = make_clean_square_gcode(3, Some(1), None, None);
    let r_wall = verify_fdm_v2(&g_wall, &policy, Some(&cad), &ipc_cfg).unwrap();
    assert_eq!(r_wall.canonical.verdict, Verdict::Fail);
    assert_eq!(r_wall.canonical.checks[&FdmV2CheckId::MissingWalls], Verdict::Fail);
    assert!(
        r_wall
            .canonical
            .witnesses
            .iter()
            .any(|w| w.check == FdmV2CheckId::MissingWalls && w.layer_idx == 1),
        "must catch missing north wall on layer 1"
    );

    // 4. CAD bounding envelope violation check + AutoGpu/VulkanOnly mode enum coverage.
    let tight_cad = CadSdfSpec {
        part_envelope: Some(BuildVolume {
            x_min_mm: 75.0,
            x_max_mm: 105.0,
            y_min_mm: 75.0,
            y_max_mm: 105.0,
            z_min_mm: 0.0,
            z_max_mm: 2.0,
        }),
        ..CadSdfSpec::default()
    };
    let clean_g = make_clean_square_gcode(2, None, None, None);
    let r_env = verify_fdm_v2(&clean_g, &policy, Some(&tight_cad), &VerifyFdmV2Config::default())
        .unwrap();
    assert_eq!(r_env.canonical.verdict, Verdict::Fail);
    assert_eq!(r_env.canonical.checks[&FdmV2CheckId::BoundingEnvelope], Verdict::Fail);
    assert_ne!(FdmGpuExecMode::AutoGpu as u8, FdmGpuExecMode::VulkanOnly as u8);
}

#[test]
fn verify_fdm_v2_verifies_native_g2_g3_bore_perimeter_under_1ppm_and_catches_arc_intrusion() {
    let policy = VerifyPolicy::a1_mini_pla();
    let e_per_mm = (0.42 * 0.20) / policy.filament_area_mm2();
    let half_circ_r6 = std::f64::consts::PI * 6.0;
    let half_circ_r3 = std::f64::consts::PI * 3.0;

    // Clean native G2/G3 hollow ring around central Ø10 mm (R=5 mm) bore at (90, 90):
    // printed centerline at R=6.0 mm (inner edge = 5.79 mm > 5.0 mm bore radius).
    let g_clean = format!(
        "G21\nG90\nG17\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\n\
         G0 Z0.200 F6000\n\
         G0 X96.000000 Y90.000000 F6000\n\
         G3 X84.000000 Y90.000000 I-6.000000 J0.000000 E{e6:.6} F2400\n\
         G3 X96.000000 Y90.000000 I6.000000 J0.000000 E{e6:.6} F2400\n\
         G0 Z0.400 F6000\n\
         G0 X96.000000 Y90.000000 F6000\n\
         G2 X84.000000 Y90.000000 I-6.000000 J0.000000 E{e6:.6} F2400\n\
         G2 X96.000000 Y90.000000 I6.000000 J0.000000 E{e6:.6} F2400\n\
         M104 S0\nM140 S0\n",
        e6 = half_circ_r6 * e_per_mm,
    );
    let mut bore_policy = policy.clone();
    bore_policy.keep_out_bores.push(KeepOutBore {
        id: "bore_10mm".to_owned(),
        center_xy_mm: [90.0, 90.0],
        radius_mm: 5.0,
        z_min_mm: 0.0,
        z_max_mm: 2.0,
    });

    let res_clean = verify_fdm_v2(&g_clean, &bore_policy, None, &VerifyFdmV2Config::default())
        .expect("native G2/G3 arc verification succeeds");
    assert_eq!(
        res_clean.canonical.verdict,
        Verdict::Pass,
        "checks={:?}, witnesses={:?}, baseline_findings={:?}, telemetry={:?}",
        res_clean.canonical.checks,
        res_clean.canonical.witnesses,
        res_clean.baseline.findings,
        res_clean.telemetry
    );
    assert!(res_clean.telemetry.extrusion_volume_error_ppm < 1.0);
    assert!(res_clean.telemetry.gpu_field_volume_error_ppm < 1.0);

    // Intruding G2 arc printed at R=3.0 mm strictly inside the R=5.0 mm bore -> must Fail!
    let g_bad = format!(
        "G21\nG90\nG17\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\n\
         G0 Z0.200 F6000\n\
         G0 X93.000000 Y90.000000 F6000\n\
         G2 X87.000000 Y90.000000 I-3.000000 J0.000000 E{e3:.6} F2400\n\
         G2 X93.000000 Y90.000000 I3.000000 J0.000000 E{e3:.6} F2400\n\
         M104 S0\nM140 S0\n",
        e3 = half_circ_r3 * e_per_mm,
    );
    let res_bad = verify_fdm_v2(&g_bad, &bore_policy, None, &VerifyFdmV2Config::default()).unwrap();
    assert_eq!(res_bad.canonical.verdict, Verdict::Fail);
    assert_eq!(res_bad.canonical.checks[&FdmV2CheckId::BoreSdfIntrusion], Verdict::Fail);
}

// ---------------------------------------------------------------------------
// `nest.v1` Tests (`ADDITIVE`: NFP/BLF, 3D Gantry Clearance, Fleet Qualification)
// ---------------------------------------------------------------------------

#[test]
fn nest_v1_deterministic_nfp_blf_packs_mixed_convex_and_l_shapes_with_zero_overlaps() {
    let l_part = PolygonUm::l_shape(40_000, 40_000, 15_000, 15_000).unwrap();
    let pieces = decompose_convex(&l_part);
    assert_eq!(pieces.len(), 2, "L-shape must decompose cleanly into 2 convex rectangles");
    assert!(pieces.iter().all(PolygonUm::is_convex));
    assert!(point_strictly_in_polygon(PointUm::from_mm(5.0, 5.0).unwrap(), &l_part));
    assert!(!point_strictly_in_polygon(PointUm::from_mm(30.0, 30.0).unwrap(), &l_part));
    assert!(!point_strictly_in_polygon(PointUm::new(0, 0), &l_part));
    assert_eq!(BuildPlateUm::p1s().x_max_um, 256_000);

    let rect_a = PolygonUm::rect(0, 0, 30_000, 20_000).unwrap();
    let rect_b = PolygonUm::rect(0, 0, 20_000, 20_000).unwrap();

    let req = NestRequest {
        plate: BuildPlateUm::a1_mini(),
        part_spacing_um: 2_000,
        edge_margin_um: 5_000,
        allowed_rotations_deg: vec![0, 90, 180, 270],
        sequential_gantry: None,
        parts: vec![
            NestPartSpec {
                part_id: "l_bracket".to_owned(),
                footprint: l_part,
                height_um: 15_000,
                print_order: None,
                quantity: 3,
            },
            NestPartSpec {
                part_id: "block_30x20".to_owned(),
                footprint: rect_a,
                height_um: 10_000,
                print_order: None,
                quantity: 3,
            },
            NestPartSpec {
                part_id: "cube_20".to_owned(),
                footprint: rect_b,
                height_um: 20_000,
                print_order: None,
                quantity: 2,
            },
        ],
    };

    let res1 = nest_plate(&req).expect("BLF nest succeeds");
    let res2 = nest_plate(&req).expect("second BLF nest is deterministic");
    assert_eq!(res1.canonical_digest_sha256, res2.canonical_digest_sha256);
    assert_eq!(res1.placements.len(), 8);
    assert!(res1.unplaced.is_empty(), "all 8 parts must fit on 180x180 plate");
    assert!(res1.plate_utilization_ppm > 0);

    // Independently verify build-plate bounds + ZERO polygon overlaps across all pairs!
    for (i, p) in res1.placements.iter().enumerate() {
        let bb = p.placed_polygon.aabb();
        assert!(bb.min_x >= req.plate.x_min_um + req.edge_margin_um);
        assert!(bb.max_x <= req.plate.x_max_um - req.edge_margin_um);
        assert!(bb.min_y >= req.plate.y_min_um + req.edge_margin_um);
        assert!(bb.max_y <= req.plate.y_max_um - req.edge_margin_um);
        for (j, q) in res1.placements.iter().enumerate().skip(i + 1) {
            assert!(
                !polygons_overlap_strict(&p.placed_polygon, &q.placed_polygon),
                "placed parts {i} ({}) and {j} ({}) MUST NOT overlap",
                p.part_id,
                q.part_id
            );
        }
    }
}

#[test]
fn nest_v1_3d_sequential_gantry_checker_rejects_head_and_x_bar_collisions() {
    let gantry = GantryEnvelopeUm::standard_desktop();
    let part_sq = PolygonUm::rect(0, 0, 20_000, 20_000).unwrap();

    // 1. Extruder head collision: part 0 (height 25 mm > 10 mm cone clearance) at (10..30, 10..30)
    //    and part 1 printed second at (35..55, 10..30) — only 5 mm gap < 25 mm extruder shroud!
    let p0 = PlacedPart {
        part_id: "tall_first".to_owned(),
        instance_index: 0,
        print_order: 0,
        translation_um: PointUm::new(10_000, 10_000),
        rotation_deg: 0,
        height_um: 25_000,
        placed_polygon: part_sq.translate(PointUm::new(10_000, 10_000)),
    };
    let p1_close = PlacedPart {
        part_id: "second_too_close".to_owned(),
        instance_index: 0,
        print_order: 1,
        translation_um: PointUm::new(35_000, 10_000),
        rotation_deg: 0,
        height_um: 15_000,
        placed_polygon: part_sq.translate(PointUm::new(35_000, 10_000)),
    };
    let cols = check_sequential_gantry_clearance(&[p0.clone(), p1_close], &gantry).unwrap();
    assert!(
        cols.iter()
            .any(|c| c.kind == GantryCollisionKind::ExtruderHeadCollision),
        "must detect extruder head shroud collision: {cols:?}"
    );

    // 2. X-gantry rail bar collision: part 0 (height 50 mm > 35 mm gantry bar clearance)
    //    at (10..30, 10..30) and part 1 far in X at (140..160, 10..30) — head clears in X,
    //    but full-width X-gantry rail smashes right through part 0 along Y!
    let p0_very_tall = PlacedPart {
        height_um: 50_000,
        ..p0
    };
    let p1_same_y = PlacedPart {
        part_id: "second_same_y_band".to_owned(),
        instance_index: 0,
        print_order: 1,
        translation_um: PointUm::new(140_000, 10_000),
        rotation_deg: 0,
        height_um: 15_000,
        placed_polygon: part_sq.translate(PointUm::new(140_000, 10_000)),
    };
    let bar_cols = check_sequential_gantry_clearance(&[p0_very_tall, p1_same_y], &gantry).unwrap();
    assert!(
        bar_cols
            .iter()
            .any(|c| c.kind == GantryCollisionKind::XGantryBarCollision),
        "must detect full-width X-gantry rail bar collision: {bar_cols:?}"
    );

    // 3. Sequential placer on tight 60×60 plate with two 45 mm tall parts (both > gantry bar clearance)
    //    places the first and cleanly rejects the second with `GantryClearanceBlocked`!
    let tight_req = NestRequest {
        plate: BuildPlateUm {
            x_min_um: 0,
            x_max_um: 60_000,
            y_min_um: 0,
            y_max_um: 60_000,
            z_max_um: 100_000,
        },
        part_spacing_um: 2_000,
        edge_margin_um: 2_000,
        allowed_rotations_deg: vec![0],
        sequential_gantry: Some(gantry),
        parts: vec![NestPartSpec {
            part_id: "tall_pillar".to_owned(),
            footprint: PolygonUm::rect(0, 0, 20_000, 20_000).unwrap(),
            height_um: 45_000,
            print_order: None,
            quantity: 2,
        }],
    };
    let tight_res = nest_plate(&tight_req).unwrap();
    assert_eq!(tight_res.placements.len(), 1);
    assert_eq!(tight_res.unplaced.len(), 1);
    assert_eq!(tight_res.unplaced[0].reason, UnplacedReason::GantryClearanceBlocked);
    assert!(tight_res.gantry_collisions.is_empty());
}

#[test]
fn fleet_qualification_invalidation_blocks_promotion_without_mutating_immutable_slice_receipt() {
    let raw_receipt = br#"{"kind":"slice.v1","jobId":"job-123","state":"succeeded","gcodeSha256":"aaaa"}"#.to_vec();
    let receipt = SliceReceiptRef::new(
        raw_receipt.clone(),
        "a".repeat(64),
        "b".repeat(64),
        0.4,
        "PLA",
    )
    .unwrap();
    let original_receipt_sha = receipt.slice_receipt_sha256.clone();

    let qual = FleetQualificationRecord::issue(
        "qual-a1m-001",
        "BBL-A1M-SN0042",
        0.4,
        "PLA",
        "LOT-PLA-2026-12A",
        1_700_000_000,
        1_800_000_000,
    )
    .unwrap();
    let approved_lots = ["LOT-PLA-2026-12A", "LOT-PLA-2026-12B"];

    // 1. Valid qualification promotes cleanly.
    let ok = evaluate_fleet_promotion(&receipt, &qual, 1_750_000_000, &approved_lots);
    assert!(ok.promoted);
    assert!(ok.block_reasons.is_empty());
    assert!(ok.slice_receipt_intact);
    assert_eq!(ok.slice_receipt_sha256, original_receipt_sha);

    // 2. Nozzle swap (0.4 -> 0.6 mm) blocks promotion while leaving slice receipt 100% intact!
    let nozzle_swapped = qual.with_nozzle_swap(0.6).unwrap();
    assert_ne!(nozzle_swapped.qualification_digest_sha256, qual.qualification_digest_sha256);
    let d_nozzle = evaluate_fleet_promotion(&receipt, &nozzle_swapped, 1_750_000_000, &approved_lots);
    assert!(!d_nozzle.promoted);
    assert!(d_nozzle.block_reasons.contains(&PromotionBlockReason::NozzleDiameterMismatch));
    assert!(d_nozzle.slice_receipt_intact);
    assert_eq!(d_nozzle.slice_receipt_sha256, original_receipt_sha);
    assert_eq!(receipt.raw_receipt_bytes, raw_receipt);

    // 3. Material lot quarantine / unapproved lot blocks promotion, slice receipt untouched!
    let bad_lot = qual.with_material_lot("LOT-PLA-QUARANTINED-99").unwrap();
    let d_lot = evaluate_fleet_promotion(&receipt, &bad_lot, 1_750_000_000, &approved_lots);
    assert!(!d_lot.promoted);
    assert!(d_lot.block_reasons.contains(&PromotionBlockReason::MaterialLotNotQualified));
    assert!(d_lot.slice_receipt_intact);
    assert_eq!(d_lot.slice_receipt_sha256, original_receipt_sha);

    // 4. Explicit revocation & digest tampering both fail closed while slice receipt remains intact!
    let revoked = qual.revoke("nozzle_wear_limit_exceeded").unwrap();
    let d_rev = evaluate_fleet_promotion(&receipt, &revoked, 1_750_000_000, &approved_lots);
    assert!(!d_rev.promoted);
    assert!(d_rev.block_reasons.contains(&PromotionBlockReason::QualificationRevoked));
    assert!(d_rev.slice_receipt_intact);
    assert_eq!(d_rev.slice_receipt_sha256, original_receipt_sha);

    let mut tampered = qual.clone();
    tampered.material_lot_id = "LOT-SPOOFED".to_owned();
    let d_tamper = evaluate_fleet_promotion(&receipt, &tampered, 1_750_000_000, &approved_lots);
    assert!(!d_tamper.promoted);
    assert!(d_tamper.block_reasons.contains(&PromotionBlockReason::QualificationDigestMismatch));
    assert!(d_tamper.slice_receipt_intact);
    assert_eq!(d_tamper.slice_receipt_sha256, original_receipt_sha);
}
