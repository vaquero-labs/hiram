//! Wave 2B `FARM` + `PORTABLE` `CORE-MATH` integration test suite (`G1`, `G6`, `G8`).
//!
//! Covers:
//! - Deterministic Profile Compiler (`.opc` / JSON inheritance flattening, `resolvedProfileSha256`
//!   determinism, cyclic inheritance `profile_cycle`, missing parent `missing_parent_profile`,
//!   and locked-envelope drift rejection)
//! - Table-driven `PrinterProfileRegistry` (Bambu A1 mini 0.4 mm PLA + 2nd locked printer profile
//!   Bambu P1S / X1C 0.4 mm PLA independently selected and enforced in slicing & verification)
//! - Thread control & contention hygiene (`HIRAM_ORCA_TBB_THREADS`, slot-bounded default,
//!   real child `TBB_NUM_THREADS=<n>` + `OMP_NUM_THREADS=1` injection, and stage telemetry)
//! - Pure-Rust multi-body 3MF geometric hygiene gate (baseline, reinforced, box, real multi-body
//!   box+lid accepted; open boundary edge, non-manifold edge/vertex, inverted winding, mirror/singular
//!   transform, degenerate triangle, intra-body self-intersection, inter-body surface & nested solid
//!   collisions, and component cycles rejected fail-closed with typed diagnostics)
//! - `CORE-MATH` (`hiram-verify-math`) bit-exactness and performance sanity on `verify-fdm.v1`

use hiram_orca::{
    inspect,
    orca::{
        Config, Engine, ThreadPolicy, ThreadPolicySource, apply_child_thread_env,
        last_slice_telemetry, resolve_thread_policy,
    },
    profiles::{
        BAMBU_A1_MINI_ID, BAMBU_P1S_ID, PrinterProfileRegistry, ProfileKind, ProfileStore,
    },
    project::{
        self, BASELINE, HygieneIssueCode, REINFORCED, validate_multibody_3mf,
        validate_multibody_3mf_for_profile,
    },
    protocol::{Manifest, Project},
    sha256,
    verify::{self, CheckId, Verdict, VerifyPolicy},
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::f64::consts::PI;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const BOX_3MF: &[u8] = include_bytes!("../examples/source/box.3mf");
const LID_STL: &[u8] = include_bytes!("../examples/source/lid.stl");

// ---------- Minimal Pure-Rust Stored ZIP Builder for Test Fixtures ----------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hiram-orca-farm-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        out.extend(b"PK\x03\x04");
        out.extend(20u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend([0, 0, 33, 0]);
        out.extend(crc.to_le_bytes());
        out.extend(len.to_le_bytes());
        out.extend(len.to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(data);

        cd.extend(b"PK\x01\x02");
        cd.extend([20, 3]);
        cd.extend(20u16.to_le_bytes());
        cd.extend(0u16.to_le_bytes());
        cd.extend(0u16.to_le_bytes());
        cd.extend([0, 0, 33, 0]);
        cd.extend(crc.to_le_bytes());
        cd.extend(len.to_le_bytes());
        cd.extend(len.to_le_bytes());
        cd.extend((name.len() as u16).to_le_bytes());
        cd.extend([0; 6]);
        cd.extend(0u16.to_le_bytes());
        cd.extend((0o100644u32 << 16).to_le_bytes());
        cd.extend(offset.to_le_bytes());
        cd.extend(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend(&cd);
    out.extend(b"PK\x05\x06");
    out.extend([0; 4]);
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((cd.len() as u32).to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

fn cube_mesh(min: [f64; 3], max: [f64; 3]) -> (Vec<[f64; 3]>, Vec<[usize; 3]>) {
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
    // Strictly outward-wound closed box (signed volume = (x1-x0)*(y1-y0)*(z1-z0) > 0).
    let tris = vec![
        [3, 2, 1],
        [1, 0, 3],
        [4, 5, 6],
        [6, 7, 4],
        [0, 1, 5],
        [5, 4, 0],
        [1, 2, 6],
        [6, 5, 1],
        [2, 3, 7],
        [7, 6, 2],
        [3, 0, 4],
        [4, 7, 3],
    ];
    (verts, tris)
}

fn parse_binary_stl(bytes: &[u8]) -> (Vec<[f64; 3]>, Vec<[usize; 3]>) {
    let count = u32::from_le_bytes(bytes[80..84].try_into().unwrap()) as usize;
    let mut index_by_bits: HashMap<[u64; 3], usize> = HashMap::new();
    let mut verts = Vec::new();
    let mut tris = Vec::with_capacity(count);
    for rec in bytes[84..84 + count * 50].as_chunks::<50>().0 {
        let mut face = [0usize; 3];
        for (k, pt) in face.iter_mut().zip(rec[12..48].as_chunks::<12>().0) {
            let x = f64::from(f32::from_le_bytes(pt[0..4].try_into().unwrap()));
            let y = f64::from(f32::from_le_bytes(pt[4..8].try_into().unwrap()));
            let z = f64::from(f32::from_le_bytes(pt[8..12].try_into().unwrap()));
            let key = [
                if x == 0.0 { 0 } else { x.to_bits() },
                if y == 0.0 { 0 } else { y.to_bits() },
                if z == 0.0 { 0 } else { z.to_bits() },
            ];
            *k = *index_by_bits.entry(key).or_insert_with(|| {
                verts.push([x, y, z]);
                verts.len() - 1
            });
        }
        tris.push(face);
    }
    (verts, tris)
}

fn parse_box_3mf_mesh() -> (Vec<[f64; 3]>, Vec<[usize; 3]>) {
    let files = hiram_orca::archive::unpack(BOX_3MF, 1 << 20).unwrap();
    let xml = std::str::from_utf8(&files["3d/3dmodel.model"]).unwrap();
    let doc = roxmltree::Document::parse(xml).unwrap();
    let mut verts = Vec::new();
    let mut tris = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "vertex" => verts.push([
                node.attribute("x").unwrap().parse().unwrap(),
                node.attribute("y").unwrap().parse().unwrap(),
                node.attribute("z").unwrap().parse().unwrap(),
            ]),
            "triangle" => tris.push([
                node.attribute("v1").unwrap().parse().unwrap(),
                node.attribute("v2").unwrap().parse().unwrap(),
                node.attribute("v3").unwrap().parse().unwrap(),
            ]),
            _ => {}
        }
    }
    (verts, tris)
}

fn format_mesh_object_xml(id: &str, verts: &[[f64; 3]], tris: &[[usize; 3]]) -> String {
    let mut s = format!(r#"<object id="{id}" type="model"><mesh><vertices>"#);
    for [x, y, z] in verts {
        write!(s, r#"<vertex x="{x:.6}" y="{y:.6}" z="{z:.6}"/>"#).unwrap();
    }
    s.push_str("</vertices><triangles>");
    for [a, b, c] in tris {
        write!(s, r#"<triangle v1="{a}" v2="{b}" v3="{c}"/>"#).unwrap();
    }
    s.push_str("</triangles></mesh></object>");
    s
}

fn build_3mf_from_model_xml(model_xml: &str, model_settings: Option<&str>) -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>
</Relationships>"#;
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("3D/3dmodel.model", model_xml.as_bytes()),
    ];
    if let Some(ms) = model_settings {
        entries.push(("Metadata/model_settings.config", ms.as_bytes()));
    }
    build_stored_zip(&entries)
}

type BodySpec<'a> = (&'a str, &'a [[f64; 3]], &'a [[usize; 3]], Option<&'a str>);

fn build_multibody_3mf(bodies: &[BodySpec<'_>], model_settings: Option<&str>) -> Vec<u8> {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xml:lang="en-US" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources>"#,
    );
    for &(id, verts, tris, _) in bodies {
        xml.push_str(&format_mesh_object_xml(id, verts, tris));
    }
    xml.push_str("</resources><build>");
    for &(id, _, _, tf) in bodies {
        match tf {
            Some(t) => write!(xml, r#"<item objectid="{id}" transform="{t}" printable="1"/>"#).unwrap(),
            None => write!(xml, r#"<item objectid="{id}" printable="1"/>"#).unwrap(),
        }
    }
    xml.push_str("</build></model>");
    build_3mf_from_model_xml(&xml, model_settings)
}

fn nominal_e_per_mm() -> f64 {
    let bead_area = 0.42 * 0.20;
    let fil_area = PI * 0.875_f64.powi(2);
    bead_area / fil_area
}

fn synthetic_profile_gcode(
    x0: f64,
    y0: f64,
    side: f64,
    feed_mm_min: f64,
    nozzle_temp: u32,
    bed_temp: Option<u32>,
    retract_mm: f64,
) -> String {
    let seg_e = side * nominal_e_per_mm();
    let mut g = String::new();
    g.push_str("G21\nG17\nG90\nM83\n");
    if let Some(bt) = bed_temp {
        writeln!(g, "M140 S{bt}\nM190 S{bt}").unwrap();
    }
    writeln!(g, "M104 S{nozzle_temp}\nM109 S{nozzle_temp}").unwrap();
    g.push_str("G0 F6000\n");
    for layer in 1..=4 {
        let z = layer as f64 * 0.20;
        writeln!(g, "G0 X{x0:.3} Y{y0:.3} Z{z:.3} F6000").unwrap();
        writeln!(g, "G1 X{:.3} Y{y0:.3} E{seg_e:.5} F{feed_mm_min:.1}", x0 + side).unwrap();
        writeln!(g, "G1 X{:.3} Y{:.3} E{seg_e:.5}", x0 + side, y0 + side).unwrap();
        writeln!(g, "G1 X{x0:.3} Y{:.3} E{seg_e:.5}", y0 + side).unwrap();
        writeln!(g, "G1 X{x0:.3} Y{y0:.3} E{seg_e:.5}").unwrap();
        if retract_mm > 0.0 {
            writeln!(g, "G1 E-{retract_mm:.4} F2400").unwrap();
            writeln!(g, "G1 E{retract_mm:.4} F2400").unwrap();
        }
    }
    g.push_str("M104 S0\nM140 S0\nM84\n");
    g
}

fn synthetic_sliced_package_for_profile(
    profile: &hiram_orca::profiles::PrinterProfile,
    gcode: &[u8],
    items_xml: &str,
    model_settings_xml: &str,
    layers: u64,
) -> Vec<u8> {
    let stats = json!({
        "version": 1,
        "generator": "OrcaSlicer 2.5.3",
        "units": {"time": "s", "weight": "g"},
        "summary": {"layer_count": layers, "time": 512.25, "weight": 8.4}
    })
    .to_string()
    .into_bytes();
    let settings = json!({
        "inherits_group": [
            profile.process_preset,
            profile.filament_preset,
            profile.machine_preset
        ],
        "printer_settings_id": profile.worker_machine_id,
        "print_settings_id": profile.worker_process_id,
        "filament_settings_id": [profile.worker_filament_id],
        "printer_model": profile.printer_model,
        "gcode_flavor": profile.gcode_flavor,
        "post_process": [],
        "filament_type": [profile.filament_type],
        "sparse_infill_density": profile.sparse_infill_density,
        "nozzle_diameter": [profile.nozzle_diameter_str],
        "layer_height": profile.layer_height_str
    })
    .to_string()
    .into_bytes();
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>
</Relationships>"#;
    build_stored_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("3D/3dmodel.model", items_xml.as_bytes()),
        ("Metadata/plate_1.gcode", gcode),
        ("Metadata/plate_1.statistics.json", &stats),
        ("Metadata/project_settings.config", &settings),
        ("Metadata/model_settings.config", model_settings_xml.as_bytes()),
    ])
}

// =============================================================================
// 1. Profile Compiler: Inheritance Flattening, Determinism, Cycles, Missing Parents
// =============================================================================

#[test]
fn profile_compiler_flattens_opc_chains_deterministically_and_checks_locked_envelope() {
    let proc_root = r#"{
        "type": "process",
        "name": "fdm_process_common",
        "instantiation": "false",
        "layer_height": "0.24",
        "wall_loops": "2",
        "sparse_infill_density": "10%",
        "top_shell_layers": "4"
    }"#;
    let proc_mid = r#"{
        "type": "process",
        "name": "fdm_process_bbl_common",
        "inherits": "fdm_process_common",
        "instantiation": "false",
        "layer_height": "0.2",
        "wall_loops": "3"
    }"#;
    let proc_leaf = r#"{
        "type": "process",
        "name": "0.20mm Standard @BBL X1C",
        "inherits": "fdm_process_bbl_common",
        "instantiation": "true",
        "sparse_infill_density": "15%"
    }"#;
    let mach_root = r#"{
        "type": "machine",
        "name": "fdm_machine_common",
        "gcode_flavor": "marlin",
        "nozzle_diameter": ["0.4"]
    }"#;
    let mach_leaf = r#"{
        "type": "machine",
        "name": "Bambu Lab P1S 0.4 nozzle",
        "inherits": "fdm_machine_common",
        "printer_model": "Bambu Lab P1S",
        "printable_area": ["0x0", "256x0", "256x256", "0x256"]
    }"#;
    let fil_root = r#"{
        "type": "filament",
        "name": "fdm_filament_pla",
        "filament_type": ["PLA"],
        "filament_max_volumetric_speed": ["21"],
        "nozzle_temperature": ["215"]
    }"#;
    let fil_leaf = r#"{
        "type": "filament",
        "name": "Generic PLA @BBL X1C",
        "inherits": "fdm_filament_pla",
        "filament_id": "GFL99"
    }"#;
    let vendor_manifest = r#"{"name": "BBL", "version": "2.5.3.0", "process_list": []}"#;

    // Build `.opc` archive A in forward order.
    let opc_a = build_stored_zip(&[
        ("BBL.json", vendor_manifest.as_bytes()),
        ("process/fdm_process_common.json", proc_root.as_bytes()),
        ("process/fdm_process_bbl_common.json", proc_mid.as_bytes()),
        ("process/0.20mm_standard_x1c.json", proc_leaf.as_bytes()),
        ("machine/fdm_machine_common.json", mach_root.as_bytes()),
        ("machine/bambu_p1s.json", mach_leaf.as_bytes()),
        ("filament/fdm_filament_pla.json", fil_root.as_bytes()),
        ("filament/generic_pla_x1c.json", fil_leaf.as_bytes()),
        ("assets/bed.txt", b"ignored-non-json-asset"),
    ]);

    // Build `.opc` archive B in reversed member order with permuted JSON keys, whitespace, and `-0.0`!
    let proc_leaf_reordered = r#"{
        "sparse_infill_density": "15%",
        "instantiation": "true",
        "inherits": "fdm_process_bbl_common",
        "name": "0.20mm Standard @BBL X1C",
        "type": "process"
    }"#;
    let opc_b = build_stored_zip(&[
        ("filament/generic_pla_x1c.json", fil_leaf.as_bytes()),
        ("filament/fdm_filament_pla.json", fil_root.as_bytes()),
        ("machine/bambu_p1s.json", mach_leaf.as_bytes()),
        ("machine/fdm_machine_common.json", mach_root.as_bytes()),
        ("process/0.20mm_standard_x1c.json", proc_leaf_reordered.as_bytes()),
        ("process/fdm_process_bbl_common.json", proc_mid.as_bytes()),
        ("process/fdm_process_common.json", proc_root.as_bytes()),
    ]);

    let mut store_a = ProfileStore::new();
    assert_eq!(store_a.load_opc_bytes(&opc_a).unwrap(), 7);
    store_a.validate_graph().unwrap();

    let mut store_b = ProfileStore::new();
    assert_eq!(store_b.load_opc_bytes(&opc_b).unwrap(), 7);
    store_b.validate_graph().unwrap();

    let bundle_a = store_a
        .compile_bundle(
            "0.20mm Standard @BBL X1C",
            "Bambu Lab P1S 0.4 nozzle",
            "Generic PLA @BBL X1C",
        )
        .unwrap();
    let bundle_b = store_b
        .compile_bundle(
            "0.20mm Standard @BBL X1C",
            "Bambu Lab P1S 0.4 nozzle",
            "Generic PLA @BBL X1C",
        )
        .unwrap();

    // Exact inheritance flattening & override precedence.
    assert_eq!(
        bundle_a.process.inheritance_chain,
        vec![
            "fdm_process_common",
            "fdm_process_bbl_common",
            "0.20mm Standard @BBL X1C",
        ]
    );
    assert_eq!(bundle_a.process.effective_settings["layer_height"], json!("0.2"));
    assert_eq!(bundle_a.process.effective_settings["wall_loops"], json!("3"));
    assert_eq!(bundle_a.process.effective_settings["top_shell_layers"], json!("4"));
    assert_eq!(
        bundle_a.process.effective_settings["sparse_infill_density"],
        json!("15%")
    );
    assert!(!bundle_a.process.effective_settings.contains_key("inherits"));

    // Bit-identical `resolvedProfileSha256` across permuted archive order & JSON formatting!
    assert_eq!(
        bundle_a.process.resolved_profile_sha256,
        bundle_b.process.resolved_profile_sha256
    );
    assert_eq!(
        bundle_a.resolved_profile_sha256,
        bundle_b.resolved_profile_sha256
    );
    assert_eq!(
        bundle_a.to_canonical_json().unwrap(),
        bundle_b.to_canonical_json().unwrap()
    );

    // Locked P1S envelope accepts the compiled P1S bundle and rejects it under A1 mini!
    let reg = PrinterProfileRegistry::locked();
    let p1s = reg.get(BAMBU_P1S_ID).unwrap();
    let a1m = reg.get(BAMBU_A1_MINI_ID).unwrap();
    p1s.verify_compiled_bundle(&bundle_a).unwrap();
    assert_eq!(a1m.verify_compiled_bundle(&bundle_a), Err("profile_mismatch"));

    // Drifted `.opc` filament exceeding P1S volumetric flow ceiling (25 > 21 mm^3/s) fails closed!
    let mut drifted = bundle_a.clone();
    drifted.filament.effective_settings.insert(
        "filament_max_volumetric_speed".to_owned(),
        json!(["25"]),
    );
    assert_eq!(p1s.verify_compiled_bundle(&drifted), Err("profile_mismatch"));
}

#[test]
fn profile_compiler_rejects_cycles_missing_parents_and_conflicting_duplicates_fail_closed() {
    // 1. Self-cycle: A -> A
    let mut self_cycle = ProfileStore::new();
    self_cycle
        .add_json_str(
            None,
            r#"{"type":"process","name":"A","inherits":"A","layer_height":"0.2"}"#,
        )
        .unwrap();
    assert_eq!(self_cycle.compile(ProfileKind::Process, "A"), Err("profile_cycle"));
    assert_eq!(self_cycle.validate_graph(), Err("profile_cycle"));

    // 2. 2-cycle: A -> B -> A
    let mut two_cycle = ProfileStore::new();
    two_cycle
        .add_json_str(None, r#"{"type":"machine","name":"A","inherits":"B"}"#)
        .unwrap();
    two_cycle
        .add_json_str(None, r#"{"type":"machine","name":"B","inherits":"A"}"#)
        .unwrap();
    assert_eq!(two_cycle.compile(ProfileKind::Machine, "A"), Err("profile_cycle"));
    assert_eq!(two_cycle.validate_graph(), Err("profile_cycle"));

    // 3. 3-cycle: leaf -> C -> B -> A -> C
    let mut three_cycle = ProfileStore::new();
    for (name, parent) in [("leaf", "C"), ("C", "B"), ("B", "A"), ("A", "C")] {
        three_cycle
            .add_profile_object(
                None,
                json!({"type": "filament", "name": name, "inherits": parent}),
            )
            .unwrap();
    }
    assert_eq!(
        three_cycle.compile(ProfileKind::Filament, "leaf"),
        Err("profile_cycle")
    );
    assert_eq!(three_cycle.validate_graph(), Err("profile_cycle"));

    // 4. Missing parent: direct and transitive
    let mut missing = ProfileStore::new();
    missing
        .add_json_str(
            None,
            r#"{"type":"process","name":"child","inherits":"missing_parent"}"#,
        )
        .unwrap();
    assert_eq!(
        missing.compile(ProfileKind::Process, "child"),
        Err("missing_parent_profile")
    );
    assert_eq!(missing.validate_graph(), Err("missing_parent_profile"));

    let mut missing_grandparent = ProfileStore::new();
    missing_grandparent
        .add_json_str(None, r#"{"type":"process","name":"leaf","inherits":"mid"}"#)
        .unwrap();
    missing_grandparent
        .add_json_str(None, r#"{"type":"process","name":"mid","inherits":"ghost_root"}"#)
        .unwrap();
    assert_eq!(
        missing_grandparent.compile(ProfileKind::Process, "leaf"),
        Err("missing_parent_profile")
    );

    // 5. Conflicting duplicate profile definition fails closed
    let mut dup = ProfileStore::new();
    dup.add_json_str(None, r#"{"type":"process","name":"P","layer_height":"0.2"}"#)
        .unwrap();
    assert_eq!(
        dup.add_json_str(None, r#"{"type":"process","name":"P","layer_height":"0.12"}"#),
        Err("duplicate_profile")
    );
}

// =============================================================================
// 2. Table-Driven PrinterProfileRegistry (A1 mini + 2nd Locked Profile P1S/X1C)
// =============================================================================

#[test]
fn printer_profile_registry_independently_selects_and_validates_a1_mini_and_p1s() {
    let mut reg = PrinterProfileRegistry::locked();
    let list = reg.list();
    assert_eq!(list.len(), 2);

    let a1m = reg.get(BAMBU_A1_MINI_ID).unwrap().clone();
    let p1s = reg.get(BAMBU_P1S_ID).unwrap().clone();
    assert_eq!(reg.default_profile().id, BAMBU_A1_MINI_ID);
    assert_ne!(a1m.profile_sha256(), p1s.profile_sha256());
    assert_eq!(a1m.build_volume.x_max_mm, 180.0);
    assert_eq!(p1s.build_volume.x_max_mm, 256.0);
    assert_eq!(p1s.build_volume.y_max_mm, 256.0);
    assert_eq!(p1s.build_volume.z_max_mm, 256.0);
    assert_eq!(a1m.max_volumetric_flow_mm3_s, 18.0);
    assert_eq!(p1s.max_volumetric_flow_mm3_s, 21.0);
    assert_eq!(p1s.min_extrusion_temp_c, 190.0);
    assert_eq!(p1s.min_bed_temp_c, Some(45.0));

    // Unknown and duplicate IDs fail closed.
    assert_eq!(reg.get("unapproved-printer"), Err("unknown_printer_profile"));
    assert_eq!(reg.register(p1s.clone()), Err("duplicate_printer_profile"));

    // --- Slicing preset materialization & post-slice report inspection ---
    let temp = TempDir::new("profiles");
    let p1s_paths = inspect::profiles_for(&temp.0.join("p1s"), &p1s).unwrap();
    assert_eq!(p1s_paths.len(), 3);
    let proc_json: Value = serde_json::from_slice(&fs::read(&p1s_paths[0]).unwrap()).unwrap();
    let mach_json: Value = serde_json::from_slice(&fs::read(&p1s_paths[1]).unwrap()).unwrap();
    let fil_json: Value = serde_json::from_slice(&fs::read(&p1s_paths[2]).unwrap()).unwrap();
    assert_eq!(proc_json["inherits"], "0.20mm Standard @BBL X1C");
    assert_eq!(mach_json["inherits"], "Bambu Lab P1S 0.4 nozzle");
    assert_eq!(fil_json["inherits"], "Generic PLA @BBL X1C");

    // Multi-body box+lid package placed at X=210 mm on P1S (valid on 256 mm bed, outside A1 mini 180 mm!)
    let p1s_gcode = synthetic_profile_gcode(200.0, 200.0, 20.0, 14_000.0, 210, Some(60), 0.8);
    let multi_items_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources>
  <object id="1" type="model"><components><component objectid="10" transform="1 0 0 0 1 0 0 0 1 0 0 0"/></components></object>
  <object id="2" type="model"><components><component objectid="20" transform="1 0 0 0 1 0 0 0 1 0 0 0"/></components></object>
</resources>
<build>
  <item objectid="1" transform="1 0 0 0 1 0 0 0 1 80 80 0" printable="1"/>
  <item objectid="2" transform="1 0 0 0 1 0 0 0 1 210 210 0" printable="1"/>
</build>
</model>"#;
    let multi_model_settings = r#"<?xml version="1.0" encoding="UTF-8"?>
<config>
  <object id="1"><part id="10" subtype="normal_part"/></object>
  <object id="2"><part id="20" subtype="normal_part"/></object>
  <plate><model_instance/><model_instance/></plate>
</config>"#;
    let p1s_pkg = synthetic_sliced_package_for_profile(
        &p1s,
        p1s_gcode.as_bytes(),
        multi_items_xml,
        multi_model_settings,
        24,
    );
    let p1s_report_bytes =
        inspect::report_for_profile(&p1s_pkg, p1s_gcode.as_bytes(), BOX_3MF, 15, &p1s).unwrap();
    let p1s_report: Value = serde_json::from_slice(&p1s_report_bytes).unwrap();
    assert_eq!(p1s_report["printerProfileId"], BAMBU_P1S_ID);
    assert_eq!(p1s_report["printerProfileSha256"], p1s.profile_sha256());
    assert_eq!(p1s_report["validation"]["profilesMatch"], true);

    // Cross-profile validation fails closed: P1S package under A1 mini rejected!
    assert_eq!(
        inspect::report_for_profile(&p1s_pkg, p1s_gcode.as_bytes(), BOX_3MF, 15, &a1m),
        Err("placement_mismatch")
    );
    // Even if placed inside 180 mm, P1S project_settings.config under A1 mini fails `profile_mismatch`!
    let centered_xml = multi_items_xml.replace("210 210 0", "120 120 0");
    let p1s_centered_pkg = synthetic_sliced_package_for_profile(
        &p1s,
        p1s_gcode.as_bytes(),
        &centered_xml,
        multi_model_settings,
        24,
    );
    assert_eq!(
        inspect::report_for_profile(&p1s_centered_pkg, p1s_gcode.as_bytes(), BOX_3MF, 15, &a1m),
        Err("profile_mismatch")
    );

    // --- Independent Verification Policy Bounds (`verify-fdm.v1`) ---
    let a1m_policy = VerifyPolicy::for_profile_id(BAMBU_A1_MINI_ID).unwrap();
    let p1s_policy = VerifyPolicy::for_profile_id(BAMBU_P1S_ID).unwrap();
    assert_eq!(VerifyPolicy::for_profile_id("unknown"), Err("unknown_printer_profile"));

    // At X=200..220 mm, F=14000 mm/min => Q = (14000/60)*0.084 = 19.6 mm^3/s (between 18.0 and 21.0!),
    // nozzle=210 C, bed=60 C: PASSES P1S, FAILS A1 mini on BOTH BuildVolume AND VolumetricFlow!
    let r_p1s = verify::verify_gcode(&p1s_gcode, &p1s_policy, None);
    assert_eq!(r_p1s.verdict, Verdict::Pass, "{:#?}", r_p1s.findings);
    let r_a1m = verify::verify_gcode(&p1s_gcode, &a1m_policy, None);
    assert_eq!(r_a1m.verdict, Verdict::Fail);
    assert_eq!(r_a1m.checks[&CheckId::BuildVolume], Verdict::Fail);
    assert_eq!(r_a1m.checks[&CheckId::VolumetricFlow], Verdict::Fail);

    // Cold-for-P1S (180 C nozzle, no bed wait): PASSES A1 mini, FAILS P1S on ThermalSequence!
    let low_temp_gcode = synthetic_profile_gcode(60.0, 60.0, 20.0, 3600.0, 180, None, 0.8);
    assert_eq!(verify::verify_gcode(&low_temp_gcode, &a1m_policy, None).verdict, Verdict::Pass);
    let r_cold_p1s = verify::verify_gcode(&low_temp_gcode, &p1s_policy, None);
    assert_eq!(r_cold_p1s.verdict, Verdict::Fail);
    assert_eq!(r_cold_p1s.checks[&CheckId::ThermalSequence], Verdict::Fail);

    // Exceeding P1S bounds (X=260 mm, Q=23.5 mm^3/s, retraction 7.0 > 6.0 mm): FAILS P1S!
    let oob_p1s = synthetic_profile_gcode(245.0, 60.0, 20.0, 16_800.0, 210, Some(60), 7.0);
    let r_oob = verify::verify_gcode(&oob_p1s, &p1s_policy, None);
    assert_eq!(r_oob.verdict, Verdict::Fail);
    assert_eq!(r_oob.checks[&CheckId::BuildVolume], Verdict::Fail);
    assert_eq!(r_oob.checks[&CheckId::VolumetricFlow], Verdict::Fail);
    assert_eq!(r_oob.checks[&CheckId::RetractionReset], Verdict::Fail);
}

// =============================================================================
// 3. Thread Control (`TBB_NUM_THREADS` / `OMP_NUM_THREADS=1`) & Telemetry
// =============================================================================

#[test]
fn thread_policy_bounds_by_slot_count_and_honors_env_and_config_overrides() {
    // 12-core host across 1..=4 slots: bounded safely without cross-slot oversubscription.
    for (workers, expected_tbb) in [(1, 4), (2, 4), (3, 4), (4, 3)] {
        let cfg = Config {
            workers,
            ..Config::default()
        };
        let p = resolve_thread_policy(&cfg, None, 12).unwrap();
        assert_eq!(p.tbb_num_threads, expected_tbb);
        assert_eq!(p.omp_num_threads, 1);
        assert_eq!(p.source, ThreadPolicySource::SlotBoundedDefault);
        assert!(p.tbb_num_threads * workers <= 12);
    }
    // 8-core host with 4 slots -> 2 TBB threads per slot; 2-core host with 4 slots -> 1.
    let cfg4 = Config {
        workers: 4,
        ..Config::default()
    };
    assert_eq!(resolve_thread_policy(&cfg4, None, 8).unwrap().tbb_num_threads, 2);
    assert_eq!(resolve_thread_policy(&cfg4, None, 2).unwrap().tbb_num_threads, 1);

    // Config override beats slot-bounded default.
    let cfg_explicit = Config {
        workers: 4,
        tbb_num_threads: Some(2),
        ..Config::default()
    };
    let p_cfg = resolve_thread_policy(&cfg_explicit, None, 12).unwrap();
    assert_eq!(p_cfg.tbb_num_threads, 2);
    assert_eq!(p_cfg.omp_num_threads, 1);
    assert_eq!(p_cfg.source, ThreadPolicySource::Config);

    // Env override (`HIRAM_ORCA_TBB_THREADS`) beats config override, including `=1`.
    let p_env1 = resolve_thread_policy(&cfg_explicit, Some("1"), 12).unwrap();
    assert_eq!(p_env1.tbb_num_threads, 1);
    assert_eq!(p_env1.omp_num_threads, 1);
    assert_eq!(p_env1.source, ThreadPolicySource::Env);

    // Invalid overrides rejected fail-closed.
    for bad in ["0", "-2", "abc", "", "17", "999"] {
        assert_eq!(resolve_thread_policy(&cfg_explicit, Some(bad), 12), Err("bad_config"));
    }

    // Config::read validates `tbbNumThreads` and `printerProfile` fail-closed.
    let temp = TempDir::new("cfg");
    fs::create_dir_all(temp.0.join("config")).unwrap();
    fs::write(
        temp.0.join("config/worker.json"),
        json!({"workers": 2, "tbbNumThreads": 1, "printerProfile": BAMBU_P1S_ID}).to_string(),
    )
    .unwrap();
    let parsed = Config::read(&temp.0).unwrap();
    assert_eq!(parsed.tbb_num_threads, Some(1));
    assert_eq!(parsed.printer_profile.as_deref(), Some(BAMBU_P1S_ID));

    fs::write(
        temp.0.join("config/worker.json"),
        json!({"tbbNumThreads": 0}).to_string(),
    )
    .unwrap();
    assert_eq!(Config::read(&temp.0).err(), Some("bad_config"));

    fs::write(
        temp.0.join("config/worker.json"),
        json!({"printerProfile": "bogus-printer"}).to_string(),
    )
    .unwrap();
    assert_eq!(Config::read(&temp.0).err(), Some("bad_config"));
}

#[test]
fn orca_child_spawn_injects_tbb_and_omp_env_and_records_stage_telemetry() {
    // 1. Direct `apply_child_thread_env` verification via real spawned `/bin/sh` child.
    let policy = ThreadPolicy {
        tbb_num_threads: 3,
        omp_num_threads: 1,
        source: ThreadPolicySource::Env,
        available_parallelism: 12,
        worker_slots: 2,
    };
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-c", "printf '%s|%s|%s' \"$TBB_NUM_THREADS\" \"$OMP_NUM_THREADS\" \"$TZ\""]);
    apply_child_thread_env(&mut cmd, policy);
    let out = cmd.output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "3|1|UTC");

    // 2. Full `Engine::slice_with_profile` test with mock executable launcher capturing child env
    //    and emitting a real valid P1S `.gcode.3mf` + `plate_1.gcode`!
    let temp = TempDir::new("engine-env");
    let home = temp.0.join("orca");
    let pack = home.join("orca-2.5.3");
    let bin_dir = home.join("bin");
    fs::create_dir_all(&pack).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(home.join("config")).unwrap();

    let reg = PrinterProfileRegistry::locked();
    let p1s = reg.get(BAMBU_P1S_ID).unwrap();
    let gcode = synthetic_profile_gcode(120.0, 120.0, 20.0, 6000.0, 210, Some(60), 0.8);
    let model_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources><object id="3" type="model"><components><component objectid="1" transform="1 0 0 0 1 0 0 0 1 0 0 0"/></components></object></resources>
<build><item objectid="3" transform="1 0 0 0 1 0 0 0 1 128 128 3" printable="1"/></build>
</model>"#;
    let model_settings = r#"<?xml version="1.0" encoding="UTF-8"?>
<config><object id="3"><part id="1" subtype="normal_part"/></object><plate><model_instance/></plate></config>"#;
    let pkg = synthetic_sliced_package_for_profile(
        p1s,
        gcode.as_bytes(),
        model_xml,
        model_settings,
        30,
    );
    let fixture_pkg_path = temp.0.join("fixture.gcode.3mf");
    let fixture_gcode_path = temp.0.join("fixture.gcode");
    let env_capture_path = temp.0.join("captured_env.txt");
    fs::write(&fixture_pkg_path, &pkg).unwrap();
    fs::write(&fixture_gcode_path, gcode.as_bytes()).unwrap();

    let launcher_src = temp.0.join("mock-orca.c");
    let launcher = temp.0.join("mock-orca");
    let c_source = format!(
        r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int copy_file(const char *src, const char *dst) {{
    FILE *in = fopen(src, "rb");
    if (!in) return 1;
    FILE *out = fopen(dst, "wb");
    if (!out) {{ fclose(in); return 2; }}
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {{
        if (fwrite(buf, 1, n, out) != n) {{ fclose(in); fclose(out); return 3; }}
    }}
    fclose(in);
    fclose(out);
    return 0;
}}

int main(int argc, char **argv) {{
    const char *outdir = NULL;
    for (int i = 1; i + 1 < argc; i++) {{
        if (strcmp(argv[i], "--outputdir") == 0) outdir = argv[i + 1];
    }}
    if (!outdir) return 10;
    FILE *envf = fopen("{env_cap}", "wb");
    if (!envf) return 11;
    const char *tbb = getenv("TBB_NUM_THREADS");
    const char *omp = getenv("OMP_NUM_THREADS");
    const char *tz = getenv("TZ");
    fprintf(envf, "TBB=%s\nOMP=%s\nTZ=%s\n", tbb ? tbb : "", omp ? omp : "", tz ? tz : "");
    fclose(envf);
    char pkg_dst[4096], gcode_dst[4096];
    snprintf(pkg_dst, sizeof(pkg_dst), "%s/candidate.gcode.3mf", outdir);
    snprintf(gcode_dst, sizeof(gcode_dst), "%s/plate_1.gcode", outdir);
    if (copy_file("{pkg_src}", pkg_dst) != 0) return 12;
    if (copy_file("{gcode_src}", gcode_dst) != 0) return 13;
    return 0;
}}
"#,
        env_cap = env_capture_path.display(),
        pkg_src = fixture_pkg_path.display(),
        gcode_src = fixture_gcode_path.display(),
    );
    fs::write(&launcher_src, &c_source).unwrap();
    let cc = Command::new("cc")
        .args(["-O2", "-o"])
        .arg(&launcher)
        .arg(&launcher_src)
        .output()
        .expect("system C compiler `cc` required for signed mock launcher test");
    assert!(
        cc.status.success(),
        "failed to compile mock-orca launcher: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    let launcher_bytes = fs::read(&launcher).unwrap();
    symlink(&launcher, bin_dir.join("orcaslicer")).unwrap();

    let profiles_meta = ["BBL.opc", "OrcaFilamentLibrary.opc", "Custom.opc"].map(|name| {
        fs::write(pack.join(name), name).unwrap();
        json!({"path": name, "sha256": sha256(name.as_bytes())})
    });
    fs::write(pack.join("profiles.json"), json!(profiles_meta).to_string()).unwrap();
    fs::write(
        pack.join("orca.json"),
        json!({
            "version": "2.5.3",
            "external": true,
            "launcher": launcher,
            "launcherSha256": sha256(&launcher_bytes),
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        home.join("config/worker.json"),
        json!({"workers": 2, "tbbNumThreads": 1, "printerProfile": BAMBU_P1S_ID}).to_string(),
    )
    .unwrap();

    let engine = Engine::load(&home).unwrap();
    let cfg = Config::read(&home).unwrap();
    let doc = engine.doctor_json(&cfg);
    assert_eq!(doc["printerProfile"]["id"], BAMBU_P1S_ID);
    assert_eq!(doc["ompNumThreads"], 1);
    assert_eq!(doc["supportedPrinterProfiles"].as_array().unwrap().len(), 2);

    let manifest = Manifest {
        kind: "slice.v1".to_owned(),
        worker_sha256: engine.pins.worker_sha256.clone(),
        pack_sha256: engine.pins.pack_sha256.clone(),
        profiles_sha256: engine.pins.profiles_sha256.clone(),
        plan_sha256: sha256(BASELINE),
        project: Project {
            sha256: sha256(BASELINE),
            bytes: BASELINE.len(),
        },
        plate: 1,
    };

    // 2a. Production `Engine::slice` reads `worker.json` (`tbbNumThreads=1`, `printerProfile=p1s`)!
    let outputs = engine
        .slice(BASELINE, &manifest, 30, &AtomicBool::new(false), None)
        .unwrap();
    let report: Value = serde_json::from_slice(&outputs.report).unwrap();
    assert_eq!(report["printerProfileId"], BAMBU_P1S_ID);
    assert_eq!(report["gcodeSha256"], sha256(gcode.as_bytes()));

    let captured = fs::read_to_string(&env_capture_path).unwrap();
    assert_eq!(captured, "TBB=1\nOMP=1\nTZ=UTC\n");

    let telemetry = last_slice_telemetry().expect("slice telemetry recorded");
    assert_eq!(telemetry.outcome, "ok");
    assert_eq!(telemetry.printer_profile_id, BAMBU_P1S_ID);
    assert_eq!(telemetry.tbb_num_threads, 1);
    assert_eq!(telemetry.omp_num_threads, 1);
    assert_eq!(telemetry.thread_policy_source, ThreadPolicySource::Config);
    assert_eq!(telemetry.exit_code, Some(0));
    assert_eq!(telemetry.signal, None);
    assert!(telemetry.scratch_cleaned);
    assert!(telemetry.stages.total_ms >= telemetry.stages.engine_exec_ms);

    // 2b. Explicit override `tbb_num_threads = 3` propagates `TBB_NUM_THREADS=3` & `OMP_NUM_THREADS=1`.
    let tpol3 = ThreadPolicy {
        tbb_num_threads: 3,
        omp_num_threads: 1,
        source: ThreadPolicySource::Env,
        available_parallelism: 12,
        worker_slots: 2,
    };
    engine
        .slice_with_profile(
            BASELINE,
            &manifest,
            p1s,
            tpol3,
            30,
            &AtomicBool::new(false),
            None,
        )
        .unwrap();
    assert_eq!(
        fs::read_to_string(&env_capture_path).unwrap(),
        "TBB=3\nOMP=1\nTZ=UTC\n"
    );
    let tel3 = last_slice_telemetry().unwrap();
    assert_eq!(tel3.tbb_num_threads, 3);
    assert_eq!(tel3.omp_num_threads, 1);
    assert_eq!(tel3.thread_policy_source, ThreadPolicySource::Env);

    // 2c. Live `HIRAM_ORCA_TBB_THREADS=2` env var beats `worker.json` (`tbbNumThreads=1`) via CLI `doctor`.
    let doc_env = Command::new(env!("CARGO_BIN_EXE_hiram-orca"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HIRAM_HOME", &temp.0)
        .env("HIRAM_ORCA_TBB_THREADS", "2")
        .arg("doctor")
        .output()
        .unwrap();
    assert!(
        doc_env.status.success(),
        "hiram-orca doctor failed: {}",
        String::from_utf8_lossy(&doc_env.stdout)
    );
    let doc_env_json: Value = serde_json::from_slice(&doc_env.stdout).unwrap();
    assert_eq!(doc_env_json["tbbNumThreads"], 2);
    assert_eq!(doc_env_json["ompNumThreads"], 1);
    assert_eq!(doc_env_json["threadPolicy"]["source"], "env");
    assert_eq!(doc_env_json["printerProfile"]["id"], BAMBU_P1S_ID);
}

// =============================================================================
// 4. Pure-Rust Multi-Body 3MF Geometric Hygiene Gate
// =============================================================================

#[test]
fn multibody_3mf_hygiene_accepts_baseline_reinforced_box_and_real_box_plus_lid() {
    // 1. Frozen `BASELINE` fixture (annulus, 512 tris)
    let r_base = validate_multibody_3mf(BASELINE).unwrap();
    assert!(r_base.valid);
    assert_eq!(r_base.bodies.len(), 1);
    assert_eq!(r_base.total_triangles, 512);
    assert_eq!(r_base.total_components, 1);
    assert!((r_base.bodies[0].signed_volume_mm3 - 3387.472).abs() < 1.0);

    // 2. Frozen `REINFORCED` fixture (annulus normal_part + overlapping modifier_part)
    let r_reinf = validate_multibody_3mf(REINFORCED).unwrap();
    assert!(r_reinf.valid);
    assert_eq!(r_reinf.bodies.len(), 2);
    assert_eq!(r_reinf.bodies.iter().filter(|b| b.is_modifier).count(), 1);
    assert_eq!(r_reinf.total_triangles, 524);

    // 3. Pure 3MF Core `examples/source/box.3mf` (no PNG thumbnails, no model_settings.config)
    let r_box = validate_multibody_3mf(BOX_3MF).unwrap();
    assert!(r_box.valid);
    assert_eq!(r_box.bodies.len(), 1);
    assert!((r_box.bodies[0].signed_volume_mm3 - 6000.0).abs() < 1e-6);

    // 4. Real multi-body `box + lid` 3MF assembled from `box.3mf` + `lid.stl` (1766 tris,
    //    side-by-side cleanly on the build plate, ZERO 4-PNG thumbnails).
    let (box_v, box_t) = parse_box_3mf_mesh();
    let (lid_v, lid_t) = parse_binary_stl(LID_STL);
    // box is [0..10, 0..20, 0..30]; lid is [-33.77..33.77, -20.77..45.60, 0..25]
    // Place box at +(20, 40, 0) -> X in [20..30] and lid at +(100, 60, 0) -> X in [66.23..133.77].
    let box_lid = build_multibody_3mf(
        &[
            ("1", &box_v, &box_t, Some("1 0 0 0 1 0 0 0 1 20 40 0")),
            ("2", &lid_v, &lid_t, Some("1 0 0 0 1 0 0 0 1 100 60 0")),
        ],
        None,
    );
    let reg = PrinterProfileRegistry::locked();
    let a1m = reg.get(BAMBU_A1_MINI_ID).unwrap();
    let p1s = reg.get(BAMBU_P1S_ID).unwrap();

    let r_bl = validate_multibody_3mf_for_profile(&box_lid, a1m).unwrap();
    assert!(r_bl.valid);
    assert_eq!(r_bl.bodies.len(), 2);
    assert_eq!(r_bl.total_triangles, box_t.len() + lid_t.len());
    assert_eq!(r_bl.total_components, 2);

    // Move lid to X=190 (so X in [156.23..223.77]): PASSES P1S (256 mm), FAILS A1 mini (180 mm)!
    let wide_box_lid = build_multibody_3mf(
        &[
            ("1", &box_v, &box_t, Some("1 0 0 0 1 0 0 0 1 20 40 0")),
            ("2", &lid_v, &lid_t, Some("1 0 0 0 1 0 0 0 1 190 60 0")),
        ],
        None,
    );
    assert!(validate_multibody_3mf_for_profile(&wide_box_lid, p1s).is_ok());
    let oob_err = validate_multibody_3mf_for_profile(&wide_box_lid, a1m).unwrap_err();
    assert!(
        oob_err
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::OutOfBuildVolume),
        "{:#?}",
        oob_err.diagnostics
    );
}

#[test]
fn multibody_3mf_hygiene_rejects_malformed_meshes_fail_closed_with_typed_diagnostics() {
    let (box_v, box_t) = cube_mesh([0.0, 0.0, 0.0], [20.0, 20.0, 20.0]);
    let (lid_v, lid_t) = cube_mesh([40.0, 0.0, 0.0], [60.0, 20.0, 5.0]);

    // 1. Open boundary edge (1 triangle missing -> non-watertight!)
    let open_t = &box_t[..box_t.len() - 1];
    let open_3mf = build_multibody_3mf(&[("1", &box_v, open_t, None), ("2", &lid_v, &lid_t, None)], None);
    let err_open = validate_multibody_3mf(&open_3mf).unwrap_err();
    assert!(!err_open.valid);
    assert!(
        err_open
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::OpenBoundaryEdge && d.body_id.as_deref() == Some("1")),
        "{:#?}",
        err_open.diagnostics
    );

    // 2. Non-manifold edge (3rd triangle attached to an already-paired directed edge)
    let mut nm_v = box_v.clone();
    nm_v.push([10.0, -10.0, 10.0]);
    let mut nm_t = box_t.clone();
    nm_t.push([0, 1, 8]); // Duplicates directed edge (0 -> 1) already owned by [0, 1, 5]
    let nm_3mf = build_multibody_3mf(&[("1", &nm_v, &nm_t, None)], None);
    let err_nm = validate_multibody_3mf(&nm_3mf).unwrap_err();
    assert!(
        err_nm
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::NonManifoldEdge),
        "{:#?}",
        err_nm.diagnostics
    );

    // 3. Inverted triangle winding on 2nd body (reversed triangle indices -> negative signed volume)
    let inverted_lid_t: Vec<[usize; 3]> = lid_t.iter().map(|&[a, b, c]| [a, c, b]).collect();
    let inv_3mf = build_multibody_3mf(
        &[("1", &box_v, &box_t, None), ("2", &lid_v, &inverted_lid_t, None)],
        None,
    );
    let err_inv = validate_multibody_3mf(&inv_3mf).unwrap_err();
    assert!(
        err_inv
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::InvertedWinding && d.body_id.as_deref() == Some("2")),
        "{:#?}",
        err_inv.diagnostics
    );

    // 3b. Negative-determinant mirror transform turns outward cube inside-out -> InvertedWinding!
    let mirrored_3mf = build_multibody_3mf(
        &[("1", &box_v, &box_t, Some("-1 0 0 0 1 0 0 0 1 50 0 0"))],
        None,
    );
    let err_mirror = validate_multibody_3mf(&mirrored_3mf).unwrap_err();
    assert!(
        err_mirror
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::InvertedWinding),
        "{:#?}",
        err_mirror.diagnostics
    );

    // 3c. Singular collapsed transform (det == 0) -> SingularTransform!
    let singular_3mf = build_multibody_3mf(
        &[("1", &box_v, &box_t, Some("1 0 0 0 1 0 0 0 0 0 0 0"))],
        None,
    );
    let err_sing = validate_multibody_3mf(&singular_3mf).unwrap_err();
    assert!(
        err_sing
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::SingularTransform),
        "{:#?}",
        err_sing.diagnostics
    );

    // 4. Degenerate zero-area collinear triangle
    let mut deg_v = box_v.clone();
    deg_v.push([5.0, 0.0, 0.0]); // Collinear with v0=(0,0,0) and v1=(20,0,0)
    let mut deg_t = box_t.clone();
    deg_t.push([0, 1, 8]);
    let deg_3mf = build_multibody_3mf(&[("1", &deg_v, &deg_t, None)], None);
    let err_deg = validate_multibody_3mf(&deg_3mf).unwrap_err();
    assert!(
        err_deg
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::DegenerateTriangle),
        "{:#?}",
        err_deg.diagnostics
    );

    // 5. Intra-body BVH self-intersection (closed twisted/crossed cube whose opposite faces intersect)
    let mut self_v = box_v.clone();
    // Push top-face corner v6=(20,20,20) all the way through the bottom face to (10,10,-10)!
    self_v[6] = [10.0, 10.0, -10.0];
    let self_3mf = build_multibody_3mf(&[("1", &self_v, &box_t, None)], None);
    let err_self = validate_multibody_3mf(&self_3mf).unwrap_err();
    assert!(
        err_self
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::SelfIntersection),
        "{:#?}",
        err_self.diagnostics
    );

    // 6. Inter-body surface intersection: box & lid shifted to collide!
    let (overlap_lid_v, overlap_lid_t) = cube_mesh([10.0, 5.0, 5.0], [35.0, 25.0, 15.0]);
    let collide_3mf = build_multibody_3mf(
        &[
            ("1", &box_v, &box_t, None),
            ("2", &overlap_lid_v, &overlap_lid_t, None),
        ],
        None,
    );
    let err_collide = validate_multibody_3mf(&collide_3mf).unwrap_err();
    assert!(
        err_collide
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::IntersectingBodies),
        "{:#?}",
        err_collide.diagnostics
    );

    // 6b. Inter-body strict containment: small normal_part cube nested strictly inside box!
    let (inner_v, inner_t) = cube_mesh([5.0, 5.0, 5.0], [15.0, 15.0, 15.0]);
    let nested_3mf = build_multibody_3mf(
        &[("1", &box_v, &box_t, None), ("2", &inner_v, &inner_t, None)],
        None,
    );
    let err_nested = validate_multibody_3mf(&nested_3mf).unwrap_err();
    assert!(
        err_nested
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::IntersectingBodies),
        "{:#?}",
        err_nested.diagnostics
    );

    // 7. Non-manifold pinched vertex (two cubes sharing one corner vertex index)
    let (c1_v, c1_t) = cube_mesh([0.0, 0.0, 0.0], [10.0, 10.0, 10.0]);
    let (c2_v, c2_t) = cube_mesh([10.0, 10.0, 10.0], [20.0, 20.0, 20.0]);
    // Weld c2's vertex 0 ([10,10,10]) onto c1's vertex 6 ([10,10,10]).
    let mut pinch_v = c1_v;
    pinch_v.extend_from_slice(&c2_v[1..]);
    let mut pinch_t = c1_t;
    for [a, b, c] in c2_t {
        let map = |idx: usize| if idx == 0 { 6 } else { idx + 7 };
        pinch_t.push([map(a), map(b), map(c)]);
    }
    let pinch_3mf = build_multibody_3mf(&[("1", &pinch_v, &pinch_t, None)], None);
    let err_pinch = validate_multibody_3mf(&pinch_3mf).unwrap_err();
    assert!(
        err_pinch
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::NonManifoldVertex),
        "{:#?}",
        err_pinch.diagnostics
    );

    // 8. Cyclic <component> graph rejected fail-closed!
    let cyclic_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources>
  <object id="10" type="model"><components><component objectid="11"/></components></object>
  <object id="11" type="model"><components><component objectid="10"/></components></object>
</resources>
<build><item objectid="10" printable="1"/></build>
</model>"#;
    let cyclic_3mf = build_3mf_from_model_xml(cyclic_xml, None);
    let err_cyc = validate_multibody_3mf(&cyclic_3mf).unwrap_err();
    assert!(
        err_cyc
            .diagnostics
            .iter()
            .any(|d| d.code == HygieneIssueCode::CyclicComponentGraph),
        "{:#?}",
        err_cyc.diagnostics
    );

    // 9. Existing `slice.v1` `validate_custom_project` accepts clean BASELINE and rejects
    //    an inverted-winding mutation of BASELINE fail-closed!
    assert!(project::validate_custom_project(BASELINE).is_ok());
    let base_files = hiram_orca::archive::original_names(BASELINE, 4 << 20).unwrap();
    let orig_model = std::str::from_utf8(&base_files["3D/3dmodel.model"]).unwrap();
    // Swap v2 and v3 attributes on every triangle to invert winding while keeping template intact.
    let mut inverted_model = String::with_capacity(orig_model.len());
    for part in orig_model.split("<triangle ") {
        if !inverted_model.is_empty() {
            inverted_model.push_str("<triangle ");
            let Some((attrs, rest)) = part.split_once("/>") else {
                inverted_model.push_str(part);
                continue;
            };
            let flipped = attrs
                .replace("v2=", "__TMP_V__=")
                .replace("v3=", "v2=")
                .replace("__TMP_V__=", "v3=");
            inverted_model.push_str(&flipped);
            inverted_model.push_str("/>");
            inverted_model.push_str(rest);
        } else {
            inverted_model.push_str(part);
        }
    }
    let inv_entries: Vec<(&str, &[u8])> = base_files
        .iter()
        .map(|(k, v)| {
            if k == "3D/3dmodel.model" {
                (k.as_str(), inverted_model.as_bytes())
            } else {
                (k.as_str(), v.as_slice())
            }
        })
        .collect();
    let inv_baseline = build_stored_zip(&inv_entries);
    assert_eq!(project::validate_custom_project(&inv_baseline), Err("bad_project"));
}

// =============================================================================
// 5. PORTABLE CORE-MATH Swap Sanity & Determinism on `verify-fdm.v1`
// =============================================================================

#[test]
fn verify_fdm_uses_core_math_with_fp_contract_off_and_bit_exact_arc_determinism() {
    assert!(
        hiram_verify_math::FP_FLAGS.contains("-ffp-contract=off"),
        "expected -ffp-contract=off in verify-math FP_FLAGS, got: {}",
        hiram_verify_math::FP_FLAGS
    );
    let policy = VerifyPolicy::a1_mini_pla_annulus_fixture();
    let e_mm = nominal_e_per_mm();
    let arc_e = (PI * 12.0) * e_mm;
    let gcode = format!(
        "G21\nG17\nG90\nM83\nM109 S210\n\
G0 X78.000 Y90.000 Z0.200 F6000\n\
G2 X102.000 Y90.000 I12.000 J0.000 E{arc_e:.6} F3000\n\
G2 X78.000 Y90.000 I-12.000 J0.000 E{arc_e:.6}\n\
G0 X78.000 Y90.000 Z0.400 F6000\n\
G3 X102.000 Y90.000 I12.000 J0.000 E{arc_e:.6} F3000\n\
G3 X78.000 Y90.000 I-12.000 J0.000 E{arc_e:.6}\n\
M104 S0\nM84\n"
    );
    let r1 = verify::verify_gcode(&gcode, &policy, None);
    let r2 = verify::verify_gcode(&gcode, &policy, None);
    assert_eq!(r1.verdict, Verdict::Pass, "{:#?}", r1.findings);
    assert_eq!(r1.summary.arc_segments, 4);
    assert_eq!(
        r1.to_canonical_json().unwrap(),
        r2.to_canonical_json().unwrap()
    );
}
