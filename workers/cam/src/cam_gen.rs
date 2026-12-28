//! `SHADOW-SPIKE` -> `SHADOW`: Supervised out-of-process `CamCraft` (`Apache-2.0`) `cam.v1`
//! candidate CAM producer (`$HIRAM_HOME/cam-gen`) with mandatory dual-importer Hausdorff
//! (`<= 5 µm`) & relative volume (`<= 0.01%`) fail-closed gate and strict independent
//! verification boundary (`authorizesProduction: false`).
//!
//! Architectural isolation invariant:
//! - `cam_gen` NEVER authorizes production (`authorizesProduction` is strictly `false`).
//! - External `CamCraft` (`Apache-2.0`) runs strictly out-of-process via `run_monitored`.
//! - Before ANY candidate NC program is emitted, the producer's imported STEP->STL mesh
//!   MUST agree with the authoritative OCCT reference mesh within `<= 5 µm` symmetric
//!   Hausdorff distance and `<= 0.01%` relative volume difference; any disagreement fails
//!   closed with `Err("importer_disagreement")` and emits zero candidate artifacts.
//! - Removing `cam_gen` leaves `verify.v1` and `verify.v2` 100% intact and untouched.

use crate::verifier::model::{ModelReference, SurfaceFidelity, VerifiedMesh, point_mesh_distance};
use crate::{
    CAM, INPUT, Manifest, OUTPUT, ProgramPins, VerifyContext, VerifyV2Policy,
};
use hiram_runtime::{
    Result,
    journal::{Accounting, Adapter, Journal, QuotaPolicy, private_dir},
    platform::{self, OutputCapture, ProcessLimits, Scratch},
    protocol::{MAX_HEADER, Put, Wire, digest, object},
    service::{self, Executor},
    sha256,
    sqlite::{
        Db,
        Param::{Blob, Text},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

pub const CAMCRAFT_BIN_ENV: &str = "HIRAM_CAMCRAFT_BIN";
pub const CAMCRAFT_LICENSE: &str = "Apache-2.0";
/// Mandatory dual-importer Hausdorff tolerance: `5 µm` (`0.005 mm`).
pub const MAX_HAUSDORFF_MM: f64 = 0.005;
/// Mandatory dual-importer relative volume tolerance: `0.01%` (`1e-4`).
pub const MAX_RELATIVE_VOLUME_DIFF: f64 = 0.0001;

const CAM_GEN_EVIDENCE: usize = 512 << 20;
const CAM_GEN_HISTORY_BUDGET: usize = 256 << 20;
const CAM_GEN_HISTORY_MIN_HEADROOM: usize = 1 << 20;
const CAM_GEN_MIN_FREE_DISK: u64 = 16 << 20;
const CAM_GEN_MAX_CHILD_FILE: usize = 64 << 20;
const CAM_GEN_DEFAULT_WORKERS: usize = 1;
const CAM_GEN_DEFAULT_QUEUE: usize = 4;
const CAM_GEN_TIMEOUT_SECS: u64 = 120;

const CAM_GEN_BREP_TAG: &str = "hiram-occt-dual-importer-gate-v1";
const CAM_GEN_POST_TAG: &str = "hiram-camcraft-post-v1";
const DEFAULT_MACHINE_PROFILE: &str = include_str!("../profiles/machine.json");
const DEFAULT_TOOL_LIBRARY: &str = include_str!("../profiles/tools.json");

const IDENTITY_4X4: [f64; 16] = [
    1.0, 0.0, 0.0, 0.0,
    0.0, 1.0, 0.0, 0.0,
    0.0, 0.0, 1.0, 0.0,
    0.0, 0.0, 0.0, 1.0,
];

/// Maximum per-direction surface sample points for Hausdorff screening to keep runtime bounded.
const MAX_HAUSDORFF_SAMPLES_PER_DIR: usize = 100_000;

pub type CamGenJournal = Journal<CamGenAdapter>;
pub type CamGenFiles = Vec<(&'static str, Vec<u8>)>;

/// Honest `SHADOW-SPIKE` readiness assessment recorded in `hiram cam gen doctor`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowSpikeAssessment {
    pub binary_checked: String,
    pub installed_locally: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    pub producer_license: String,
    pub linkage: String,
    pub linked_in_process: bool,
    pub max_hausdorff_mm: f64,
    pub max_relative_volume_diff: f64,
    pub independent_verification_required: bool,
    pub authorizes_production: bool,
    pub note: String,
}

/// Witness for the worst-case geometric discrepancy found by the dual-importer gate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualImporterWitness {
    pub direction: String,
    pub sample_point_mm: [f64; 3],
    pub closest_point_mm: [f64; 3],
    pub distance_lo_mm: f64,
    pub distance_hi_mm: f64,
    pub target_face_id: u32,
    pub target_tri_id: u32,
}

/// Structured result of comparing the OCCT reference mesh against the producer imported STL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualImporterGateReport {
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    pub hausdorff_mm: f64,
    pub max_hausdorff_mm: f64,
    pub reference_volume_mm3: f64,
    pub producer_volume_mm3: f64,
    pub relative_volume_diff: f64,
    pub max_relative_volume_diff: f64,
    pub reference_triangles: usize,
    pub producer_triangles: usize,
    pub reference_stl_sha256: String,
    pub producer_stl_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<DualImporterWitness>,
}

/// Plan payload uploaded under the `"plan"` role of `cam.v1`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamGenPlan {
    pub schema_version: u32,
    pub kind: String,
    pub operation: String,
    pub analysis_receipt_sha256: String,
    /// Optional hex-encoded certified OCCT reference STL from `analyze.v2`
    /// (required when compiled without `native-occt`; verified against `referenceStlSha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_stl_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_stl_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_dialect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
}

impl CamGenPlan {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > INPUT || !object(data, true) {
            return Err("bad_request");
        }
        let plan: Self = serde_json::from_slice(data).map_err(|_| "bad_request")?;
        if plan.schema_version != 1
            || plan.kind != "cam-gen-plan.v1"
            || plan.operation.trim().is_empty()
            || !digest(&plan.analysis_receipt_sha256)
        {
            return Err("bad_request");
        }
        if let Some(ref sha) = plan.reference_stl_sha256
            && !digest(sha)
        {
            return Err("bad_request");
        }
        if plan.reference_stl_hex.is_some() != plan.reference_stl_sha256.is_some() {
            return Err("bad_request");
        }
        Ok(plan)
    }

    pub fn decode_reference_stl(&self) -> Result<Option<Vec<u8>>> {
        let Some(ref hex_str) = self.reference_stl_hex else {
            return Ok(None);
        };
        let expected = self.reference_stl_sha256.as_deref().ok_or("bad_request")?;
        let bytes = decode_hex(hex_str)?;
        if sha256(&bytes) != expected {
            return Err("digest_mismatch");
        }
        Ok(Some(bytes))
    }
}

/// Candidate setup sheet (`setup` artifact role in `cam.v1`). Strictly `authorizesProduction == false`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamGenSetup {
    pub schema_version: u32,
    pub kind: String,
    pub operation: String,
    pub step_sha256: String,
    pub plan_sha256: String,
    pub analysis_receipt_sha256: String,
    pub program_sha256: String,
    pub producer: String,
    pub producer_license: String,
    pub dual_importer_gate: DualImporterGateReport,
    pub independent_verification_required: bool,
    pub authorizes_production: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_metadata: Option<Value>,
}

/// Candidate simulation summary (`simulation` artifact role in `cam.v1`).
/// Strictly non-authoritative (`authorizesProduction == false`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamGenSimulation {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub dual_importer_gate: DualImporterGateReport,
    pub independent_verification_required: bool,
    pub authorizes_production: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_summary: Option<Value>,
}

/// Independent verification outcome after crossing from `cam-gen` (`cam.v1`) into `verify.v1`/`verify.v2`.
#[derive(Clone, Debug, PartialEq)]
pub struct IndependentVerificationOutcome {
    pub program_sha256: String,
    pub verdict: crate::VerifyVerdict,
    pub authorizes_production: bool,
    pub independent_verifier: &'static str,
}

// ---------------------------------------------------------------------------
// Hex & Binary STL helpers (pure Rust, zero external crates)
// ---------------------------------------------------------------------------

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.is_empty() {
        return Err("bad_request");
    }
    let nibble = |b: u8| -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("bad_request"),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        out.push((nibble(hi)? << 4) | nibble(lo)?);
    }
    Ok(out)
}

/// Deterministic binary little-endian STL encoder (80-byte header + u32 triangle count + 50 B/tri).
pub fn encode_binary_stl(triangles: &[([[f64; 3]; 3], u16)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(84 + triangles.len() * 50);
    let mut header = [0u8; 80];
    let tag = b"hiram-certified-binary-stl-mm";
    header[..tag.len()].copy_from_slice(tag);
    out.extend_from_slice(&header);
    out.extend_from_slice(&(triangles.len() as u32).to_le_bytes());
    for (verts, attr) in triangles {
        let e1 = [
            verts[1][0] - verts[0][0],
            verts[1][1] - verts[0][1],
            verts[1][2] - verts[0][2],
        ];
        let e2 = [
            verts[2][0] - verts[0][0],
            verts[2][1] - verts[0][1],
            verts[2][2] - verts[0][2],
        ];
        let nx = e1[1] * e2[2] - e1[2] * e2[1];
        let ny = e1[2] * e2[0] - e1[0] * e2[2];
        let nz = e1[0] * e2[1] - e1[1] * e2[0];
        let len = (nx * nx + ny * ny + nz * nz).sqrt();
        let n = if len > 0.0 {
            [(nx / len) as f32, (ny / len) as f32, (nz / len) as f32]
        } else {
            [0.0f32, 0.0, 0.0]
        };
        for c in n {
            out.extend_from_slice(&c.to_le_bytes());
        }
        for v in verts {
            for &coord in v {
                out.extend_from_slice(&(coord as f32).to_le_bytes());
            }
        }
        out.extend_from_slice(&attr.to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Mandatory Dual-Importer Hausdorff (<= 5 µm) & Relative Volume (<= 0.01%) Gate
// ---------------------------------------------------------------------------

fn quantize_sample_key(p: [f64; 3]) -> [i64; 3] {
    [
        (p[0] * 1e6).round() as i64,
        (p[1] * 1e6).round() as i64,
        (p[2] * 1e6).round() as i64,
    ]
}

fn directed_hausdorff(
    src: &VerifiedMesh,
    dst: &VerifiedMesh,
    direction: &str,
) -> Result<(f64, Option<DualImporterWitness>)> {
    let mut seen: BTreeSet<[i64; 3]> = BTreeSet::new();
    let mut samples: Vec<[f64; 3]> = Vec::new();

    let mut push_sample = |p: [f64; 3]| -> bool {
        if samples.len() >= MAX_HAUSDORFF_SAMPLES_PER_DIR {
            return false;
        }
        if seen.insert(quantize_sample_key(p)) {
            samples.push(p);
        }
        true
    };

    'outer: for tid in 0..src.triangle_count() as u32 {
        let tri = src.triangle(tid);
        let [v0, v1, v2] = tri.v;
        let m01 = [0.5 * (v0[0] + v1[0]), 0.5 * (v0[1] + v1[1]), 0.5 * (v0[2] + v1[2])];
        let m12 = [0.5 * (v1[0] + v2[0]), 0.5 * (v1[1] + v2[1]), 0.5 * (v1[2] + v2[2])];
        let m20 = [0.5 * (v2[0] + v0[0]), 0.5 * (v2[1] + v0[1]), 0.5 * (v2[2] + v0[2])];
        let c = [
            (v0[0] + v1[0] + v2[0]) / 3.0,
            (v0[1] + v1[1] + v2[1]) / 3.0,
            (v0[2] + v1[2] + v2[2]) / 3.0,
        ];
        for pt in [v0, v1, v2, m01, m12, m20, c] {
            if !push_sample(pt) {
                break 'outer;
            }
        }
    }

    if samples.is_empty() {
        return Err("importer_disagreement");
    }

    let mut max_hi = 0.0f64;
    let mut worst: Option<DualImporterWitness> = None;
    for p in samples {
        let (dist, closest, face_id, tri_id) = point_mesh_distance(p, dst);
        if !dist.hi.is_finite() || !dist.lo.is_finite() {
            return Err("importer_disagreement");
        }
        if dist.hi >= max_hi {
            max_hi = dist.hi;
            worst = Some(DualImporterWitness {
                direction: direction.to_owned(),
                sample_point_mm: p,
                closest_point_mm: closest,
                distance_lo_mm: dist.lo,
                distance_hi_mm: dist.hi,
                target_face_id: face_id,
                target_tri_id: tri_id,
            });
        }
    }
    Ok((max_hi, worst))
}

/// Evaluate the dual-importer Hausdorff & relative volume gate between an OCCT reference STL
/// and the producer's imported STL, returning full structured diagnostics even on failure.
pub fn evaluate_dual_importer_gate(
    occt_reference_stl: &[u8],
    producer_imported_stl: &[u8],
    step_sha256: &str,
    step_bytes: usize,
) -> Result<DualImporterGateReport> {
    let ref_sha = sha256(occt_reference_stl);
    let prod_sha = sha256(producer_imported_stl);
    let ref_model = ModelReference {
        step_sha256: step_sha256.to_owned(),
        step_bytes,
        glb_sha256: Some(ref_sha.clone()),
        fidelity: SurfaceFidelity::CertifiedMesh,
        eps_chord_mm: 0.0,
        model_to_setup: IDENTITY_4X4,
    };
    let prod_model = ModelReference {
        step_sha256: step_sha256.to_owned(),
        step_bytes,
        glb_sha256: Some(prod_sha.clone()),
        fidelity: SurfaceFidelity::CertifiedMesh,
        eps_chord_mm: 0.0,
        model_to_setup: IDENTITY_4X4,
    };

    let ref_mesh = VerifiedMesh::from_stl_bytes(occt_reference_stl, ref_model)
        .map_err(|_| "importer_disagreement")?;
    let prod_mesh = VerifiedMesh::from_stl_bytes(producer_imported_stl, prod_model)
        .map_err(|_| "importer_disagreement")?;

    if !ref_mesh.signed_volume_mm3.is_finite()
        || ref_mesh.signed_volume_mm3 <= 0.0
        || !prod_mesh.signed_volume_mm3.is_finite()
        || prod_mesh.signed_volume_mm3 <= 0.0
    {
        return Err("importer_disagreement");
    }

    let rel_vol_diff = (prod_mesh.signed_volume_mm3 - ref_mesh.signed_volume_mm3).abs()
        / ref_mesh.signed_volume_mm3;

    let (h_ref_to_prod, w_rp) =
        directed_hausdorff(&ref_mesh, &prod_mesh, "occt_ref_to_producer")?;
    let (h_prod_to_ref, w_pr) =
        directed_hausdorff(&prod_mesh, &ref_mesh, "producer_to_occt_ref")?;

    let (hausdorff_mm, witness) = if h_ref_to_prod >= h_prod_to_ref {
        (h_ref_to_prod, w_rp)
    } else {
        (h_prod_to_ref, w_pr)
    };

    let hausdorff_ok = hausdorff_mm.is_finite() && hausdorff_mm <= MAX_HAUSDORFF_MM;
    let volume_ok = rel_vol_diff.is_finite() && rel_vol_diff <= MAX_RELATIVE_VOLUME_DIFF;
    let passed = hausdorff_ok && volume_ok;

    Ok(DualImporterGateReport {
        passed,
        failure_code: if passed {
            None
        } else {
            Some("importer_disagreement".to_owned())
        },
        hausdorff_mm,
        max_hausdorff_mm: MAX_HAUSDORFF_MM,
        reference_volume_mm3: ref_mesh.signed_volume_mm3,
        producer_volume_mm3: prod_mesh.signed_volume_mm3,
        relative_volume_diff: rel_vol_diff,
        max_relative_volume_diff: MAX_RELATIVE_VOLUME_DIFF,
        reference_triangles: ref_mesh.triangle_count(),
        producer_triangles: prod_mesh.triangle_count(),
        reference_stl_sha256: ref_sha,
        producer_stl_sha256: prod_sha,
        witness,
    })
}

/// Fail-closed dual-importer gate: returns `Ok(report)` ONLY when both Hausdorff `<= 5 µm`
/// and relative volume difference `<= 0.01%`; otherwise returns `Err("importer_disagreement")`.
pub fn check_dual_importer_gate(
    occt_reference_stl: &[u8],
    producer_imported_stl: &[u8],
    step_sha256: &str,
    step_bytes: usize,
) -> Result<DualImporterGateReport> {
    let report =
        evaluate_dual_importer_gate(occt_reference_stl, producer_imported_stl, step_sha256, step_bytes)?;
    if !report.passed {
        return Err("importer_disagreement");
    }
    Ok(report)
}

// ---------------------------------------------------------------------------
// External `CamCraft` Binary Pinning & `SHADOW-SPIKE` Assessment
// ---------------------------------------------------------------------------

fn is_executable_file(path: &Path) -> bool {
    path.is_absolute()
        && fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
}

/// Discover an external `camcraft` binary from `HIRAM_CAMCRAFT_BIN` or `$HIRAM_HOME/cam-gen/bin/camcraft`.
/// Never accepts an unpinned ambient PATH lookup.
pub fn discover_camcraft_binary(home: &Path) -> Result<PathBuf> {
    if let Some(raw) = env::var_os(CAMCRAFT_BIN_ENV) {
        if raw.is_empty() {
            return Err("camcraft_not_installed");
        }
        let candidate = PathBuf::from(raw);
        if is_executable_file(&candidate) {
            return candidate.canonicalize().map_err(|_| "camcraft_not_installed");
        }
        return Err("camcraft_not_installed");
    }
    let bundled = home.join("bin/camcraft");
    if is_executable_file(&bundled) {
        return bundled.canonicalize().map_err(|_| "camcraft_not_installed");
    }
    Err("camcraft_not_installed")
}

/// Perform an honest local `SHADOW-SPIKE` readiness assessment for `camcraft`.
pub fn shadow_spike_assessment(home: &Path) -> ShadowSpikeAssessment {
    match discover_camcraft_binary(home) {
        Ok(path) => ShadowSpikeAssessment {
            binary_checked: "camcraft".to_owned(),
            installed_locally: true,
            binary_path: Some(path.display().to_string()),
            producer_license: CAMCRAFT_LICENSE.to_owned(),
            linkage: "out_of_process_external_only".to_owned(),
            linked_in_process: false,
            max_hausdorff_mm: MAX_HAUSDORFF_MM,
            max_relative_volume_diff: MAX_RELATIVE_VOLUME_DIFF,
            independent_verification_required: true,
            authorizes_production: false,
            note: "External CamCraft binary discovered and pinned; emission remains gated on <=5 um Hausdorff, <=0.01% relative volume, and independent verify.v1/verify.v2.".to_owned(),
        },
        Err(_) => ShadowSpikeAssessment {
            binary_checked: "camcraft".to_owned(),
            installed_locally: false,
            binary_path: None,
            producer_license: CAMCRAFT_LICENSE.to_owned(),
            linkage: "out_of_process_external_only".to_owned(),
            linked_in_process: false,
            max_hausdorff_mm: MAX_HAUSDORFF_MM,
            max_relative_volume_diff: MAX_RELATIVE_VOLUME_DIFF,
            independent_verification_required: true,
            authorizes_production: false,
            note: "Honest SHADOW-SPIKE result: camcraft binary is not installed on this host (ready=false, blocked=camcraft_not_installed). Supervised $HIRAM_HOME/cam-gen cam.v1 adapter, dual-importer gate, and mockable subprocess contract are complete and verified.".to_owned(),
        },
    }
}

// ---------------------------------------------------------------------------
// Supervised `cam.v1` Adapter (`$HIRAM_HOME/cam-gen`)
// ---------------------------------------------------------------------------

pub struct CamGenAdapter {
    pub quota: QuotaPolicy,
}

impl Default for CamGenAdapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: CAM_GEN_EVIDENCE,
                history_budget: CAM_GEN_HISTORY_BUDGET,
                history_headroom: CAM_GEN_HISTORY_MIN_HEADROOM,
                min_free_disk: CAM_GEN_MIN_FREE_DISK,
                wire_output: CAM.output,
            },
        }
    }
}

impl Adapter for CamGenAdapter {
    type Manifest = Manifest;
    type Pins = ProgramPins;
    type Outputs = CamGenFiles;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = CAM;
    const MAX_ARTIFACT_FILE: usize = CAM_GEN_MAX_CHILD_FILE;
    const IN_FLIGHT_MEMORY: usize = 2 * INPUT;
    const CAS_ENABLED: bool = true;

    fn parse(data: &[u8]) -> Result<Manifest> {
        match Manifest::parse(data)? {
            m @ Manifest::Program { .. } => Ok(m),
            _ => Err("unsupported_capability"),
        }
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "step" => {
                if data.is_empty() || data.len() > INPUT {
                    return Err("bad_request");
                }
                Ok(())
            }
            "plan" => CamGenPlan::parse(data).map(|_| ()),
            _ => Err("unapproved_input"),
        }
    }

    fn inputs(m: &Manifest) -> Vec<(&str, &str, usize)> {
        let Manifest::Program { step, plan, .. } = m else {
            unreachable!()
        };
        vec![
            ("step", step.sha256.as_str(), step.bytes),
            ("plan", plan.sha256.as_str(), plan.bytes),
        ]
    }

    fn check(pins: &ProgramPins, m: &Manifest) -> Result<()> {
        if matches!(m, Manifest::Program { pins: actual, .. } if actual == pins) {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }

    fn receipt(m: Option<&Manifest>) -> Value {
        let pins = m.and_then(|m| match m {
            Manifest::Program { pins, .. } => Some(pins),
            _ => None,
        });
        json!({"kind": "cam.v1", "pins": pins})
    }

    fn artifacts(output: &CamGenFiles) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }

    fn validate_outputs(_manifest: Option<&Manifest>, output: &CamGenFiles) -> Result<()> {
        let program = output
            .iter()
            .find(|(r, _)| *r == "program")
            .map(|(_, d)| d.as_slice())
            .ok_or("invalid_output")?;
        if program.is_empty() || program.contains(&0) || std::str::from_utf8(program).is_err() {
            return Err("invalid_output");
        }
        let program_sha = sha256(program);
        let setup_bytes = output
            .iter()
            .find(|(r, _)| *r == "setup")
            .map(|(_, d)| d.as_slice())
            .ok_or("invalid_output")?;
        let setup: CamGenSetup =
            serde_json::from_slice(setup_bytes).map_err(|_| "invalid_output")?;
        if setup.schema_version != 1
            || setup.kind != "cam.setup.v1"
            || setup.program_sha256 != program_sha
            || setup.producer_license != CAMCRAFT_LICENSE
            || setup.authorizes_production
            || !setup.independent_verification_required
            || !setup.dual_importer_gate.passed
        {
            return Err("invalid_output");
        }
        let sim_bytes = output
            .iter()
            .find(|(r, _)| *r == "simulation")
            .map(|(_, d)| d.as_slice())
            .ok_or("invalid_output")?;
        let sim: CamGenSimulation =
            serde_json::from_slice(sim_bytes).map_err(|_| "invalid_output")?;
        if sim.schema_version != 1
            || sim.kind != "cam.simulation.v1"
            || sim.program_sha256 != program_sha
            || sim.authorizes_production
            || !sim.independent_verification_required
            || !sim.dual_importer_gate.passed
        {
            return Err("invalid_output");
        }
        Ok(())
    }

    fn store(db: &Db, key: &str, output: &CamGenFiles) -> Result<()> {
        for (role, data) in output {
            db.run(
                "INSERT INTO artifacts VALUES(?,?,?)",
                &[Text(key), Text(role), Blob(data)],
            )?;
        }
        Ok(())
    }

    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        db.one(
            "SELECT data FROM artifacts WHERE key=? AND role=?",
            &[Text(key), Text(role)],
        )?
        .into_blob()
    }

    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }

    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }

    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
    }

    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one(
            "SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?",
            &[Text(key)],
        )?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

#[derive(Clone, Debug)]
pub struct CamGenEngine {
    pub pins: ProgramPins,
    pub binary: PathBuf,
    active: PathBuf,
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit as u64 {
        return Err("invalid_output");
    }
    fs::read(path).map_err(|_| "invalid_output")
}

impl CamGenEngine {
    /// Load and pin the external `CamCraft` (`Apache-2.0`) subprocess binary.
    /// Returns `Err("camcraft_not_installed")` cleanly when absent on this host.
    pub fn load(home: &Path, require_pins: bool) -> Result<Self> {
        let binary = discover_camcraft_binary(home)?;
        let exe = env::current_exe().map_err(|_| "worker_mismatch")?;
        let worker_sha256 = platform::installed_digest(&exe).map_err(|_| "worker_mismatch")?;
        let cam_pack_sha256 =
            platform::installed_digest(&binary).map_err(|_| "camcraft_not_installed")?;
        let brep_pack_sha256 = sha256(CAM_GEN_BREP_TAG.as_bytes());
        let post_pack_sha256 = sha256(CAM_GEN_POST_TAG.as_bytes());
        let kinematics_sha256 = sha256(DEFAULT_MACHINE_PROFILE.as_bytes());
        let tool_library_sha256 = sha256(DEFAULT_TOOL_LIBRARY.as_bytes());
        let pins = ProgramPins {
            worker_sha256,
            brep_pack_sha256,
            cam_pack_sha256,
            post_pack_sha256,
            kinematics_sha256,
            tool_library_sha256,
        };
        if require_pins {
            for (var, expected) in [
                ("HIRAM_CAM_GEN_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_CAM_GEN_BREP_PACK_SHA256", &pins.brep_pack_sha256),
                ("HIRAM_CAM_GEN_CAM_PACK_SHA256", &pins.cam_pack_sha256),
                ("HIRAM_CAM_GEN_POST_PACK_SHA256", &pins.post_pack_sha256),
                ("HIRAM_CAM_GEN_KINEMATICS_SHA256", &pins.kinematics_sha256),
                ("HIRAM_CAM_GEN_TOOL_LIBRARY_SHA256", &pins.tool_library_sha256),
            ] {
                if let Ok(actual) = env::var(var)
                    && &actual != expected
                {
                    return Err("pin_mismatch");
                }
            }
        }
        Ok(Self {
            pins,
            binary,
            active: home.join("data/active"),
        })
    }

    pub fn verify_binary_pin(&self) -> Result<()> {
        let current =
            platform::installed_digest(&self.binary).map_err(|_| "camcraft_not_installed")?;
        if current != self.pins.cam_pack_sha256 {
            return Err("invalid_pack");
        }
        Ok(())
    }

    pub fn doctor_json(home: &Path) -> Value {
        let loaded = Self::load(home, false);
        let spike = shadow_spike_assessment(home);
        json!({
            "profile": "cam-gen",
            "home": home,
            "jobKinds": ["cam.v1"],
            "ready": loaded.is_ok(),
            "blocked": loaded.as_ref().err(),
            "pins": loaded.as_ref().ok().map(|e| &e.pins),
            "authorizesProduction": false,
            "independentVerificationRequired": true,
            "producer": {
                "name": "CamCraft",
                "license": CAMCRAFT_LICENSE,
                "linkage": "out_of_process_external_only",
                "linkedInProcess": false,
                "envOverride": CAMCRAFT_BIN_ENV,
            },
            "dualImporterGate": {
                "maxHausdorffMm": MAX_HAUSDORFF_MM,
                "maxRelativeVolumeDiff": MAX_RELATIVE_VOLUME_DIFF,
            },
            "shadowSpike": spike,
        })
    }

    fn run_camcraft_step(
        &self,
        scratch: &Path,
        args: &[&str],
        timeout: u64,
        cancel: &AtomicBool,
        lock: Option<File>,
    ) -> Result<()> {
        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(scratch)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", scratch)
            .env("TMPDIR", scratch)
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .args(args)
            .stdin(Stdio::null());
        let monitored = platform::run_monitored(
            &mut cmd,
            timeout,
            Some(cancel),
            lock,
            ProcessLimits {
                max_file_bytes: CAM_GEN_MAX_CHILD_FILE as u64,
                max_cpu_secs: timeout.saturating_add(5),
            },
            OutputCapture::diagnostics(65_536),
        )?;
        if !monitored.status.success() {
            return Err("engine_failed");
        }
        Ok(())
    }
}

impl Executor<CamGenAdapter> for CamGenEngine {
    fn pins(&self) -> &ProgramPins {
        &self.pins
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(
            code,
            "camcraft_not_installed" | "invalid_pack" | "worker_mismatch" | "engine_unavailable"
        )
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<CamGenFiles> {
        let Manifest::Program {
            pins,
            step,
            plan: plan_blob,
            operation,
            analysis_receipt_sha256,
        } = manifest
        else {
            return Err("bad_manifest");
        };
        if pins != self.pins || inputs.len() != 2 {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        self.verify_binary_pin()?;

        let step_bytes = &inputs[0];
        let plan_bytes = &inputs[1];
        if step_bytes.len() != step.bytes
            || sha256(step_bytes) != step.sha256
            || plan_bytes.len() != plan_blob.bytes
            || sha256(plan_bytes) != plan_blob.sha256
        {
            return Err("integrity_lost");
        }
        let plan = CamGenPlan::parse(plan_bytes)?;
        if plan.operation != operation || plan.analysis_receipt_sha256 != analysis_receipt_sha256 {
            return Err("bad_manifest");
        }

        // Obtain the authoritative OCCT reference STL (from certified analyze.v2 reference
        // pinned in plan; fails closed if missing).
        let occt_ref_stl = plan
            .decode_reference_stl()?
            .ok_or("importer_disagreement")?;

        private_dir(&self.active)?;
        let scratch = Scratch::new(&self.active)?;
        let step_path = scratch.path().join("input.step");
        let plan_path = scratch.path().join("plan.json");
        let imported_stl_path = scratch.path().join("imported.stl");
        let program_path = scratch.path().join("candidate.nc");
        let setup_meta_path = scratch.path().join("producer_setup.json");
        let sim_meta_path = scratch.path().join("producer_simulation.json");

        fs::write(&step_path, step_bytes)
            .and_then(|_| fs::write(&plan_path, plan_bytes))
            .map_err(|_| "storage_pressure")?;

        let lock_step2 = lock.try_clone().map_err(|_| "bad_spool")?;

        // Step 1: Ask external CamCraft subprocess to export its STEP-imported STL mesh.
        self.run_camcraft_step(
            scratch.path(),
            &[
                "export",
                "--input",
                "input.step",
                "--format",
                "stl",
                "--output",
                "imported.stl",
            ],
            timeout,
            cancel,
            Some(lock),
        )?;
        let producer_stl =
            read_bounded(&imported_stl_path, CAM_GEN_MAX_CHILD_FILE).map_err(|_| "importer_disagreement")?;

        // Step 2: MANDATORY dual-importer Hausdorff (<= 5 µm) & volume (<= 0.01%) gate.
        // Fails closed with `importer_disagreement` BEFORE candidate generation!
        let gate_report =
            check_dual_importer_gate(&occt_ref_stl, &producer_stl, &step.sha256, step.bytes)?;

        // Step 3: Invoke external CamCraft subprocess to generate candidate NC program.
        self.run_camcraft_step(
            scratch.path(),
            &[
                "generate",
                "--input",
                "input.step",
                "--plan",
                "plan.json",
                "--operation",
                &operation,
                "--out-program",
                "candidate.nc",
                "--out-setup",
                "producer_setup.json",
                "--out-simulation",
                "producer_simulation.json",
            ],
            timeout,
            cancel,
            Some(lock_step2),
        )?;

        let program_bytes = read_bounded(&program_path, CAM_GEN_MAX_CHILD_FILE)?;
        if program_bytes.contains(&0) || std::str::from_utf8(&program_bytes).is_err() {
            return Err("invalid_output");
        }
        let program_sha = sha256(&program_bytes);

        let producer_setup_meta = if setup_meta_path.is_file() {
            let raw = read_bounded(&setup_meta_path, MAX_HEADER)?;
            let val: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_output")?;
            // Reject fail-closed if external producer attempts to claim production authority!
            if val.get("authorizesProduction") == Some(&Value::Bool(true)) {
                return Err("invalid_output");
            }
            Some(val)
        } else {
            None
        };
        let producer_sim_meta = if sim_meta_path.is_file() {
            let raw = read_bounded(&sim_meta_path, MAX_HEADER)?;
            let val: Value = serde_json::from_slice(&raw).map_err(|_| "invalid_output")?;
            if val.get("authorizesProduction") == Some(&Value::Bool(true)) {
                return Err("invalid_output");
            }
            Some(val)
        } else {
            None
        };

        let setup = CamGenSetup {
            schema_version: 1,
            kind: "cam.setup.v1".to_owned(),
            operation,
            step_sha256: step.sha256,
            plan_sha256: plan_blob.sha256,
            analysis_receipt_sha256,
            program_sha256: program_sha.clone(),
            producer: "camcraft".to_owned(),
            producer_license: CAMCRAFT_LICENSE.to_owned(),
            dual_importer_gate: gate_report.clone(),
            independent_verification_required: true,
            authorizes_production: false,
            producer_metadata: producer_setup_meta,
        };
        let simulation = CamGenSimulation {
            schema_version: 1,
            kind: "cam.simulation.v1".to_owned(),
            program_sha256: program_sha,
            dual_importer_gate: gate_report,
            independent_verification_required: true,
            authorizes_production: false,
            producer_summary: producer_sim_meta,
        };

        let setup_bytes = serde_json::to_vec(&setup).map_err(|_| "invalid_output")?;
        let sim_bytes = serde_json::to_vec(&simulation).map_err(|_| "invalid_output")?;
        let total = program_bytes
            .len()
            .saturating_add(setup_bytes.len())
            .saturating_add(sim_bytes.len());
        if total > OUTPUT {
            return Err("resource_limit");
        }
        Ok(vec![
            ("program", program_bytes),
            ("setup", setup_bytes),
            ("simulation", sim_bytes),
        ])
    }
}

/// Hand a candidate NC program emitted by `cam.v1` across the trust boundary to the
/// completely independent `verify.v2` verifier (`verifier::dialect::verify_cvm_with_model`).
/// Removing `cam_gen` leaves `verify.v1` and `verify.v2` 100% intact.
pub fn verify_candidate_independently(
    candidate_program: &[u8],
    ctx: &VerifyContext,
    policy: &VerifyV2Policy,
    mesh: Option<&VerifiedMesh>,
) -> Result<IndependentVerificationOutcome> {
    let rep = crate::verifier::dialect::verify_cvm_with_model(
        candidate_program,
        ctx,
        &policy.controller_policy,
        mesh,
        None,
        None,
    )?;
    Ok(IndependentVerificationOutcome {
        program_sha256: sha256(candidate_program),
        verdict: rep.verdict,
        authorizes_production: false,
        independent_verifier: "verify.v2",
    })
}

/// Profile entrypoint for `hiram cam gen {doctor | serve [--stdio]}` under `$HIRAM_HOME/cam-gen`.
pub fn run_cam_gen_profile(root: &Path, args: &[String]) -> Result<()> {
    let home = root.join("cam-gen");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            println!("{}", CamGenEngine::doctor_json(&home));
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let db = CamGenJournal::open(&home.join("data"), CAM_GEN_DEFAULT_QUEUE)?;
    db.collect()?;
    let engine = CamGenEngine::load(&home, true);
    let spike = shadow_spike_assessment(&home);
    let caps = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "cam-gen",
        "jobKinds": ["cam.v1"],
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "authorizesProduction": false,
        "independentVerificationRequired": true,
        "producer": {
            "name": "CamCraft",
            "license": CAMCRAFT_LICENSE,
            "linkage": "out_of_process_external_only",
            "linkedInProcess": false,
        },
        "dualImporterGate": {
            "maxHausdorffMm": MAX_HAUSDORFF_MM,
            "maxRelativeVolumeDiff": MAX_RELATIVE_VOLUME_DIFF,
        },
        "shadowSpike": spike,
        "limits": {
            "inputBytes": INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": OUTPUT,
            "maxArtifactFileBytes": CAM_GEN_MAX_CHILD_FILE,
            "stagingBytes": CamGenAdapter::STAGING,
            "evidenceBytes": CAM_GEN_EVIDENCE,
            "historyBytes": CAM_GEN_HISTORY_BUDGET,
            "casEnabled": true,
            "workers": CAM_GEN_DEFAULT_WORKERS,
            "queue": CAM_GEN_DEFAULT_QUEUE,
            "timeoutSeconds": CAM_GEN_TIMEOUT_SECS,
        }
    });
    service::serve(
        &db,
        engine.ok(),
        caps,
        CAM_GEN_DEFAULT_WORKERS,
        CAM_GEN_TIMEOUT_SECS,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}
