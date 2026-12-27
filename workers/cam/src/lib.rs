//! Typed v1 contracts, independent verification types, and CAM worker services.
use hiram_runtime::{Result, protocol::*};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const INPUT: usize = 64 << 20;
pub const ANALYZE: Wire = Wire {
    uploads: &[("step", INPUT), ("drawing", INPUT)],
    roles: &["metrics", "features", "glb", "face_map"],
    output: 128 << 20,
};
pub const VERIFY: Wire = Wire {
    uploads: &[("program", INPUT), ("context", INPUT), ("reference", INPUT)],
    roles: &["findings", "coverage", "motion"],
    output: 128 << 20,
};
pub const CAM: Wire = Wire {
    uploads: &[("step", INPUT), ("plan", INPUT)],
    roles: &["program", "setup", "simulation"],
    output: 128 << 20,
};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisPins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyPins {
    pub worker_sha256: String,
    pub interpreter_sha256: String,
    pub rules_sha256: String,
    pub simulator_sha256: String,
    pub machine_sha256: String,
    pub tool_library_sha256: String,
}

impl VerifyPins {
    pub fn valid(&self) -> bool {
        [
            &self.worker_sha256,
            &self.interpreter_sha256,
            &self.rules_sha256,
            &self.simulator_sha256,
            &self.machine_sha256,
            &self.tool_library_sha256,
        ]
        .iter()
        .all(|s| digest(s))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProgramPins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
    pub cam_pack_sha256: String,
    pub post_pack_sha256: String,
    pub kinematics_sha256: String,
    pub tool_library_sha256: String,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Manifest {
    #[serde(rename = "analyze.v1")]
    Analyze {
        pins: AnalysisPins,
        step: Blob,
        #[serde(default, deserialize_with = "optional_blob")]
        drawing: Option<Blob>,
    },
    #[serde(rename = "verify.v1")]
    Verify {
        pins: VerifyPins,
        program: Blob,
        context: Blob,
        #[serde(default, deserialize_with = "optional_blob")]
        reference: Option<Blob>,
    },
    #[serde(rename = "cam.v1")]
    Program {
        pins: ProgramPins,
        step: Blob,
        plan: Blob,
        operation: String,
        #[serde(rename = "analysisReceiptSha256")]
        analysis_receipt_sha256: String,
    },
}

fn optional_blob<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Blob>, D::Error> {
    Blob::deserialize(d).map(Some)
}

impl Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        let inputs: Vec<&Blob> = match &m {
            Self::Analyze { pins: p, step, drawing } => {
                if !digest(&p.worker_sha256) || !digest(&p.brep_pack_sha256) {
                    return Err("bad_manifest");
                }
                [Some(step), drawing.as_ref()].into_iter().flatten().collect()
            }
            Self::Verify { pins: p, program, context, reference } => {
                if !p.valid() {
                    return Err("bad_manifest");
                }
                [Some(program), Some(context), reference.as_ref()].into_iter().flatten().collect()
            }
            Self::Program { pins: p, step, plan, operation, analysis_receipt_sha256 } => {
                if !identifier(operation)
                    || ![
                        &p.worker_sha256,
                        &p.brep_pack_sha256,
                        &p.cam_pack_sha256,
                        &p.post_pack_sha256,
                        &p.kinematics_sha256,
                        &p.tool_library_sha256,
                        analysis_receipt_sha256,
                    ]
                    .iter()
                    .all(|s| digest(s))
                {
                    return Err("bad_manifest");
                }
                vec![step, plan]
            }
        };
        let mut budget = INPUT;
        for input in inputs {
            if !digest(&input.sha256) || !(1..=budget).contains(&input.bytes) {
                return Err("bad_manifest");
            }
            budget -= input.bytes;
        }
        Ok(m)
    }

    pub fn wire(&self) -> Wire {
        match self {
            Self::Analyze { .. } => ANALYZE,
            Self::Verify { .. } => VERIFY,
            Self::Program { .. } => CAM,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Analyze { .. } => "analyze.v1",
            Self::Verify { .. } => "verify.v1",
            Self::Program { .. } => "cam.v1",
        }
    }

    /// Verify a success receipt against the admitted manifest and snapshot.
    pub fn verify(&self, data: &[u8], job: &serde_json::Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        if r.state != "succeeded" || r.code != "ok" || r.execution == 0 {
            return Err("bad_receipt");
        }
        if !self.pins_match(r.pins.get()) {
            return Err("bad_receipt");
        }
        let artifacts = parse_artifacts(r.artifacts)?;
        self.wire().artifacts(&artifacts)
    }

    /// Verify any terminal receipt (succeeded, failed, or cancelled), enforcing
    /// zero artifacts on non-success and null pins on pre-admission cancellation.
    pub fn verify_terminal(&self, data: &[u8], job: &serde_json::Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        match r.state.as_str() {
            "succeeded" => {
                if r.code != "ok" || r.execution == 0 || !self.pins_match(r.pins.get()) {
                    return Err("bad_receipt");
                }
                let artifacts = parse_artifacts(r.artifacts)?;
                self.wire().artifacts(&artifacts)
            }
            "failed" => {
                if r.code == "ok"
                    || r.code == "cancelled"
                    || !identifier(&r.code)
                    || r.execution == 0
                    || !r.artifacts.is_empty()
                    || !self.pins_match(r.pins.get())
                {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            "cancelled" => {
                if r.code != "cancelled" || !r.artifacts.is_empty() {
                    return Err("bad_receipt");
                }
                if r.execution == 0 {
                    if r.pins.get() != "null" && !self.pins_match(r.pins.get()) {
                        return Err("bad_receipt");
                    }
                    // Pre-admission cancellation must have null pins when not admitted with manifest
                    if job["revision"].as_u64() == Some(1) && r.pins.get() != "null" {
                        return Err("bad_receipt");
                    }
                } else if !self.pins_match(r.pins.get()) {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            _ => Err("bad_receipt"),
        }
    }

    fn pins_match(&self, raw: &str) -> bool {
        if !raw.starts_with('{') {
            return false;
        }
        match self {
            Self::Analyze { pins, .. } => serde_json::from_str::<AnalysisPins>(raw).is_ok_and(|p| &p == pins),
            Self::Verify { pins, .. } => serde_json::from_str::<VerifyPins>(raw).is_ok_and(|p| &p == pins),
            Self::Program { pins, .. } => serde_json::from_str::<ProgramPins>(raw).is_ok_and(|p| &p == pins),
        }
    }

    fn verify_common<'a>(&self, data: &'a [u8], job: &serde_json::Value) -> Result<Receipt<'a>> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: Receipt<'a> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
        if r.v != 1
            || r.kind != self.kind_name()
            || r.finished_at.is_empty()
            || !identifier(&r.authority)
            || !identifier(&r.key)
            || !identifier(&r.job_id)
            || !digest(&r.manifest_sha256)
            || job["authority"] != r.authority
            || job["key"] != r.key
            || job["jobId"] != r.job_id
            || job["manifestSha256"] != r.manifest_sha256
            || job["state"] != r.state
            || job["code"] != r.code
            || job["execution"] != r.execution
        {
            return Err("bad_receipt");
        }
        Ok(r)
    }
}

fn parse_artifacts(raws: Vec<&serde_json::value::RawValue>) -> Result<Vec<Artifact>> {
    raws.into_iter()
        .map(|raw| {
            if !raw.get().starts_with('{') {
                return Err("invalid_output");
            }
            serde_json::from_str(raw.get()).map_err(|_| "invalid_output")
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Receipt<'a> {
    v: u8,
    authority: String,
    key: String,
    job_id: String,
    manifest_sha256: String,
    state: String,
    execution: u32,
    code: String,
    kind: String,
    #[serde(borrow)]
    pins: &'a serde_json::value::RawValue,
    finished_at: String,
    #[serde(borrow)]
    artifacts: Vec<&'a serde_json::value::RawValue>,
}

// ---------------------------------------------------------------------------
// verify.v1 typed setup context and structured reports
// ---------------------------------------------------------------------------

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VerifyVerdict {
    Pass,
    Fail,
    Unknown,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BoundsMm {
    pub min: [f64; 3],
    pub max: [f64; 3],
}

impl BoundsMm {
    pub fn valid(&self) -> bool {
        (0..3).all(|i| self.min[i].is_finite() && self.max[i].is_finite() && self.min[i] <= self.max[i])
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextOperation {
    pub job_id: String,
    pub op_number: u32,
    pub process_path: String,
    pub setup_ref: String,
    pub setup_revision_id: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextPart {
    pub step_sha256: String,
    pub step_bytes: usize,
    pub units: String,
    pub bounds_mm: BoundsMm,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextStock {
    pub material: String,
    pub bounds_mm: BoundsMm,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextWcs {
    pub code: String,
    pub origin_mm: [f64; 3],
    pub model_to_setup: [f64; 16],
    pub setup_to_machine: [f64; 16],
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextMachine {
    pub id: String,
    pub name: String,
    pub process_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub travel_min_mm: Option<[f64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub travel_max_mm: Option<[f64; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_feed_mm_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_spindle_rpm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_position_mm: Option<[f64; 3]>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextFixture {
    pub id: String,
    pub name: String,
    pub bounds_mm: BoundsMm,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextTool {
    pub number: u32,
    pub name: String,
    pub diameter_mm: f64,
    pub flute_length_mm: f64,
    pub stickout_mm: f64,
    pub holder_diameter_mm: f64,
    pub holder_length_mm: f64,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextClearances {
    pub safe_retract_z_mm: f64,
    pub min_fixture_clearance_mm: f64,
    pub max_gouge_mm: f64,
    pub rapid_plunge_allowed: bool,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ContextStep {
    pub sequence: u32,
    pub name: String,
    pub strategy: String,
    pub tool_number: u32,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyContext {
    pub schema_version: u32,
    pub kind: String,
    pub policy_revision: String,
    pub dialect: String,
    pub units: String,
    pub required_checks: Vec<String>,
    pub optional_checks: Vec<String>,
    pub operation: ContextOperation,
    pub part: ContextPart,
    pub stock: ContextStock,
    pub wcs: ContextWcs,
    pub machine: ContextMachine,
    pub fixtures: Vec<ContextFixture>,
    pub tools: Vec<ContextTool>,
    pub clearances: ContextClearances,
    pub steps: Vec<ContextStep>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyReference {
    pub schema_version: u32,
    pub kind: String,
    pub units: String,
    pub tolerance_mm: f64,
    pub bounds_min_mm: [f64; 3],
    pub bounds_max_mm: [f64; 3],
    pub tools_used: Vec<u32>,
    pub feed_moves: u32,
    pub rapid_moves: u32,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyCheckResult {
    pub id: String,
    pub status: VerifyVerdict,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    pub reason: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFindings {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    pub policy_revision: String,
    pub pins: VerifyPins,
    pub verdict: VerifyVerdict,
    pub checks: Vec<VerifyCheckResult>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyCoverage {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub policy_revision: String,
    pub pins: VerifyPins,
    pub dialect: String,
    pub required_checks: Vec<String>,
    pub optional_checks: Vec<String>,
    pub evaluated_checks: Vec<String>,
    pub unavailable_checks: Vec<String>,
    pub missing_limits: Vec<String>,
    pub resolution_mm: f64,
    pub method: String,
    pub assumptions: Vec<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyMotion {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub pins: VerifyPins,
    pub dialect: String,
    pub units: String,
    pub work_offset: String,
    pub total_lines: u32,
    pub executed_blocks: u32,
    pub rapid_moves: u32,
    pub feed_moves: u32,
    pub arc_moves: u32,
    pub tools_used: Vec<u32>,
    pub bounds_min_mm: [f64; 3],
    pub bounds_max_mm: [f64; 3],
    pub max_feed_mm_min: f64,
    pub max_spindle_rpm: f64,
    pub reference_comparison: String,
}

fn safe_label(s: &str, max: usize) -> bool {
    let t = s.trim();
    if t.is_empty() || s.len() > max || s.chars().any(char::is_control) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !lower.contains("..")
        && !lower.contains("http://")
        && !lower.contains("https://")
        && !lower.contains("file://")
        && !s.starts_with('/')
        && !s.contains('\\')
}

/// Check that a 4x4 row-major matrix is a valid right-handed rigid transform
/// (orthonormal upper-left 3x3 with determinant +1, finite translation, bottom row [0,0,0,1]).
pub fn valid_rigid_transform(m: &[f64; 16]) -> bool {
    if !m.iter().all(|v| v.is_finite()) {
        return false;
    }
    if (m[12]).abs() > 1e-6 || (m[13]).abs() > 1e-6 || (m[14]).abs() > 1e-6 || (m[15] - 1.0).abs() > 1e-6 {
        return false;
    }
    let r = [[m[0], m[1], m[2]], [m[4], m[5], m[6]], [m[8], m[9], m[10]]];
    for i in 0..3 {
        for j in 0..3 {
            let dot = r[i][0] * r[j][0] + r[i][1] * r[j][1] + r[i][2] * r[j][2];
            let target = if i == j { 1.0 } else { 0.0 };
            if (dot - target).abs() > 1e-4 {
                return false;
            }
        }
    }
    let det = r[0][0] * (r[1][1] * r[2][2] - r[1][2] * r[2][1])
        - r[0][1] * (r[1][0] * r[2][2] - r[1][2] * r[2][0])
        + r[0][2] * (r[1][0] * r[2][1] - r[1][1] * r[2][0]);
    (det - 1.0).abs() <= 1e-4
}

impl VerifyContext {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > INPUT || !object(data, true) {
            return Err("bad_context");
        }
        let c: Self = serde_json::from_slice(data).map_err(|_| "bad_context")?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || self.kind != "verify-context.v1"
            || !identifier(&self.policy_revision)
            || !identifier(&self.dialect)
            || !matches!(self.units.as_str(), "mm" | "inch")
            || self.required_checks.is_empty()
            || self.required_checks.len() > 32
            || self.optional_checks.len() > 32
        {
            return Err("bad_context");
        }
        for check in [
            "syntax_state",
            "motion_limits",
            "tool_identity",
            "clearance",
            "material_gouge",
            "report_complete",
        ] {
            if !self.required_checks.iter().any(|s| s == check) {
                return Err("bad_context");
            }
        }
        let mut check_ids = BTreeSet::new();
        for id in self.required_checks.iter().chain(self.optional_checks.iter()) {
            if !identifier(id) || !check_ids.insert(id.as_str()) {
                return Err("bad_context");
            }
        }
        if !identifier(&self.operation.job_id)
            || !(1..=9999).contains(&self.operation.op_number)
            || self.operation.process_path != "mfg.cnc.mill.3axis"
            || !identifier(&self.operation.setup_ref)
            || !identifier(&self.operation.setup_revision_id)
        {
            return Err("bad_context");
        }
        if !digest(&self.part.step_sha256)
            || !(1..=INPUT).contains(&self.part.step_bytes)
            || !matches!(self.part.units.as_str(), "mm" | "inch")
            || !self.part.bounds_mm.valid()
            || !safe_label(&self.stock.material, 128)
            || !self.stock.bounds_mm.valid()
        {
            return Err("bad_context");
        }
        if !matches!(self.wcs.code.as_str(), "G54" | "G55" | "G56" | "G57" | "G58" | "G59")
            || !self.wcs.origin_mm.iter().all(|v| v.is_finite())
            || !valid_rigid_transform(&self.wcs.model_to_setup)
            || !valid_rigid_transform(&self.wcs.setup_to_machine)
            || (0..3).any(|i| self.wcs.origin_mm[i] != self.wcs.setup_to_machine[4 * i + 3])
        {
            return Err("bad_context");
        }
        validate_profiles(&self.machine, &self.tools)?;
        let mut fixture_ids = BTreeSet::new();
        for f in &self.fixtures {
            if !identifier(&f.id)
                || !fixture_ids.insert(f.id.as_str())
                || !safe_label(&f.name, 128)
                || !f.bounds_mm.valid()
            {
                return Err("bad_context");
            }
        }
        if !self.clearances.safe_retract_z_mm.is_finite()
            || !self.clearances.min_fixture_clearance_mm.is_finite()
            || self.clearances.min_fixture_clearance_mm < 0.0
            || !self.clearances.max_gouge_mm.is_finite()
            || self.clearances.max_gouge_mm < 0.0
        {
            return Err("bad_context");
        }
        if self.steps.is_empty() || self.steps.len() > 256 {
            return Err("bad_context");
        }
        let mut prev_seq = 0u32;
        for step in &self.steps {
            if step.sequence <= prev_seq
                || !safe_label(&step.name, 128)
                || !matches!(
                    step.strategy.as_str(),
                    "face" | "drill" | "pocket" | "contour" | "chamfer" | "slot"
                )
                || !self.tools.iter().any(|tool| tool.number == step.tool_number)
            {
                return Err("bad_context");
            }
            prev_seq = step.sequence;
        }
        Ok(())
    }
}

impl VerifyReference {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > INPUT || !object(data, true) {
            return Err("bad_reference");
        }
        let r: Self = serde_json::from_slice(data).map_err(|_| "bad_reference")?;
        if r.schema_version != 1
            || r.kind != "verify-reference.v1"
            || !matches!(r.units.as_str(), "mm" | "inch")
            || !r.tolerance_mm.is_finite()
            || r.tolerance_mm <= 0.0
            || !(0..3).all(|i| {
                r.bounds_min_mm[i].is_finite()
                    && r.bounds_max_mm[i].is_finite()
                    && r.bounds_min_mm[i] <= r.bounds_max_mm[i]
            })
        {
            return Err("bad_reference");
        }
        Ok(r)
    }
}

impl VerifyFindings {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        reference_sha: Option<&str>,
        context: &VerifyContext,
        pins: &VerifyPins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY.output || !object(data, true) {
            return Err("invalid_output");
        }
        let f: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if f.schema_version != 1
            || f.kind != "verify.findings.v1"
            || f.program_sha256 != program_sha
            || f.context_sha256 != context_sha
            || f.reference_sha256.as_deref() != reference_sha
            || f.policy_revision != context.policy_revision
            || &f.pins != pins
            || f.checks.is_empty()
        {
            return Err("invalid_output");
        }
        let mut seen = BTreeSet::new();
        let mut any_req_fail = false;
        let mut any_req_unknown = false;
        let mut seen_required = BTreeSet::new();
        let required_set: BTreeSet<&str> = context.required_checks.iter().map(String::as_str).collect();
        let optional_set: BTreeSet<&str> = context.optional_checks.iter().map(String::as_str).collect();
        for c in &f.checks {
            if !identifier(&c.id) || !seen.insert(c.id.as_str()) || c.reason.trim().is_empty() {
                return Err("invalid_output");
            }
            if let (Some(a), Some(b)) = (c.line_start, c.line_end)
                && (a == 0 || b < a)
            {
                return Err("invalid_output");
            }
            let expected_req = if required_set.contains(c.id.as_str()) {
                seen_required.insert(c.id.as_str());
                true
            } else if optional_set.contains(c.id.as_str()) {
                false
            } else {
                return Err("invalid_output");
            };
            if c.required != expected_req {
                return Err("invalid_output");
            }
            if c.required {
                match c.status {
                    VerifyVerdict::Fail => any_req_fail = true,
                    VerifyVerdict::Unknown => any_req_unknown = true,
                    VerifyVerdict::Pass => (),
                }
            }
        }
        if seen_required.len() != required_set.len() {
            return Err("invalid_output");
        }
        let computed = if any_req_fail {
            VerifyVerdict::Fail
        } else if any_req_unknown {
            VerifyVerdict::Unknown
        } else {
            VerifyVerdict::Pass
        };
        if f.verdict != computed {
            return Err("invalid_output");
        }
        Ok(f)
    }
}

impl VerifyCoverage {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        context: &VerifyContext,
        pins: &VerifyPins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY.output || !object(data, true) {
            return Err("invalid_output");
        }
        let c: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if c.schema_version != 1
            || c.kind != "verify.coverage.v1"
            || c.program_sha256 != program_sha
            || c.context_sha256 != context_sha
            || c.policy_revision != context.policy_revision
            || &c.pins != pins
            || c.dialect != context.dialect
            || c.required_checks != context.required_checks
            || c.optional_checks != context.optional_checks
            || !c.resolution_mm.is_finite()
            || c.resolution_mm <= 0.0
            || !identifier(&c.method)
        {
            return Err("invalid_output");
        }
        Ok(c)
    }
}

impl VerifyMotion {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        pins: &VerifyPins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY.output || !object(data, true) {
            return Err("invalid_output");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if m.schema_version != 1
            || m.kind != "verify.motion.v1"
            || m.program_sha256 != program_sha
            || m.context_sha256 != context_sha
            || &m.pins != pins
            || !identifier(&m.dialect)
            || !matches!(m.units.as_str(), "mm" | "inch")
            || m.work_offset.is_empty()
            || !matches!(m.reference_comparison.as_str(), "matched" | "drifted" | "unavailable")
            || !m.max_feed_mm_min.is_finite()
            || !m.max_spindle_rpm.is_finite()
            || !(0..3).all(|i| {
                m.bounds_min_mm[i].is_finite()
                    && m.bounds_max_mm[i].is_finite()
                    && m.bounds_min_mm[i] <= m.bounds_max_mm[i]
            })
        {
            return Err("invalid_output");
        }
        Ok(m)
    }
}

pub mod cli;
pub mod verifier;

fn validate_profiles(machine: &ContextMachine, tools: &[ContextTool]) -> Result<()> {
    if !identifier(&machine.id)
        || !safe_label(&machine.name, 128)
        || machine.process_path != "mfg.cnc.mill.3axis"
    {
        return Err("bad_context");
    }
    if let (Some(lo), Some(hi)) = (machine.travel_min_mm, machine.travel_max_mm) {
        if !(0..3).all(|i| lo[i].is_finite() && hi[i].is_finite() && lo[i] < hi[i]) {
            return Err("bad_context");
        }
    }
    if let Some(f) = machine.max_feed_mm_min
        && (!f.is_finite() || f <= 0.0)
    {
        return Err("bad_context");
    }
    if let Some(s) = machine.max_spindle_rpm
        && (!s.is_finite() || s <= 0.0)
    {
        return Err("bad_context");
    }
    if let Some(h) = machine.home_position_mm
        && !h.iter().all(|v| v.is_finite())
    {
        return Err("bad_context");
    }
    if tools.is_empty() || tools.len() > 256 {
        return Err("bad_context");
    }
    let mut tool_nums = BTreeSet::new();
    for t in tools {
        if !(1..=999).contains(&t.number)
            || !tool_nums.insert(t.number)
            || !safe_label(&t.name, 128)
            || ![t.diameter_mm, t.flute_length_mm, t.stickout_mm, t.holder_diameter_mm, t.holder_length_mm]
                .iter()
                .all(|v| v.is_finite() && *v > 0.0)
            || t.flute_length_mm > t.stickout_mm
        {
            return Err("bad_context");
        }
    }
    Ok(())
}
