//! Typed v1 & v2 contracts, independent verification types, and CAM worker services.
//!
//! All frozen v1 CAM contract structs and validators are re-exported directly from
//! `hiram_wire` (eliminating duplicate contract definitions while preserving 100%
//! backwards-compatible public paths and frozen `SHA256SUMS` conformance).
use hiram_runtime::{Result, protocol::*};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const INPUT: usize = hiram_wire::CAM_MAX_INPUT;
pub const OUTPUT: usize = hiram_wire::CAM_MAX_OUTPUT;
pub const POLICY_MAX_BYTES: usize = MAX_HEADER;
pub const FACE_MAP_MAX_BYTES: usize = 16 << 20;

pub const ANALYZE: Wire = Wire {
    uploads: &[("step", INPUT), ("drawing", INPUT)],
    roles: &["metrics", "features", "glb", "face_map"],
    output: OUTPUT,
};
pub const VERIFY: Wire = Wire {
    uploads: &[("program", INPUT), ("context", INPUT), ("reference", INPUT)],
    roles: &["findings", "coverage", "motion"],
    output: OUTPUT,
};
pub const CAM: Wire = Wire {
    uploads: &[("step", INPUT), ("plan", INPUT)],
    roles: &["program", "setup", "simulation"],
    output: OUTPUT,
};

pub const ANALYZE_V2: Wire = Wire {
    uploads: &[("step", INPUT), ("policy", POLICY_MAX_BYTES)],
    roles: &["report", "glb", "face_map", "stl"],
    output: OUTPUT,
};

pub const VERIFY_V2: Wire = Wire {
    uploads: &[
        ("program", INPUT),
        ("context", INPUT),
        ("policy", POLICY_MAX_BYTES),
        ("mesh", INPUT),
        ("face_map", FACE_MAP_MAX_BYTES),
        ("reference", INPUT),
    ],
    roles: &["findings", "coverage", "motion", "report"],
    output: OUTPUT,
};

// Re-export validated v1 CAM contract types from `hiram_wire` (`WIRE` deduplication).
pub use hiram_wire::{
    AnalysisPins, Blob, BoundsMm, ContextClearances, ContextFixture, ContextMachine,
    ContextOperation, ContextPart, ContextStep, ContextStock, ContextTool, ContextWcs,
    ProgramPins, VerifyCheckResult, VerifyContext, VerifyCoverage, VerifyFindings, VerifyMotion,
    VerifyPins, VerifyReference, VerifyVerdict, valid_rigid_transform, validate_profiles,
};

/// Frozen v1 CAM manifest wrapper backed directly by `hiram_wire::CamManifest`.
/// Preserves the exact public v1 enum shape and `Manifest::wire() -> hiram_runtime::protocol::Wire`.
#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Manifest {
    #[serde(rename = "analyze.v1")]
    Analyze {
        pins: AnalysisPins,
        step: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        drawing: Option<Blob>,
    },
    #[serde(rename = "verify.v1")]
    Verify {
        pins: VerifyPins,
        program: Blob,
        context: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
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

fn optional_blob<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Blob>, D::Error> {
    Blob::deserialize(d).map(Some)
}

impl Manifest {
    fn to_wire_manifest(&self) -> hiram_wire::CamManifest {
        match self {
            Self::Analyze { pins, step, drawing } => hiram_wire::CamManifest::Analyze {
                pins: pins.clone(),
                step: step.clone(),
                drawing: drawing.clone(),
            },
            Self::Verify { pins, program, context, reference } => hiram_wire::CamManifest::Verify {
                pins: pins.clone(),
                program: program.clone(),
                context: context.clone(),
                reference: reference.clone(),
            },
            Self::Program { pins, step, plan, operation, analysis_receipt_sha256 } => {
                hiram_wire::CamManifest::Program {
                    pins: pins.clone(),
                    step: step.clone(),
                    plan: plan.clone(),
                    operation: operation.clone(),
                    analysis_receipt_sha256: analysis_receipt_sha256.clone(),
                }
            }
        }
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let parsed = hiram_wire::CamManifest::parse(data)?;
        #[allow(unreachable_patterns)]
        match parsed {
            hiram_wire::CamManifest::Analyze { pins, step, drawing } => {
                Ok(Self::Analyze { pins, step, drawing })
            }
            hiram_wire::CamManifest::Verify { pins, program, context, reference } => {
                Ok(Self::Verify { pins, program, context, reference })
            }
            hiram_wire::CamManifest::Program {
                pins,
                step,
                plan,
                operation,
                analysis_receipt_sha256,
            } => Ok(Self::Program { pins, step, plan, operation, analysis_receipt_sha256 }),
            _ => Err("unsupported_capability"),
        }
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
    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        self.to_wire_manifest().verify(data, job)
    }

    /// Verify any terminal receipt (`succeeded`, `failed`, or `cancelled`), enforcing
    /// zero artifacts on non-success and null pins on pre-admission cancellation.
    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        self.to_wire_manifest().verify_terminal(data, job)
    }
}

// ---------------------------------------------------------------------------
// Wave 2A v2 contracts (`analyze.v2`, `verify.v2`)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisV2Pins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
    pub occt_fp_sha256: String,
}

impl AnalysisV2Pins {
    pub fn valid(&self) -> bool {
        [&self.worker_sha256, &self.brep_pack_sha256, &self.occt_fp_sha256]
            .iter()
            .all(|s| digest(s))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Pins {
    pub worker_sha256: String,
    pub interpreter_sha256: String,
    pub cvm_ir_sha256: String,
    pub rules_sha256: String,
    pub simulator_sha256: String,
    pub machine_sha256: String,
    pub tool_library_sha256: String,
}

impl VerifyV2Pins {
    pub fn valid(&self) -> bool {
        [
            &self.worker_sha256,
            &self.interpreter_sha256,
            &self.cvm_ir_sha256,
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
pub struct AnalyzeV2Manifest {
    pub kind: String,
    pub pins: AnalysisV2Pins,
    pub step: Blob,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub policy: Option<Blob>,
}

impl AnalyzeV2Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "analyze.v2" || !m.pins.valid() {
            return Err("bad_manifest");
        }
        if !digest(&m.step.sha256) || !(1..=INPUT).contains(&m.step.bytes) {
            return Err("bad_manifest");
        }
        let mut total = m.step.bytes;
        if let Some(p) = &m.policy {
            if !digest(&p.sha256) || !(1..=POLICY_MAX_BYTES).contains(&p.bytes) {
                return Err("bad_manifest");
            }
            total = total.checked_add(p.bytes).ok_or("bad_manifest")?;
        }
        if total > INPUT {
            return Err("bad_manifest");
        }
        Ok(m)
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        verify_v2_receipt(
            data,
            job,
            "analyze.v2",
            ANALYZE_V2,
            false,
            |raw| serde_json::from_str::<AnalysisV2Pins>(raw).is_ok_and(|p| p == self.pins),
        )
    }

    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        verify_v2_receipt(
            data,
            job,
            "analyze.v2",
            ANALYZE_V2,
            true,
            |raw| serde_json::from_str::<AnalysisV2Pins>(raw).is_ok_and(|p| p == self.pins),
        )
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OccurrenceDensityDto {
    pub occurrence_id: u32,
    pub density_g_per_mm3: f64,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum DensitySpecDto {
    Uniform {
        #[serde(rename = "densityGPerMm3")]
        density_g_per_mm3: f64,
        source: String,
    },
    PerOccurrence {
        occurrences: Vec<OccurrenceDensityDto>,
        source: String,
    },
}

impl DensitySpecDto {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Uniform { density_g_per_mm3, source } => {
                if source.trim().is_empty()
                    || !density_g_per_mm3.is_finite()
                    || *density_g_per_mm3 <= 0.0
                {
                    return Err("bad_density");
                }
                Ok(())
            }
            Self::PerOccurrence { occurrences, source } => {
                if source.trim().is_empty() || occurrences.is_empty() || occurrences.len() > 10_000
                {
                    return Err("bad_density");
                }
                let mut seen = BTreeSet::new();
                for o in occurrences {
                    if !seen.insert(o.occurrence_id)
                        || !o.density_g_per_mm3.is_finite()
                        || o.density_g_per_mm3 <= 0.0
                    {
                        return Err("bad_density");
                    }
                }
                Ok(())
            }
        }
    }
}

fn default_stl_chord_mm() -> f64 {
    0.005
}

fn default_true() -> bool {
    true
}

fn default_coincident_policy() -> String {
    "occurrence_sum".to_owned()
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalyzeV2Policy {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default = "default_stl_chord_mm")]
    pub stl_chord_mm: f64,
    #[serde(default = "default_true")]
    pub require_closed_solid: bool,
    #[serde(default = "default_coincident_policy")]
    pub coincident_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<DensitySpecDto>,
}

impl Default for AnalyzeV2Policy {
    fn default() -> Self {
        Self {
            schema_version: 1,
            kind: "analyze-v2-policy.v1".to_owned(),
            stl_chord_mm: 0.005,
            require_closed_solid: true,
            coincident_policy: "occurrence_sum".to_owned(),
            density: None,
        }
    }
}

impl AnalyzeV2Policy {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > POLICY_MAX_BYTES || !object(data, true) {
            return Err("bad_policy");
        }
        // Inspect `density` specifically when present so missing/malformed density fields
        // surface typed `bad_density` instead of generic `bad_policy`.
        let raw_val: Value = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        if let Some(d_val) = raw_val.get("density")
            && !d_val.is_null()
        {
            let dto: DensitySpecDto =
                serde_json::from_value(d_val.clone()).map_err(|_| "bad_density")?;
            dto.validate()?;
        }
        let policy: Self = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        if policy.schema_version != 1
            || policy.kind != "analyze-v2-policy.v1"
            || policy.coincident_policy != "occurrence_sum"
            || !policy.stl_chord_mm.is_finite()
            || policy.stl_chord_mm <= 0.0
            || policy.stl_chord_mm > 0.005
        {
            return Err("bad_policy");
        }
        if let Some(d) = &policy.density {
            d.validate()?;
        }
        Ok(policy)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Manifest {
    pub kind: String,
    pub pins: VerifyV2Pins,
    pub program: Blob,
    pub context: Blob,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub policy: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub mesh: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub face_map: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub reference: Option<Blob>,
}

impl VerifyV2Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "verify.v2" || !m.pins.valid() {
            return Err("bad_manifest");
        }
        if m.face_map.is_some() && m.mesh.is_none() {
            return Err("bad_manifest");
        }
        let mut total = 0usize;
        for (blob, cap) in [
            (Some(&m.program), INPUT),
            (Some(&m.context), INPUT),
            (m.policy.as_ref(), POLICY_MAX_BYTES),
            (m.mesh.as_ref(), INPUT),
            (m.face_map.as_ref(), FACE_MAP_MAX_BYTES),
            (m.reference.as_ref(), INPUT),
        ] {
            if let Some(b) = blob {
                if !digest(&b.sha256) || !(1..=cap).contains(&b.bytes) {
                    return Err("bad_manifest");
                }
                total = total.checked_add(b.bytes).ok_or("bad_manifest")?;
            }
        }
        if total > INPUT {
            return Err("bad_manifest");
        }
        Ok(m)
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        verify_v2_receipt(
            data,
            job,
            "verify.v2",
            VERIFY_V2,
            false,
            |raw| serde_json::from_str::<VerifyV2Pins>(raw).is_ok_and(|p| p == self.pins),
        )
    }

    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        verify_v2_receipt(
            data,
            job,
            "verify.v2",
            VERIFY_V2,
            true,
            |raw| serde_json::from_str::<VerifyV2Pins>(raw).is_ok_and(|p| p == self.pins),
        )
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Policy {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default = "verifier::dialect::ControllerPolicy::linuxcnc_default")]
    pub controller_policy: verifier::dialect::ControllerPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dexel_pitch_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reference: Option<verifier::model::ModelReference>,
}

impl Default for VerifyV2Policy {
    fn default() -> Self {
        Self {
            schema_version: 1,
            kind: "verify-v2-policy.v1".to_owned(),
            controller_policy: verifier::dialect::ControllerPolicy::linuxcnc_default(),
            dexel_pitch_mm: None,
            model_reference: None,
        }
    }
}

impl VerifyV2Policy {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > POLICY_MAX_BYTES || !object(data, true) {
            return Err("bad_policy");
        }
        let p: Self = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        if p.schema_version != 1
            || p.kind != "verify-v2-policy.v1"
            || p.controller_policy.policy_version != verifier::dialect::DEFAULT_POLICY_VERSION
            || !p.controller_policy.chip_break_retract_mm.is_finite()
            || p.controller_policy.chip_break_retract_mm < 0.0
            || !(1..=100_000).contains(&p.controller_policy.max_cycle_pecks)
            || !p
                .controller_policy
                .tool_length_offsets_mm
                .values()
                .all(|v| v.is_finite())
            || !p
                .controller_policy
                .work_offsets
                .values()
                .all(valid_rigid_transform)
        {
            return Err("bad_policy");
        }
        if let Some(pitch) = p.dexel_pitch_mm
            && (!pitch.is_finite() || pitch <= 0.0)
        {
            return Err("bad_policy");
        }
        if let Some(mr) = &p.model_reference {
            if mr.fidelity != verifier::model::SurfaceFidelity::CertifiedMesh {
                return Err("preview_only_model");
            }
            if !digest(&mr.step_sha256)
                || mr.step_bytes == 0
                || !mr.eps_chord_mm.is_finite()
                || mr.eps_chord_mm < 0.0
                || !valid_rigid_transform(&mr.model_to_setup)
            {
                return Err("invalid_model_reference");
            }
            if let Some(g) = &mr.glb_sha256
                && !digest(g)
            {
                return Err("invalid_model_reference");
            }
        }
        Ok(p)
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Findings {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    pub pins: VerifyV2Pins,
    pub dialect: String,
    pub verdict: VerifyVerdict,
    pub checks: Vec<VerifyCheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_witness: Option<verifier::model::MeshContactWitness>,
    pub authorizes_production: bool,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Coverage {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub pins: VerifyV2Pins,
    pub dialect: String,
    pub required_checks: Vec<String>,
    pub evaluated_checks: Vec<String>,
    pub unavailable_checks: Vec<String>,
    pub dexel_checked: bool,
    pub model_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eps_chord_mm: Option<f64>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Motion {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub pins: VerifyV2Pins,
    pub ir_version: u32,
    pub dialect: String,
    pub cvm: verifier::dialect::CvmProgramSummary,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Report {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    pub pins: VerifyV2Pins,
    pub ir_version: u32,
    pub dialect: String,
    pub policy_version: u32,
    pub verdict: VerifyVerdict,
    pub checks: Vec<VerifyCheckResult>,
    pub cvm: verifier::dialect::CvmProgramSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_witness: Option<verifier::model::MeshContactWitness>,
    pub dexel_checked: bool,
    pub model_checked: bool,
    pub authorizes_production: bool,
}

impl VerifyV2Findings {
    #[allow(clippy::too_many_arguments)]
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        mesh_sha: Option<&str>,
        policy_sha: Option<&str>,
        reference_sha: Option<&str>,
        pins: &VerifyV2Pins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY_V2.output || !object(data, true) {
            return Err("invalid_output");
        }
        let f: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if f.schema_version != 2
            || f.kind != "verify.findings.v2"
            || f.program_sha256 != program_sha
            || f.context_sha256 != context_sha
            || f.mesh_sha256.as_deref() != mesh_sha
            || f.policy_sha256.as_deref() != policy_sha
            || f.reference_sha256.as_deref() != reference_sha
            || &f.pins != pins
            || f.authorizes_production
            || f.checks.is_empty()
        {
            return Err("invalid_output");
        }
        let computed = if f.checks.iter().any(|c| c.status == VerifyVerdict::Fail) {
            VerifyVerdict::Fail
        } else if f.checks.iter().any(|c| c.status == VerifyVerdict::Unknown) {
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

impl VerifyV2Coverage {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        pins: &VerifyV2Pins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY_V2.output || !object(data, true) {
            return Err("invalid_output");
        }
        let c: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if c.schema_version != 2
            || c.kind != "verify.coverage.v2"
            || c.program_sha256 != program_sha
            || c.context_sha256 != context_sha
            || &c.pins != pins
        {
            return Err("invalid_output");
        }
        Ok(c)
    }
}

impl VerifyV2Motion {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        pins: &VerifyV2Pins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY_V2.output || !object(data, true) {
            return Err("invalid_output");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if m.schema_version != 2
            || m.kind != "verify.motion.v2"
            || m.program_sha256 != program_sha
            || m.context_sha256 != context_sha
            || &m.pins != pins
            || m.ir_version != verifier::dialect::CVM_IR_VERSION
        {
            return Err("invalid_output");
        }
        Ok(m)
    }
}

impl VerifyV2Report {
    pub fn parse_and_check(
        data: &[u8],
        program_sha: &str,
        context_sha: &str,
        pins: &VerifyV2Pins,
    ) -> Result<Self> {
        if data.is_empty() || data.len() > VERIFY_V2.output || !object(data, true) {
            return Err("invalid_output");
        }
        let r: Self = serde_json::from_slice(data).map_err(|_| "invalid_output")?;
        if r.schema_version != 2
            || r.kind != "verify.report.v2"
            || r.program_sha256 != program_sha
            || r.context_sha256 != context_sha
            || &r.pins != pins
            || r.authorizes_production
            || r.ir_version != verifier::dialect::CVM_IR_VERSION
        {
            return Err("invalid_output");
        }
        Ok(r)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct V2Receipt<'a> {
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

fn verify_v2_receipt(
    data: &[u8],
    job: &Value,
    expected_kind: &str,
    wire: Wire,
    allow_non_success: bool,
    pins_match: impl Fn(&str) -> bool,
) -> Result<()> {
    if data.len() > MAX_HEADER || !object(data, true) {
        return Err("bad_receipt");
    }
    let r: V2Receipt<'_> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
    if r.v != 1
        || r.kind != expected_kind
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
    match r.state.as_str() {
        "succeeded" => {
            if r.code != "ok" || r.execution == 0 || !pins_match(r.pins.get()) {
                return Err("bad_receipt");
            }
            let artifacts: Vec<Artifact> = r
                .artifacts
                .into_iter()
                .map(|raw| {
                    if !raw.get().starts_with('{') {
                        return Err("invalid_output");
                    }
                    serde_json::from_str(raw.get()).map_err(|_| "invalid_output")
                })
                .collect::<Result<Vec<_>>>()?;
            wire.artifacts(&artifacts)
        }
        "failed" if allow_non_success => {
            if r.code == "ok"
                || r.code == "cancelled"
                || !identifier(&r.code)
                || r.execution == 0
                || !r.artifacts.is_empty()
                || !pins_match(r.pins.get())
            {
                return Err("bad_receipt");
            }
            Ok(())
        }
        "cancelled" if allow_non_success => {
            if r.code != "cancelled" || !r.artifacts.is_empty() {
                return Err("bad_receipt");
            }
            if r.execution == 0 {
                if r.pins.get() != "null" && !pins_match(r.pins.get()) {
                    return Err("bad_receipt");
                }
                if job["revision"].as_u64() == Some(1) && r.pins.get() != "null" {
                    return Err("bad_receipt");
                }
            } else if !pins_match(r.pins.get()) {
                return Err("bad_receipt");
            }
            Ok(())
        }
        _ => Err("bad_receipt"),
    }
}

pub mod cam_gen;
pub mod cli;
pub mod fdm_plan;
pub mod notices;
pub mod slice_brep;
pub mod verifier;
