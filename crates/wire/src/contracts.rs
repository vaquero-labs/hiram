//! Frozen v1 profile contracts (`slice.v1`, `analyze.v1`, `verify.v1`, `cam.v1`)
//! and Wave 2 profile contracts (`analyze.v2`, `verify.v2`, `verify-fdm.v1`).
use crate::Result;
use crate::envelope::{Artifact, RawContract, Wire};
use crate::validate::{MAX_HEADER, checked_aggregate_bytes, digest, identifier, object, safe_label};
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::collections::BTreeSet;

pub const SLICE_MAX_INPUT: usize = 4 << 20;
pub const SLICE_MAX_OUTPUT: usize = 32 << 20;
pub const CAM_MAX_INPUT: usize = 64 << 20;
pub const CAM_MAX_OUTPUT: usize = 128 << 20;
pub const VERIFY_FDM_MAX_INPUT: usize = 32 << 20;
pub const VERIFY_FDM_MAX_OUTPUT: usize = 32 << 20;

pub const SLICE: Wire = Wire {
    uploads: &[("project", SLICE_MAX_INPUT)],
    roles: &["sliced_package", "report"],
    output: SLICE_MAX_OUTPUT,
};

pub const ANALYZE: Wire = Wire {
    uploads: &[("step", CAM_MAX_INPUT), ("drawing", CAM_MAX_INPUT)],
    roles: &["metrics", "features", "glb", "face_map"],
    output: CAM_MAX_OUTPUT,
};

pub const ANALYZE_V2: Wire = Wire {
    uploads: &[("step", CAM_MAX_INPUT), ("policy", MAX_HEADER)],
    roles: &["report", "glb", "face_map", "stl"],
    output: CAM_MAX_OUTPUT,
};

pub const VERIFY: Wire = Wire {
    uploads: &[
        ("program", CAM_MAX_INPUT),
        ("context", CAM_MAX_INPUT),
        ("reference", CAM_MAX_INPUT),
    ],
    roles: &["findings", "coverage", "motion"],
    output: CAM_MAX_OUTPUT,
};

pub const VERIFY_V2: Wire = Wire {
    uploads: &[
        ("program", CAM_MAX_INPUT),
        ("context", CAM_MAX_INPUT),
        ("policy", MAX_HEADER),
        ("mesh", CAM_MAX_INPUT),
        ("face_map", 16 << 20),
        ("reference", CAM_MAX_INPUT),
    ],
    roles: &["findings", "coverage", "motion", "report"],
    output: CAM_MAX_OUTPUT,
};

pub const VERIFY_FDM: Wire = Wire {
    uploads: &[
        ("gcode", VERIFY_FDM_MAX_INPUT),
        ("package", VERIFY_FDM_MAX_INPUT),
        ("policy", MAX_HEADER),
        ("reference", VERIFY_FDM_MAX_INPUT),
    ],
    roles: &["findings", "report"],
    output: VERIFY_FDM_MAX_OUTPUT,
};

pub const VERIFY_FDM_V2: Wire = Wire {
    uploads: &[
        ("gcode", VERIFY_FDM_MAX_INPUT),
        ("package", VERIFY_FDM_MAX_INPUT),
        ("bgcode", VERIFY_FDM_MAX_INPUT),
        ("policy", MAX_HEADER),
        ("cad_spec", VERIFY_FDM_MAX_INPUT),
        ("reference", VERIFY_FDM_MAX_INPUT),
    ],
    roles: &["findings", "canonical", "telemetry"],
    output: VERIFY_FDM_MAX_OUTPUT,
};

pub const CAM: Wire = Wire {
    uploads: &[("step", CAM_MAX_INPUT), ("plan", CAM_MAX_INPUT)],
    roles: &["program", "setup", "simulation"],
    output: CAM_MAX_OUTPUT,
};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SlicePins {
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
}

impl SlicePins {
    pub fn valid(&self) -> bool {
        [&self.worker_sha256, &self.pack_sha256, &self.profiles_sha256]
            .iter()
            .all(|s| digest(s))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceManifest {
    pub kind: String,
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
    pub plan_sha256: String,
    pub project: Blob,
    pub plate: u8,
}

impl SliceManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "slice.v1"
            || m.plate != 1
            || ![
                &m.worker_sha256,
                &m.pack_sha256,
                &m.profiles_sha256,
                &m.plan_sha256,
                &m.project.sha256,
            ]
            .iter()
            .all(|s| digest(s))
        {
            return Err("bad_manifest");
        }
        checked_aggregate_bytes(&[m.project.bytes], SLICE_MAX_INPUT).map_err(|_| "bad_manifest")?;
        Ok(m)
    }

    pub fn parse_raw(data: &[u8]) -> Result<RawContract<Self>> {
        let parsed = Self::parse(data)?;
        Ok(RawContract::new(data.to_vec(), parsed))
    }

    pub fn pins(&self) -> SlicePins {
        SlicePins {
            worker_sha256: self.worker_sha256.clone(),
            pack_sha256: self.pack_sha256.clone(),
            profiles_sha256: self.profiles_sha256.clone(),
        }
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        if r.state != "succeeded" || r.code != "ok" || r.execution == 0 {
            return Err("bad_receipt");
        }
        if !self.pins_match(&r) {
            return Err("bad_receipt");
        }
        let artifacts = parse_artifacts(r.artifacts)?;
        SLICE.artifacts(&artifacts)
    }

    /// Verify any terminal `slice.v1` receipt (`succeeded`, `failed`, or `cancelled`),
    /// enforcing zero artifacts on non-success and null pins on pre-admission cancellation.
    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        match r.state.as_str() {
            "succeeded" => {
                if r.code != "ok" || r.execution == 0 || !self.pins_match(&r) {
                    return Err("bad_receipt");
                }
                let artifacts = parse_artifacts(r.artifacts)?;
                SLICE.artifacts(&artifacts)
            }
            "failed" => {
                if r.code == "ok"
                    || r.code == "cancelled"
                    || !identifier(&r.code)
                    || r.execution == 0
                    || !r.artifacts.is_empty()
                    || !self.pins_match(&r)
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
                    let all_null = r.worker_sha256.is_none()
                        && r.pack_sha256.is_none()
                        && r.profiles_sha256.is_none();
                    if !all_null && !self.pins_match(&r) {
                        return Err("bad_receipt");
                    }
                    if job["revision"].as_u64() == Some(1) && !all_null {
                        return Err("bad_receipt");
                    }
                } else if !self.pins_match(&r) {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            _ => Err("bad_receipt"),
        }
    }

    fn pins_match(&self, r: &SliceReceipt<'_>) -> bool {
        r.worker_sha256.as_deref() == Some(self.worker_sha256.as_str())
            && r.pack_sha256.as_deref() == Some(self.pack_sha256.as_str())
            && r.profiles_sha256.as_deref() == Some(self.profiles_sha256.as_str())
    }

    fn verify_common<'a>(&self, data: &'a [u8], job: &Value) -> Result<SliceReceipt<'a>> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: SliceReceipt<'a> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
        if r.v != 1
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SliceReceipt<'a> {
    v: u8,
    authority: String,
    key: String,
    job_id: String,
    manifest_sha256: String,
    state: String,
    execution: u32,
    code: String,
    worker_sha256: Option<String>,
    pack_sha256: Option<String>,
    profiles_sha256: Option<String>,
    finished_at: String,
    #[serde(borrow)]
    artifacts: Vec<&'a RawValue>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisPins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
}

impl AnalysisPins {
    pub fn valid(&self) -> bool {
        digest(&self.worker_sha256) && digest(&self.brep_pack_sha256)
    }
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
pub struct VerifyFdmPins {
    pub worker_sha256: String,
    pub interpreter_sha256: String,
    pub rules_sha256: String,
}

impl VerifyFdmPins {
    pub fn valid(&self) -> bool {
        [&self.worker_sha256, &self.interpreter_sha256, &self.rules_sha256]
            .iter()
            .all(|s| digest(s))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmV2Pins {
    pub worker_sha256: String,
    pub interpreter_sha256: String,
    pub rules_sha256: String,
    pub kernel_abi_sha256: String,
}

impl VerifyFdmV2Pins {
    pub fn valid(&self) -> bool {
        [
            &self.worker_sha256,
            &self.interpreter_sha256,
            &self.rules_sha256,
            &self.kernel_abi_sha256,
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

impl ProgramPins {
    pub fn valid(&self) -> bool {
        [
            &self.worker_sha256,
            &self.brep_pack_sha256,
            &self.cam_pack_sha256,
            &self.post_pack_sha256,
            &self.kinematics_sha256,
            &self.tool_library_sha256,
        ]
        .iter()
        .all(|s| digest(s))
    }
}

fn optional_blob<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Blob>, D::Error> {
    Blob::deserialize(d).map(Some)
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum CamManifest {
    #[serde(rename = "analyze.v1")]
    Analyze {
        pins: AnalysisPins,
        step: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        drawing: Option<Blob>,
    },
    #[serde(rename = "analyze.v2")]
    AnalyzeV2 {
        pins: AnalysisV2Pins,
        step: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        policy: Option<Blob>,
    },
    #[serde(rename = "verify.v1")]
    Verify {
        pins: VerifyPins,
        program: Blob,
        context: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        reference: Option<Blob>,
    },
    #[serde(rename = "verify.v2")]
    VerifyV2 {
        pins: VerifyV2Pins,
        program: Blob,
        context: Blob,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        policy: Option<Blob>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
        mesh: Option<Blob>,
        #[serde(
            rename = "faceMap",
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional_blob"
        )]
        face_map: Option<Blob>,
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

impl CamManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        let inputs: Vec<&Blob> = match &m {
            Self::Analyze { pins, step, drawing } => {
                if !pins.valid() {
                    return Err("bad_manifest");
                }
                [Some(step), drawing.as_ref()].into_iter().flatten().collect()
            }
            Self::AnalyzeV2 { pins, step, policy } => {
                if !pins.valid() {
                    return Err("bad_manifest");
                }
                if let Some(p) = policy
                    && p.bytes > MAX_HEADER
                {
                    return Err("bad_manifest");
                }
                [Some(step), policy.as_ref()].into_iter().flatten().collect()
            }
            Self::Verify { pins, program, context, reference } => {
                if !pins.valid() {
                    return Err("bad_manifest");
                }
                [Some(program), Some(context), reference.as_ref()]
                    .into_iter()
                    .flatten()
                    .collect()
            }
            Self::VerifyV2 { pins, program, context, policy, mesh, face_map, reference } => {
                if !pins.valid() {
                    return Err("bad_manifest");
                }
                if let Some(p) = policy
                    && p.bytes > MAX_HEADER
                {
                    return Err("bad_manifest");
                }
                if let Some(fm) = face_map
                    && fm.bytes > (16 << 20)
                {
                    return Err("bad_manifest");
                }
                [
                    Some(program),
                    Some(context),
                    policy.as_ref(),
                    mesh.as_ref(),
                    face_map.as_ref(),
                    reference.as_ref(),
                ]
                .into_iter()
                .flatten()
                .collect()
            }
            Self::Program { pins, step, plan, operation, analysis_receipt_sha256 } => {
                if !identifier(operation) || !pins.valid() || !digest(analysis_receipt_sha256) {
                    return Err("bad_manifest");
                }
                vec![step, plan]
            }
        };
        let mut sizes = Vec::with_capacity(inputs.len());
        for input in inputs {
            if !digest(&input.sha256) {
                return Err("bad_manifest");
            }
            sizes.push(input.bytes);
        }
        checked_aggregate_bytes(&sizes, CAM_MAX_INPUT).map_err(|_| "bad_manifest")?;
        Ok(m)
    }

    pub fn parse_raw(data: &[u8]) -> Result<RawContract<Self>> {
        let parsed = Self::parse(data)?;
        Ok(RawContract::new(data.to_vec(), parsed))
    }

    pub fn wire(&self) -> Wire {
        match self {
            Self::Analyze { .. } => ANALYZE,
            Self::AnalyzeV2 { .. } => ANALYZE_V2,
            Self::Verify { .. } => VERIFY,
            Self::VerifyV2 { .. } => VERIFY_V2,
            Self::Program { .. } => CAM,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Analyze { .. } => "analyze.v1",
            Self::AnalyzeV2 { .. } => "analyze.v2",
            Self::Verify { .. } => "verify.v1",
            Self::VerifyV2 { .. } => "verify.v2",
            Self::Program { .. } => "cam.v1",
        }
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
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

    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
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
            Self::Analyze { pins, .. } => {
                serde_json::from_str::<AnalysisPins>(raw).is_ok_and(|p| &p == pins)
            }
            Self::AnalyzeV2 { pins, .. } => {
                serde_json::from_str::<AnalysisV2Pins>(raw).is_ok_and(|p| &p == pins)
            }
            Self::Verify { pins, .. } => {
                serde_json::from_str::<VerifyPins>(raw).is_ok_and(|p| &p == pins)
            }
            Self::VerifyV2 { pins, .. } => {
                serde_json::from_str::<VerifyV2Pins>(raw).is_ok_and(|p| &p == pins)
            }
            Self::Program { pins, .. } => {
                serde_json::from_str::<ProgramPins>(raw).is_ok_and(|p| &p == pins)
            }
        }
    }

    fn verify_common<'a>(&self, data: &'a [u8], job: &Value) -> Result<CamReceipt<'a>> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: CamReceipt<'a> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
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

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmManifest {
    pub kind: String,
    pub pins: VerifyFdmPins,
    pub policy: Blob,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub gcode: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub package: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub reference: Option<Blob>,
}

impl VerifyFdmManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "verify-fdm.v1"
            || !m.pins.valid()
            || (m.gcode.is_some() == m.package.is_some())
            || m.policy.bytes > MAX_HEADER
        {
            return Err("bad_manifest");
        }
        let inputs: Vec<&Blob> = [
            Some(&m.policy),
            m.gcode.as_ref(),
            m.package.as_ref(),
            m.reference.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let mut sizes = Vec::with_capacity(inputs.len());
        for input in inputs {
            if !digest(&input.sha256) {
                return Err("bad_manifest");
            }
            sizes.push(input.bytes);
        }
        checked_aggregate_bytes(&sizes, VERIFY_FDM_MAX_INPUT).map_err(|_| "bad_manifest")?;
        Ok(m)
    }

    pub fn parse_raw(data: &[u8]) -> Result<RawContract<Self>> {
        let parsed = Self::parse(data)?;
        Ok(RawContract::new(data.to_vec(), parsed))
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        if r.state != "succeeded" || r.code != "ok" || r.execution == 0 {
            return Err("bad_receipt");
        }
        if !self.pins_match(r.pins.get()) {
            return Err("bad_receipt");
        }
        let artifacts = parse_artifacts(r.artifacts)?;
        VERIFY_FDM.artifacts(&artifacts)
    }

    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        match r.state.as_str() {
            "succeeded" => {
                if r.code != "ok" || r.execution == 0 || !self.pins_match(r.pins.get()) {
                    return Err("bad_receipt");
                }
                let artifacts = parse_artifacts(r.artifacts)?;
                VERIFY_FDM.artifacts(&artifacts)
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
        raw.starts_with('{')
            && serde_json::from_str::<VerifyFdmPins>(raw).is_ok_and(|p| p == self.pins)
    }

    fn verify_common<'a>(&self, data: &'a [u8], job: &Value) -> Result<CamReceipt<'a>> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: CamReceipt<'a> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
        if r.v != 1
            || r.kind != "verify-fdm.v1"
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

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmV2Manifest {
    pub kind: String,
    pub pins: VerifyFdmV2Pins,
    pub policy: Blob,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub gcode: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub package: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub bgcode: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub cad_spec: Option<Blob>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub reference: Option<Blob>,
}

impl VerifyFdmV2Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "verify-fdm.v2" || !m.pins.valid() || m.policy.bytes > MAX_HEADER {
            return Err("bad_manifest");
        }
        let primary_count =
            usize::from(m.gcode.is_some()) + usize::from(m.package.is_some()) + usize::from(m.bgcode.is_some());
        if primary_count != 1 {
            return Err("bad_manifest");
        }
        let inputs: Vec<&Blob> = [
            Some(&m.policy),
            m.gcode.as_ref(),
            m.package.as_ref(),
            m.bgcode.as_ref(),
            m.cad_spec.as_ref(),
            m.reference.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let mut sizes = Vec::with_capacity(inputs.len());
        for input in inputs {
            if !digest(&input.sha256) {
                return Err("bad_manifest");
            }
            sizes.push(input.bytes);
        }
        checked_aggregate_bytes(&sizes, VERIFY_FDM_MAX_INPUT).map_err(|_| "bad_manifest")?;
        Ok(m)
    }

    pub fn parse_raw(data: &[u8]) -> Result<RawContract<Self>> {
        let parsed = Self::parse(data)?;
        Ok(RawContract::new(data.to_vec(), parsed))
    }

    pub fn verify(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        if r.state != "succeeded" || r.code != "ok" || r.execution == 0 {
            return Err("bad_receipt");
        }
        if !self.pins_match(r.pins.get()) {
            return Err("bad_receipt");
        }
        let artifacts = parse_artifacts(r.artifacts)?;
        VERIFY_FDM_V2.artifacts(&artifacts)
    }

    pub fn verify_terminal(&self, data: &[u8], job: &Value) -> Result<()> {
        let r = self.verify_common(data, job)?;
        match r.state.as_str() {
            "succeeded" => {
                if r.code != "ok" || r.execution == 0 || !self.pins_match(r.pins.get()) {
                    return Err("bad_receipt");
                }
                let artifacts = parse_artifacts(r.artifacts)?;
                VERIFY_FDM_V2.artifacts(&artifacts)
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
        raw.starts_with('{')
            && serde_json::from_str::<VerifyFdmV2Pins>(raw).is_ok_and(|p| p == self.pins)
    }

    fn verify_common<'a>(&self, data: &'a [u8], job: &Value) -> Result<CamReceipt<'a>> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: CamReceipt<'a> = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
        if r.v != 1
            || r.kind != "verify-fdm.v2"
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

/// Unified manifest parser supporting all v1 and Wave 2 job kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyManifest {
    Slice(SliceManifest),
    Cam(CamManifest),
    VerifyFdm(VerifyFdmManifest),
    VerifyFdmV2(VerifyFdmV2Manifest),
}

impl AnyManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if let Ok(slice) = SliceManifest::parse(data) {
            return Ok(Self::Slice(slice));
        }
        if let Ok(fdm) = VerifyFdmManifest::parse(data) {
            return Ok(Self::VerifyFdm(fdm));
        }
        if let Ok(fdm_v2) = VerifyFdmV2Manifest::parse(data) {
            return Ok(Self::VerifyFdmV2(fdm_v2));
        }
        CamManifest::parse(data).map(Self::Cam)
    }

    pub fn wire(&self) -> Wire {
        match self {
            Self::Slice(_) => SLICE,
            Self::Cam(m) => m.wire(),
            Self::VerifyFdm(_) => VERIFY_FDM,
            Self::VerifyFdmV2(_) => VERIFY_FDM_V2,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Slice(_) => "slice.v1",
            Self::Cam(m) => m.kind_name(),
            Self::VerifyFdm(_) => "verify-fdm.v1",
            Self::VerifyFdmV2(_) => "verify-fdm.v2",
        }
    }

    pub fn verify_success(&self, receipt_bytes: &[u8], job: &Value) -> Result<()> {
        match self {
            Self::Slice(m) => m.verify(receipt_bytes, job),
            Self::Cam(m) => m.verify(receipt_bytes, job),
            Self::VerifyFdm(m) => m.verify(receipt_bytes, job),
            Self::VerifyFdmV2(m) => m.verify(receipt_bytes, job),
        }
    }

    pub fn verify_terminal(&self, receipt_bytes: &[u8], job: &Value) -> Result<()> {
        match self {
            Self::Slice(m) => m.verify_terminal(receipt_bytes, job),
            Self::Cam(m) => m.verify_terminal(receipt_bytes, job),
            Self::VerifyFdm(m) => m.verify_terminal(receipt_bytes, job),
            Self::VerifyFdmV2(m) => m.verify_terminal(receipt_bytes, job),
        }
    }
}

fn parse_artifacts(raws: Vec<&RawValue>) -> Result<Vec<Artifact>> {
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
struct CamReceipt<'a> {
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
    pins: &'a RawValue,
    finished_at: String,
    #[serde(borrow)]
    artifacts: Vec<&'a RawValue>,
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
        (0..3).all(|i| {
            self.min[i].is_finite() && self.max[i].is_finite() && self.min[i] <= self.max[i]
        })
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

/// Check that a 4x4 row-major matrix is a valid right-handed rigid transform.
pub fn valid_rigid_transform(m: &[f64; 16]) -> bool {
    if !m.iter().all(|v| v.is_finite()) {
        return false;
    }
    if (m[12]).abs() > 1e-6
        || (m[13]).abs() > 1e-6
        || (m[14]).abs() > 1e-6
        || (m[15] - 1.0).abs() > 1e-6
    {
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

pub fn validate_profiles(machine: &ContextMachine, tools: &[ContextTool]) -> Result<()> {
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
            || ![
                t.diameter_mm,
                t.flute_length_mm,
                t.stickout_mm,
                t.holder_diameter_mm,
                t.holder_length_mm,
            ]
            .iter()
            .all(|v| v.is_finite() && *v > 0.0)
            || t.flute_length_mm > t.stickout_mm
        {
            return Err("bad_context");
        }
    }
    Ok(())
}

impl VerifyContext {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > CAM_MAX_INPUT || !object(data, true) {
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
            || !(1..=CAM_MAX_INPUT).contains(&self.part.step_bytes)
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
        if data.is_empty() || data.len() > CAM_MAX_INPUT || !object(data, true) {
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
        let required_set: BTreeSet<&str> =
            context.required_checks.iter().map(String::as_str).collect();
        let optional_set: BTreeSet<&str> =
            context.optional_checks.iter().map(String::as_str).collect();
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

// ---------------------------------------------------------------------------
// Wave 2 policy DTOs: DensitySpecDto, AnalyzeV2Policy, VerifyV2Policy
// ---------------------------------------------------------------------------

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
                if !safe_label(source, 128)
                    || !density_g_per_mm3.is_finite()
                    || *density_g_per_mm3 <= 0.0
                {
                    return Err("bad_density");
                }
                Ok(())
            }
            Self::PerOccurrence { occurrences, source } => {
                if !safe_label(source, 128)
                    || occurrences.is_empty()
                    || occurrences.len() > 4096
                {
                    return Err("bad_density");
                }
                let mut seen = BTreeSet::new();
                for item in occurrences {
                    if !seen.insert(item.occurrence_id)
                        || !item.density_g_per_mm3.is_finite()
                        || item.density_g_per_mm3 <= 0.0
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

fn default_coincident_policy() -> String {
    "occurrence_sum".to_string()
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalyzeV2Policy {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default = "default_stl_chord_mm")]
    pub stl_chord_mm: f64,
    #[serde(default)]
    pub require_closed_solid: bool,
    #[serde(default = "default_coincident_policy")]
    pub coincident_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<DensitySpecDto>,
}

impl AnalyzeV2Policy {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_policy");
        }
        let p: Self = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || self.kind != "analyze-v2-policy.v1"
            || !self.stl_chord_mm.is_finite()
            || self.stl_chord_mm <= 0.0
            || self.stl_chord_mm > 0.005
            || self.coincident_policy != "occurrence_sum"
        {
            return Err("bad_policy");
        }
        if let Some(d) = &self.density {
            d.validate()?;
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyV2Policy {
    pub schema_version: u32,
    pub kind: String,
    pub controller_policy: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dexel_pitch_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reference: Option<Value>,
}

impl VerifyV2Policy {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_policy");
        }
        let p: Self = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1
            || self.kind != "verify-v2-policy.v1"
            || !self.controller_policy.is_object()
        {
            return Err("bad_policy");
        }
        if let Some(pitch) = self.dexel_pitch_mm
            && (!pitch.is_finite() || pitch <= 0.0 || pitch > 50.0)
        {
            return Err("bad_policy");
        }
        if let Some(mref) = &self.model_reference {
            if !mref.is_object() {
                return Err("invalid_model_reference");
            }
            if mref.get("fidelity").and_then(Value::as_str) == Some("preview_only") {
                return Err("preview_only_model");
            }
            if mref.get("fidelity").and_then(Value::as_str) != Some("certified_mesh") {
                return Err("invalid_model_reference");
            }
            if !mref.get("stepSha256").and_then(Value::as_str).is_some_and(digest) {
                return Err("invalid_model_reference");
            }
            if !mref.get("stepBytes").and_then(Value::as_u64).is_some_and(|n| n > 0) {
                return Err("invalid_model_reference");
            }
            if !mref
                .get("epsChordMm")
                .and_then(Value::as_f64)
                .is_some_and(|e| e.is_finite() && e >= 0.0)
            {
                return Err("invalid_model_reference");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod wave2_tests {
    use super::*;
    use serde_json::json;

    fn hex64(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn analyze_v2_manifest_policy_and_density_validation() {
        let m_bytes = serde_json::to_vec(&json!({
            "kind": "analyze.v2",
            "pins": {
                "workerSha256": hex64('1'),
                "brepPackSha256": hex64('2'),
                "occtFpSha256": hex64('3')
            },
            "step": {"sha256": hex64('a'), "bytes": 1024},
            "policy": {"sha256": hex64('b'), "bytes": 128}
        }))
        .unwrap();
        let parsed = AnyManifest::parse(&m_bytes).unwrap();
        assert_eq!(parsed.kind_name(), "analyze.v2");
        assert_eq!(parsed.wire(), ANALYZE_V2);

        let good_policy = AnalyzeV2Policy {
            schema_version: 1,
            kind: "analyze-v2-policy.v1".into(),
            stl_chord_mm: 0.005,
            require_closed_solid: true,
            coincident_policy: "occurrence_sum".into(),
            density: Some(DensitySpecDto::Uniform {
                density_g_per_mm3: 0.0027,
                source: "al6061-t6".into(),
            }),
        };
        let p_bytes = serde_json::to_vec(&good_policy).unwrap();
        assert_eq!(AnalyzeV2Policy::parse(&p_bytes).unwrap(), good_policy);

        // Nonpositive / empty source / duplicate occurrence density fail closed with bad_density.
        assert_eq!(
            DensitySpecDto::Uniform { density_g_per_mm3: 0.0, source: "al".into() }.validate(),
            Err("bad_density")
        );
        assert_eq!(
            DensitySpecDto::Uniform { density_g_per_mm3: -1.0, source: "al".into() }.validate(),
            Err("bad_density")
        );
        assert_eq!(
            DensitySpecDto::Uniform { density_g_per_mm3: 0.0027, source: "   ".into() }.validate(),
            Err("bad_density")
        );
        assert_eq!(
            DensitySpecDto::PerOccurrence {
                occurrences: vec![
                    OccurrenceDensityDto { occurrence_id: 0, density_g_per_mm3: 0.0027 },
                    OccurrenceDensityDto { occurrence_id: 0, density_g_per_mm3: 0.0078 },
                ],
                source: "bom".into(),
            }
            .validate(),
            Err("bad_density")
        );
    }

    #[test]
    fn verify_fdm_manifest_enforces_gcode_package_xor_and_receipt() {
        let valid_bytes = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": {
                "workerSha256": hex64('1'),
                "interpreterSha256": hex64('2'),
                "rulesSha256": hex64('3')
            },
            "policy": {"sha256": hex64('c'), "bytes": 200},
            "gcode": {"sha256": hex64('d'), "bytes": 4096}
        }))
        .unwrap();
        let m = VerifyFdmManifest::parse(&valid_bytes).unwrap();
        assert_eq!(AnyManifest::parse(&valid_bytes).unwrap().wire(), VERIFY_FDM);

        // Both gcode and package rejected
        let both = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": {
                "workerSha256": hex64('1'),
                "interpreterSha256": hex64('2'),
                "rulesSha256": hex64('3')
            },
            "policy": {"sha256": hex64('c'), "bytes": 200},
            "gcode": {"sha256": hex64('d'), "bytes": 4096},
            "package": {"sha256": hex64('e'), "bytes": 4096}
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&both), Err("bad_manifest"));

        // Neither gcode nor package rejected
        let neither = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": {
                "workerSha256": hex64('1'),
                "interpreterSha256": hex64('2'),
                "rulesSha256": hex64('3')
            },
            "policy": {"sha256": hex64('c'), "bytes": 200}
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&neither), Err("bad_manifest"));

        // Terminal receipt verification
        let msha = crate::validate::sha256_hex(&valid_bytes);
        let job = json!({
            "authority": "orca-verify-1",
            "key": "fdm-1",
            "jobId": "j-1",
            "manifestSha256": msha,
            "state": "succeeded",
            "execution": 1,
            "code": "ok"
        });
        let receipt = serde_json::to_vec(&json!({
            "v": 1,
            "authority": "orca-verify-1",
            "key": "fdm-1",
            "jobId": "j-1",
            "manifestSha256": msha,
            "state": "succeeded",
            "execution": 1,
            "code": "ok",
            "kind": "verify-fdm.v1",
            "pins": m.pins,
            "finishedAt": "2026-12-28T12:00:00Z",
            "artifacts": [
                {"role": "findings", "sha256": hex64('f'), "bytes": 100},
                {"role": "report", "sha256": hex64('9'), "bytes": 200}
            ]
        }))
        .unwrap();
        assert!(m.verify(&receipt, &job).is_ok());
    }

    #[test]
    fn verify_v2_manifest_and_policy_rejects_preview_only_model() {
        let m_bytes = serde_json::to_vec(&json!({
            "kind": "verify.v2",
            "pins": {
                "workerSha256": hex64('1'),
                "interpreterSha256": hex64('2'),
                "cvmIrSha256": hex64('3'),
                "rulesSha256": hex64('4'),
                "simulatorSha256": hex64('5'),
                "machineSha256": hex64('6'),
                "toolLibrarySha256": hex64('7')
            },
            "program": {"sha256": hex64('a'), "bytes": 512},
            "context": {"sha256": hex64('b'), "bytes": 1024},
            "policy": {"sha256": hex64('c'), "bytes": 256},
            "mesh": {"sha256": hex64('d'), "bytes": 4096}
        }))
        .unwrap();
        let parsed = AnyManifest::parse(&m_bytes).unwrap();
        assert_eq!(parsed.kind_name(), "verify.v2");
        assert_eq!(parsed.wire(), VERIFY_V2);

        let preview_policy = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "kind": "verify-v2-policy.v1",
            "controllerPolicy": {"dialect": "linuxcnc-3axis-v1"},
            "modelReference": {
                "stepSha256": hex64('a'),
                "stepBytes": 100,
                "fidelity": "preview_only",
                "epsChordMm": 0.08
            }
        }))
        .unwrap();
        assert_eq!(VerifyV2Policy::parse(&preview_policy), Err("preview_only_model"));
    }

    #[test]
    fn verify_fdm_v2_manifest_enforces_3way_xor_and_terminal_receipt() {
        let valid_bytes = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": {
                "workerSha256": hex64('1'),
                "interpreterSha256": hex64('2'),
                "rulesSha256": hex64('3'),
                "kernelAbiSha256": hex64('4')
            },
            "policy": {"sha256": hex64('c'), "bytes": 200},
            "bgcode": {"sha256": hex64('d'), "bytes": 4096},
            "cadSpec": {"sha256": hex64('e'), "bytes": 512}
        }))
        .unwrap();
        let m = VerifyFdmV2Manifest::parse(&valid_bytes).unwrap();
        let any = AnyManifest::parse(&valid_bytes).unwrap();
        assert_eq!(any.kind_name(), "verify-fdm.v2");
        assert_eq!(any.wire(), VERIFY_FDM_V2);

        // Two primary inputs rejected
        let two = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": m.pins,
            "policy": {"sha256": hex64('c'), "bytes": 200},
            "gcode": {"sha256": hex64('a'), "bytes": 1024},
            "bgcode": {"sha256": hex64('d'), "bytes": 4096}
        }))
        .unwrap();
        assert_eq!(VerifyFdmV2Manifest::parse(&two), Err("bad_manifest"));

        // Zero primary inputs rejected
        let zero = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": m.pins,
            "policy": {"sha256": hex64('c'), "bytes": 200}
        }))
        .unwrap();
        assert_eq!(VerifyFdmV2Manifest::parse(&zero), Err("bad_manifest"));

        // Succeeded terminal receipt must contain findings + canonical + telemetry roles
        let msha = crate::validate::sha256_hex(&valid_bytes);
        let job = json!({
            "authority": "orca-verify-v2-1",
            "key": "fdm-v2-1",
            "jobId": "j-v2-1",
            "manifestSha256": msha,
            "state": "succeeded",
            "execution": 1,
            "code": "ok"
        });
        let receipt = serde_json::to_vec(&json!({
            "v": 1,
            "authority": "orca-verify-v2-1",
            "key": "fdm-v2-1",
            "jobId": "j-v2-1",
            "manifestSha256": msha,
            "state": "succeeded",
            "execution": 1,
            "code": "ok",
            "kind": "verify-fdm.v2",
            "pins": m.pins,
            "finishedAt": "2027-01-01T12:00:00Z",
            "artifacts": [
                {"role": "findings", "sha256": hex64('f'), "bytes": 120},
                {"role": "canonical", "sha256": hex64('9'), "bytes": 240},
                {"role": "telemetry", "sha256": hex64('8'), "bytes": 80}
            ]
        }))
        .unwrap();
        assert!(m.verify(&receipt, &job).is_ok());
        assert!(m.verify_terminal(&receipt, &job).is_ok());
    }
}
