//! Typed v1 contracts and the NIST analysis service.
use hiram_runtime::{Result, protocol::*};
use serde::{Deserialize, Serialize};

pub const INPUT: usize = 64 << 20;
pub const ANALYZE: Wire = Wire {
    uploads: &[("step", INPUT), ("drawing", INPUT)],
    roles: &["metrics", "features", "glb", "face_map"],
    output: 128 << 20,
};
pub const CAM: Wire = Wire {
    uploads: &[("step", INPUT), ("plan", INPUT)],
    roles: &["program", "setup", "simulation"],
    output: 128 << 20,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnalysisPins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProgramPins {
    pub worker_sha256: String,
    pub brep_pack_sha256: String,
    pub cam_pack_sha256: String,
    pub post_pack_sha256: String,
    pub kinematics_sha256: String,
    pub tool_library_sha256: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Manifest {
    #[serde(rename = "analyze.v1")]
    Analyze {
        pins: AnalysisPins,
        step: Blob,
        #[serde(default, deserialize_with = "drawing")]
        drawing: Option<Blob>,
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

fn drawing<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Blob>, D::Error> {
    Blob::deserialize(d).map(Some)
}

impl Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        let (step, companion) = match &m {
            Self::Analyze { pins: p, step, drawing } => {
                if !digest(&p.worker_sha256) || !digest(&p.brep_pack_sha256) {
                    return Err("bad_manifest");
                }
                (step, drawing.as_ref())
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
                (step, Some(plan))
            }
        };
        let mut budget = INPUT;
        for input in [Some(step), companion].into_iter().flatten() {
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
            Self::Program { .. } => CAM,
        }
    }

    /// Verify a success receipt against the admitted manifest and snapshot.
    pub fn verify(&self, data: &[u8], job: &serde_json::Value) -> Result<()> {
        if data.len() > MAX_HEADER || !object(data, true) {
            return Err("bad_receipt");
        }
        let r: Receipt = serde_json::from_slice(data).map_err(|_| "bad_receipt")?;
        let matched = match self {
            Self::Analyze { pins, .. } => {
                r.kind == "analyze.v1"
                    && serde_json::from_str::<AnalysisPins>(r.pins.get()).is_ok_and(|p| &p == pins)
            }
            Self::Program { pins, .. } => {
                r.kind == "cam.v1"
                    && serde_json::from_str::<ProgramPins>(r.pins.get()).is_ok_and(|p| &p == pins)
            }
        };
        if !matched
            || !r.pins.get().starts_with('{')
            || r.v != 1
            || r.finished_at.is_empty()
            || r.state != "succeeded"
            || r.code != "ok"
            || r.execution == 0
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
        let artifacts = r
            .artifacts
            .into_iter()
            .map(|raw| {
                if !raw.get().starts_with('{') {
                    return Err("invalid_output");
                }
                serde_json::from_str(raw.get()).map_err(|_| "invalid_output")
            })
            .collect::<Result<Vec<_>>>()?;
        self.wire().artifacts(&artifacts)
    }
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

pub mod cli;

pub const EMBEDDED: bool = cfg!(embedded_cam);
