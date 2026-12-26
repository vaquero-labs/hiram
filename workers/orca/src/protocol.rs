use crate::Result;
use serde::{Deserialize, Serialize};
pub use hiram_runtime::protocol::*;

pub const MAX_PROJECT: usize = 4 << 20;
pub const MAX_OUTPUT: usize = 32 << 20;
pub const SLICE: Wire = Wire {
    uploads: &[("project", MAX_PROJECT)],
    roles: &["sliced_package", "report"],
    output: MAX_OUTPUT,
};

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Project { pub sha256: String, pub bytes: usize }

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub kind: String,
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
    pub plan_sha256: String,
    pub project: Project,
    pub plate: u8,
}

impl Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "slice.v1" || m.plate != 1 || !(1..=MAX_PROJECT).contains(&m.project.bytes)
            || ![&m.worker_sha256, &m.pack_sha256, &m.profiles_sha256,
                  &m.plan_sha256, &m.project.sha256].iter().all(|s| digest(s))
        {
            return Err("bad_manifest");
        }
        Ok(m)
    }
}

pub fn read_request(input: &mut impl std::io::Read, authority: &str, id: &mut String) -> Result<Op> {
    SLICE.read_request(input, authority, id)
}
