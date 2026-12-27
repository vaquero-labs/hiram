//! Orca's pinned manifest, admission policy and historical v1 output layout.
use crate::{Result, protocol::*};
use hiram_runtime::journal::Adapter;
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use hiram_runtime::journal::private_dir;
pub type Journal = hiram_runtime::journal::Journal<Orca>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pins {
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
}

impl Pins {
    pub fn check(&self, manifest: &Manifest) -> Result<()> {
        if manifest.worker_sha256 != self.worker_sha256 {
            return Err("worker_mismatch");
        }
        if manifest.pack_sha256 != self.pack_sha256 {
            return Err("pack_missing");
        }
        if manifest.profiles_sha256 != self.profiles_sha256 {
            return Err("profile_unapproved");
        }
        Ok(())
    }
}

pub struct Outputs {
    pub package: Vec<u8>,
    pub report: Vec<u8>,
}

#[derive(Default)]
pub struct Orca {
    pub approved_projects: Vec<String>,
}

impl Adapter for Orca {
    type Pins = Pins;
    type Manifest = Manifest;
    type Outputs = Outputs;
    const SCHEMA: &str = include_str!("schema.sql");
    const STAGING: usize = 64 << 20;
    const WIRE: Wire = SLICE;

    fn parse(data: &[u8]) -> Result<Manifest> {
        Manifest::parse(data)
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        if put.kind != "project" || !crate::project::permitted(data, &put.sha256, &self.approved_projects) {
            return Err("bad_project");
        }
        Ok(())
    }

    fn inputs(m: &Manifest) -> Vec<(&str, &str, usize)> {
        vec![("project", &m.project.sha256, m.project.bytes)]
    }

    fn check(pins: &Pins, m: &Manifest) -> Result<()> {
        pins.check(m)
    }

    fn receipt(m: Option<&Manifest>) -> Value {
        json!({
            "workerSha256":m.map(|m| &m.worker_sha256),
            "packSha256":m.map(|m| &m.pack_sha256),
            "profilesSha256":m.map(|m| &m.profiles_sha256),
        })
    }

    fn artifacts(output: &Outputs) -> Vec<(&str, &[u8])> {
        vec![("sliced_package", &output.package), ("report", &output.report)]
    }

    fn store(db: &Db, key: &str, output: &Outputs) -> Result<()> {
        db.run(
            "INSERT INTO outputs(key,package,report) VALUES(?,?,?)",
            &[Text(key), Blob(&output.package), Blob(&output.report)],
        )?;
        Ok(())
    }

    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        let sql = match role {
            "report" => "SELECT report FROM outputs WHERE key=?",
            "sliced_package" => "SELECT package FROM outputs WHERE key=?",
            _ => return Err("unknown_role"),
        };
        db.one(sql, &[Text(key)])?.into_blob()
    }

    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(package)+length(report)),0) FROM outputs", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }

    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one(
            "SELECT coalesce(sum(length(package)+length(report)),0) FROM outputs WHERE key=?",
            &[Text(key)],
        )?;
        let removed = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM outputs WHERE key=?", &[Text(key)])?;
        Ok(removed)
    }
}
