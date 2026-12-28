//! Orca's pinned manifest, admission policy and historical v1 output layout.
use crate::{Result, protocol::*};
use hiram_runtime::journal::{Accounting, Adapter, QuotaPolicy};
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use hiram_runtime::journal::private_dir;
pub type Journal = hiram_runtime::journal::Journal<Orca>;

pub const EVIDENCE: usize = 1024 << 20;
pub const HISTORY_BUDGET: usize = 256 << 20;
pub const HISTORY_MIN_HEADROOM: usize = 1 << 20;
pub const MIN_FREE_DISK: u64 = 16 << 20;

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

pub struct Orca {
    pub approved_projects: Vec<String>,
    pub quota: QuotaPolicy,
}

impl Default for Orca {
    fn default() -> Self {
        Self {
            approved_projects: Vec::new(),
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: MAX_OUTPUT,
            },
        }
    }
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

    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }

    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;
    use hiram_runtime::platform::Scratch;

    const PROJECT: &[u8] = crate::orca::BASELINE;
    const MANIFEST: &[u8] = include_bytes!("../spec/v1/manifest.json");

    fn pins() -> Pins {
        Pins { worker_sha256: "1".repeat(64), pack_sha256: "2".repeat(64), profiles_sha256: "3".repeat(64) }
    }

    fn stage(db: &Journal) -> String {
        let mut m = Manifest::parse(MANIFEST).unwrap();
        m.project = Project { sha256: sha256(PROJECT), bytes: PROJECT.len() };
        let manifest = serde_json::to_vec(&m).unwrap();
        for (kind, bytes) in [("project", PROJECT), ("manifest", &manifest[..])] {
            let p = Put { kind: kind.into(), sha256: sha256(bytes), bytes: bytes.len() };
            db.handle(Op::Put(p, bytes.to_vec()), Some(&pins()), &Value::Null).unwrap();
        }
        sha256(&manifest)
    }

    #[test]
    fn orca_quota_bounds_projected_retained_and_disk_at_submit_and_finish() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut db = Journal::open(dir.path(), 8).unwrap();
        let mh = stage(&db);
        let p = pins();

        // Bound evidence budget to 2 * MAX_OUTPUT so 2 concurrent jobs fit and a 3rd hits storage_pressure.
        db.adapter.quota.evidence_budget = 2 * MAX_OUTPUT;
        db.handle(Op::Submit("j1".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).unwrap();
        db.handle(Op::Submit("j2".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).unwrap();
        assert_eq!(
            db.handle(Op::Submit("j3".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).err(),
            Some("storage_pressure")
        );
        // Diagnostics clearly report low-space state.
        let diag = db.adapter.quota.diagnostics(db.accounting().unwrap(), 1 << 30);
        assert!(diag.low_space);
        assert_eq!(diag.projected_evidence_bytes, 3 * MAX_OUTPUT);

        // Pre-admission cancel still succeeds under evidence pressure!
        let cancelled = db.handle(Op::Cancel("pre-cancel".into(), mh.clone()), None, &Value::Null).unwrap().0;
        assert_eq!(cancelled["state"], "cancelled");

        // Disk-full at submit blocks fresh work with retryable storage_pressure.
        db.adapter.quota.evidence_budget = EVIDENCE;
        db.adapter.quota.min_free_disk = u64::MAX - (MAX_OUTPUT as u64);
        assert_eq!(
            db.handle(Op::Submit("disk-submit".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).err(),
            Some("storage_pressure")
        );
        let err_reply = response("d1", Err("storage_pressure")).0;
        assert_eq!(err_reply["error"]["retryable"], true);

        // Disk-full at finish converts publication into a clean failed receipt with 0 artifacts
        // rather than crashing or wedging the journal.
        let c1 = db.claim(&p).unwrap().unwrap();
        assert_eq!(c1.key, "j1");
        db.finish("j1", &c1.token, Ok(Outputs { package: vec![7u8; 64], report: b"{}".to_vec() })).unwrap();
        let s1 = db.handle(Op::Lookup("j1".into()), None, &Value::Null).unwrap().0;
        assert_eq!(s1["state"], "failed");
        assert_eq!(s1["code"], "storage_pressure");
        let r1 = s1["receiptSha256"].as_str().unwrap();
        let r1_bytes = db.handle(Op::Get("j1".into(), r1.into(), "receipt".into()), None, &Value::Null).unwrap().1;
        let r1_json: Value = serde_json::from_slice(&r1_bytes).unwrap();
        assert_eq!(r1_json["artifacts"], json!([]));
        db.handle(Op::Ack("j1".into(), r1.into()), None, &Value::Null).unwrap();
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());

        // Restoring disk allows j2 to finish normally and tracks retained bytes accurately.
        db.adapter.quota.min_free_disk = MIN_FREE_DISK;
        let c2 = db.claim(&p).unwrap().unwrap();
        assert_eq!(c2.key, "j2");
        db.finish("j2", &c2.token, Ok(Outputs { package: vec![1u8; 100], report: b"{\"ok\":1}".to_vec() })).unwrap();
        assert_eq!(db.accounting().unwrap().retained_bytes, 108);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    #[test]
    fn orca_history_6144_terminal_keys_preserves_accounting_and_admits_fresh_job() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let p = pins();
        let unused_mh = sha256(b"unused-orca");

        let (mh, probe_receipt, probe_ack) = {
            let db = Journal::open(dir.path(), 4).unwrap();
            for i in 0..6143 {
                let job = db
                    .handle(Op::Cancel(format!("unused{i}"), unused_mh.clone()), None, &Value::Null)
                    .unwrap()
                    .0;
                assert_eq!(job["state"], "cancelled");
                assert_eq!(job["execution"], 0);
            }
            let mh = stage(&db);
            db.handle(Op::Submit("probe".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).unwrap();
            let c = db.claim(&p).unwrap().unwrap();
            db.finish("probe", &c.token, Ok(Outputs { package: b"pkg".to_vec(), report: b"{}".to_vec() })).unwrap();
            let done = db.handle(Op::Lookup("probe".into()), None, &Value::Null).unwrap().0;
            let rh = done["receiptSha256"].as_str().unwrap().to_owned();
            let ack = db.handle(Op::Ack("probe".into(), rh.clone()), None, &Value::Null).unwrap().0;
            assert_eq!(ack["availability"], "acknowledged");
            assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
            (mh, rh, ack)
        };

        // Expire the acknowledged job and reopen.
        {
            let raw = Db::open(&dir.path().canonicalize().unwrap().join("journal.sqlite3")).unwrap();
            raw.run("UPDATE jobs SET expires = unixepoch() - 1 WHERE key = 'probe'", &[]).unwrap();
        }
        let db = Journal::open(dir.path(), 4).unwrap();
        db.collect().unwrap();
        let lookup = db.handle(Op::Lookup("probe".into()), None, &Value::Null).unwrap().0;
        assert_eq!(lookup["availability"], "expired");
        assert_eq!(lookup["receiptSha256"], probe_ack["receiptSha256"]);
        let rbytes = db
            .handle(Op::Get("probe".into(), probe_receipt.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(sha256(&rbytes), probe_receipt);
        assert_eq!(
            db.handle(Op::Get("probe".into(), probe_receipt, "report".into()), None, &Value::Null).err(),
            Some("artifact_expired")
        );
        let acc = db.accounting().unwrap();
        assert_eq!(acc.retained_bytes, 0);
        assert_eq!(acc.unfinished_jobs, 0);
        assert_eq!(acc, db.recount().unwrap());

        // Key #6,145 is admitted cleanly!
        let fresh = db
            .handle(Op::Submit("fresh-6145".into(), mh, Labels::default()), Some(&p), &Value::Null)
            .unwrap()
            .0;
        assert_eq!(fresh["state"], "queued");
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    #[test]
    fn orca_history_exhaustion_blocks_new_keys_while_inflight_finishes_and_acks() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut db = Journal::open(dir.path(), 4).unwrap();
        let mh = stage(&db);
        let p = pins();
        db.handle(Op::Submit("inflight".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null).unwrap();
        let c = db.claim(&p).unwrap().unwrap();
        db.adapter.quota.history_budget = db.accounting().unwrap().history_bytes + MAX_HEADER;
        let err = db
            .handle(Op::Submit("blocked".into(), mh.clone(), Labels::default()), Some(&p), &Value::Null)
            .unwrap_err();
        assert_eq!(err, "history_exhausted");
        assert_eq!(response("h1", Err(err)).0["error"]["retryable"], false);

        // Existing in-flight job completes, is fetched, and ACKed using reserved headroom.
        db.finish("inflight", &c.token, Ok(Outputs { package: b"ok".to_vec(), report: b"{}".to_vec() })).unwrap();
        let snap = db.handle(Op::Lookup("inflight".into()), None, &Value::Null).unwrap().0;
        let rh = snap["receiptSha256"].as_str().unwrap();
        assert_eq!(db.handle(Op::Get("inflight".into(), rh.into(), "report".into()), None, &Value::Null).unwrap().1, b"{}");
        db.handle(Op::Ack("inflight".into(), rh.into()), None, &Value::Null).unwrap();
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }
}
