//! Supervised independent FDM verification worker profile (`verify-fdm.v1`).
//!
//! Runs in an isolated profile directory (`$HIRAM_HOME/orca-verify`) with zero
//! dependency on OrcaSlicer binaries or `$HIRAM_HOME/orca`. Every verification
//! executes inside a monitored isolated `__verify_fdm` child process.

use crate::platform::{self, OutputCapture, ProcessLimits, Scratch};
use crate::protocol::{MAX_HEADER, Put, Wire, digest, identifier, object};
use crate::verify::{
    self, INTERPRETER_TAG, RULES_TAG, ReferenceField, VerifyFdmFindings, VerifyFdmPins,
    VerifyPolicy, VerifyReport,
};
use crate::{Result, sha256};
use hiram_runtime::journal::{Accounting, Adapter, Journal, QuotaPolicy, private_dir};
use hiram_runtime::service::{self, Executor};
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

pub const VERIFY_FDM_MAX_INPUT: usize = 32 << 20;
pub const VERIFY_FDM_MAX_OUTPUT: usize = 32 << 20;

pub const VERIFY_FDM: Wire = Wire {
    uploads: &[
        ("gcode", VERIFY_FDM_MAX_INPUT),
        ("package", VERIFY_FDM_MAX_INPUT),
        ("bgcode", VERIFY_FDM_MAX_INPUT),
        ("policy", MAX_HEADER),
        ("reference", VERIFY_FDM_MAX_INPUT),
    ],
    roles: &["findings", "report"],
    output: VERIFY_FDM_MAX_OUTPUT,
};

pub const EVIDENCE: usize = 512 << 20;
pub const HISTORY_BUDGET: usize = 256 << 20;
pub const HISTORY_MIN_HEADROOM: usize = 1 << 20;
pub const MIN_FREE_DISK: u64 = 16 << 20;

const DEFAULT_WORKERS: usize = 1;
const DEFAULT_QUEUE: usize = 16;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

// Typed exit codes returned by the isolated `__verify_fdm` child process so the
// supervisor maps deterministic errors without trusting untrusted child text.
const EXIT_PIN_MISMATCH: u8 = 3;
const EXIT_DIGEST_MISMATCH: u8 = 10;
const EXIT_INVALID_ARCHIVE: u8 = 11;
const EXIT_INVALID_OUTPUT: u8 = 12;
const EXIT_BAD_POLICY: u8 = 13;
const EXIT_BAD_REQUEST: u8 = 14;
const EXIT_RESOURCE_LIMIT: u8 = 15;
const EXIT_STORAGE_PRESSURE: u8 = 16;

pub type VerifyFdmJournal = Journal<VerifyFdmAdapter>;
pub type Files = Vec<(&'static str, Vec<u8>)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub sha256: String,
    pub bytes: usize,
}

fn optional_blob<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<BlobRef>, D::Error> {
    BlobRef::deserialize(d).map(Some)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmManifest {
    pub kind: String,
    pub pins: VerifyFdmPins,
    pub policy: BlobRef,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub gcode: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub package: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub bgcode: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub reference: Option<BlobRef>,
}

impl VerifyFdmManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "verify-fdm.v1" || !m.pins.valid() {
            return Err("bad_manifest");
        }
        // Strict 3-way XOR: exactly one of `gcode`, `package`, or `bgcode` must be supplied.
        let primary = match (&m.gcode, &m.package, &m.bgcode) {
            (Some(g), None, None) => g,
            (None, Some(p), None) => p,
            (None, None, Some(b)) => b,
            _ => return Err("bad_manifest"),
        };
        if !digest(&m.policy.sha256)
            || !(1..=MAX_HEADER).contains(&m.policy.bytes)
            || !digest(&primary.sha256)
            || primary.bytes == 0
        {
            return Err("bad_manifest");
        }
        let mut total = m
            .policy
            .bytes
            .checked_add(primary.bytes)
            .ok_or("bad_manifest")?;
        if let Some(ref r) = m.reference {
            if !digest(&r.sha256) || r.bytes == 0 {
                return Err("bad_manifest");
            }
            total = total.checked_add(r.bytes).ok_or("bad_manifest")?;
        }
        if total > VERIFY_FDM_MAX_INPUT {
            return Err("bad_manifest");
        }
        Ok(m)
    }

    pub fn primary_input(&self) -> (&'static str, &BlobRef) {
        if let Some(ref g) = self.gcode {
            ("gcode", g)
        } else if let Some(ref p) = self.package {
            ("package", p)
        } else if let Some(ref b) = self.bgcode {
            ("bgcode", b)
        } else {
            unreachable!("validated manifest enforces gcode XOR package XOR bgcode")
        }
    }

    /// Verify a terminal `verify-fdm.v1` receipt against its snapshot and manifest.
    pub fn verify_terminal(&self, receipt_bytes: &[u8], job: &Value) -> Result<()> {
        if receipt_bytes.is_empty()
            || receipt_bytes.len() > MAX_HEADER
            || !object(receipt_bytes, true)
        {
            return Err("bad_receipt");
        }
        let r: Value = serde_json::from_slice(receipt_bytes).map_err(|_| "bad_receipt")?;
        let authority = r["authority"].as_str().ok_or("bad_receipt")?;
        let key = r["key"].as_str().ok_or("bad_receipt")?;
        let job_id = r["jobId"].as_str().ok_or("bad_receipt")?;
        let mh = r["manifestSha256"].as_str().ok_or("bad_receipt")?;
        let state = r["state"].as_str().ok_or("bad_receipt")?;
        let code = r["code"].as_str().ok_or("bad_receipt")?;
        let execution = r["execution"].as_u64().ok_or("bad_receipt")?;
        let finished_at = r["finishedAt"].as_str().ok_or("bad_receipt")?;
        let artifacts = r["artifacts"].as_array().ok_or("bad_receipt")?;
        if r["v"] != 1
            || r["kind"] != "verify-fdm.v1"
            || finished_at.is_empty()
            || !identifier(authority)
            || !identifier(key)
            || !identifier(job_id)
            || !digest(mh)
            || job["authority"] != authority
            || job["key"] != key
            || job["jobId"] != job_id
            || job["manifestSha256"] != mh
            || job["state"] != state
            || job["code"] != code
            || job["execution"] != execution
        {
            return Err("bad_receipt");
        }
        let pins_match = serde_json::from_value::<VerifyFdmPins>(r["pins"].clone())
            .is_ok_and(|p| p == self.pins);
        match state {
            "succeeded" => {
                if code != "ok" || execution == 0 || !pins_match {
                    return Err("bad_receipt");
                }
                let parsed: Vec<crate::protocol::Artifact> =
                    serde_json::from_value(r["artifacts"].clone()).map_err(|_| "bad_receipt")?;
                VERIFY_FDM.artifacts(&parsed).map_err(|_| "bad_receipt")
            }
            "failed" => {
                if code == "ok"
                    || code == "cancelled"
                    || !identifier(code)
                    || execution == 0
                    || !artifacts.is_empty()
                    || !pins_match
                {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            "cancelled" => {
                if code != "cancelled" || !artifacts.is_empty() {
                    return Err("bad_receipt");
                }
                if execution == 0 {
                    if !r["pins"].is_null() && !pins_match {
                        return Err("bad_receipt");
                    }
                    if job["revision"].as_u64() == Some(1) && !r["pins"].is_null() {
                        return Err("bad_receipt");
                    }
                } else if !pins_match {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            _ => Err("bad_receipt"),
        }
    }
}

pub struct VerifyFdmAdapter {
    pub quota: QuotaPolicy,
}

impl Default for VerifyFdmAdapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: VERIFY_FDM.output,
            },
        }
    }
}

impl Adapter for VerifyFdmAdapter {
    type Manifest = VerifyFdmManifest;
    type Pins = VerifyFdmPins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (VERIFY_FDM_MAX_INPUT + MAX_HEADER);
    const WIRE: Wire = VERIFY_FDM;
    const MAX_ARTIFACT_FILE: usize = VERIFY_FDM_MAX_OUTPUT;
    const IN_FLIGHT_MEMORY: usize = 2 * VERIFY_FDM_MAX_INPUT;

    fn parse(data: &[u8]) -> Result<VerifyFdmManifest> {
        VerifyFdmManifest::parse(data)
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "policy" => VerifyPolicy::parse(data).map(|_| ()),
            "gcode" | "reference" => {
                if data.is_empty()
                    || data.len() > VERIFY_FDM_MAX_INPUT
                    || data.contains(&0)
                    || std::str::from_utf8(data).is_err()
                {
                    return Err("bad_request");
                }
                Ok(())
            }
            "package" | "bgcode" => {
                // Defer all ZIP/XML/bgcode binary parsing strictly to the isolated `__verify_fdm` child.
                if data.is_empty() || data.len() > VERIFY_FDM_MAX_INPUT {
                    return Err("bad_request");
                }
                Ok(())
            }
            _ => Err("bad_request"),
        }
    }

    fn inputs(m: &VerifyFdmManifest) -> Vec<(&str, &str, usize)> {
        let (kind, primary) = m.primary_input();
        let mut out = vec![
            (kind, primary.sha256.as_str(), primary.bytes),
            ("policy", m.policy.sha256.as_str(), m.policy.bytes),
        ];
        if let Some(ref r) = m.reference {
            out.push(("reference", r.sha256.as_str(), r.bytes));
        }
        out
    }

    fn check(pins: &VerifyFdmPins, m: &VerifyFdmManifest) -> Result<()> {
        if &m.pins == pins {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }

    fn receipt(m: Option<&VerifyFdmManifest>) -> Value {
        json!({
            "kind": "verify-fdm.v1",
            "pins": m.map(|m| &m.pins),
        })
    }

    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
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

    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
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
pub struct VerifyFdmEngine {
    pub pins: VerifyFdmPins,
    active: PathBuf,
}

fn worker_hash() -> Result<String> {
    let exe = env::current_exe().map_err(|_| "worker_mismatch")?;
    platform::installed_digest_cached(&exe).map_err(|_| "worker_mismatch")
}

impl VerifyFdmEngine {
    /// Load the independent FDM verifier engine. Completely decoupled from OrcaSlicer.
    /// When `check_env_pins` is true, any explicitly configured `HIRAM_ORCA_VERIFY_*_SHA256`
    /// pin env var must match the computed pin (failing closed with `pin_mismatch` on drift).
    pub fn load(home: &Path, check_env_pins: bool) -> Result<Self> {
        let pins = VerifyFdmPins {
            worker_sha256: worker_hash()?,
            interpreter_sha256: sha256(INTERPRETER_TAG.as_bytes()),
            rules_sha256: sha256(RULES_TAG.as_bytes()),
        };
        if check_env_pins {
            let checks = [
                ("HIRAM_ORCA_VERIFY_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_ORCA_VERIFY_INTERPRETER_SHA256", &pins.interpreter_sha256),
                ("HIRAM_ORCA_VERIFY_RULES_SHA256", &pins.rules_sha256),
            ];
            for (var, expected) in checks {
                if let Ok(actual) = env::var(var)
                    && &actual != expected
                {
                    return Err("pin_mismatch");
                }
            }
        }
        Ok(Self {
            pins,
            active: home.join("data/active"),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ChildMeta {
    input_kind: String,
    input_sha256: String,
    policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference_sha256: Option<String>,
    pins: VerifyFdmPins,
}

fn read_bounded_file(path: impl AsRef<Path>, limit: usize, err: &'static str) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let meta = path.symlink_metadata().map_err(|_| err)?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(err);
    }
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut data))
        .map_err(|_| err)?;
    if data.len() > limit {
        return Err("resource_limit");
    }
    Ok(data)
}

fn write_child_output(name: &str, bytes: &[u8]) -> Result<()> {
    File::create_new(name)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|_| "storage_pressure")
}

fn supervise_verify_child(
    dir: &Path,
    worker_pin: &str,
    timeout: u64,
    cancel: &AtomicBool,
    lock: File,
) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err("cancelled");
    }
    let mut cmd = Command::new(env::current_exe().map_err(|_| "worker_mismatch")?);
    cmd.arg0("hiram-orca")
        .env_clear()
        .current_dir(dir)
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("TZ", "UTC")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    #[cfg(not(test))]
    cmd.args(["__verify_fdm", worker_pin]);
    #[cfg(test)]
    cmd.args(["--exact", "verify_service::tests::child_entry_harness"])
        .env("HIRAM_ORCA_VERIFY_TEST_PIN", worker_pin);

    let monitored = platform::run_monitored(
        &mut cmd,
        timeout,
        Some(cancel),
        Some(lock),
        ProcessLimits {
            max_file_bytes: VERIFY_FDM_MAX_OUTPUT as u64,
            max_cpu_secs: timeout.saturating_add(5),
        },
        OutputCapture::null(),
    )?;
    if monitored.status.success() {
        return Ok(());
    }
    match monitored.status.code() {
        Some(code) if code == i32::from(EXIT_PIN_MISMATCH) => Err("invalid_pack"),
        Some(code) if code == i32::from(EXIT_DIGEST_MISMATCH) => Err("digest_mismatch"),
        Some(code) if code == i32::from(EXIT_INVALID_ARCHIVE) => Err("invalid_archive"),
        Some(code) if code == i32::from(EXIT_INVALID_OUTPUT) => Err("invalid_output"),
        Some(code) if code == i32::from(EXIT_BAD_POLICY) => Err("bad_policy"),
        Some(code) if code == i32::from(EXIT_BAD_REQUEST) => Err("bad_request"),
        Some(code) if code == i32::from(EXIT_RESOURCE_LIMIT) => Err("resource_limit"),
        Some(code) if code == i32::from(EXIT_STORAGE_PRESSURE) => Err("storage_pressure"),
        _ => Err("verification_failed"),
    }
}

impl Executor<VerifyFdmAdapter> for VerifyFdmEngine {
    fn pins(&self) -> &VerifyFdmPins {
        &self.pins
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(code, "invalid_pack" | "worker_mismatch")
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: VerifyFdmManifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        if manifest.pins != self.pins {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        let expected_len = 2 + usize::from(manifest.reference.is_some());
        if inputs.len() != expected_len {
            return Err("integrity_lost");
        }
        let (input_kind, primary_blob) = manifest.primary_input();
        let primary_bytes = &inputs[0];
        let policy_bytes = &inputs[1];
        let ref_bytes = inputs.get(2).map(Vec::as_slice);

        if primary_bytes.len() != primary_blob.bytes
            || sha256(primary_bytes) != primary_blob.sha256
            || policy_bytes.len() != manifest.policy.bytes
            || sha256(policy_bytes) != manifest.policy.sha256
        {
            return Err("integrity_lost");
        }
        if let Some(ref ref_blob) = manifest.reference
            && (ref_bytes.map(<[u8]>::len) != Some(ref_blob.bytes)
                || ref_bytes.map(sha256).as_deref() != Some(ref_blob.sha256.as_str()))
        {
            return Err("integrity_lost");
        }
        let policy = VerifyPolicy::parse(policy_bytes)?;

        private_dir(&self.active)?;
        let dir = Scratch::new(&self.active)?;
        fs::write(dir.path().join("input"), primary_bytes).map_err(|_| "storage_pressure")?;
        fs::write(dir.path().join("policy"), policy_bytes).map_err(|_| "storage_pressure")?;
        if let Some(rb) = ref_bytes {
            fs::write(dir.path().join("reference"), rb).map_err(|_| "storage_pressure")?;
        }
        let meta = ChildMeta {
            input_kind: input_kind.to_owned(),
            input_sha256: primary_blob.sha256.clone(),
            policy_sha256: manifest.policy.sha256.clone(),
            reference_sha256: manifest.reference.as_ref().map(|r| r.sha256.clone()),
            pins: self.pins.clone(),
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(|_| "invalid_output")?;
        fs::write(dir.path().join("meta"), meta_bytes).map_err(|_| "storage_pressure")?;

        supervise_verify_child(dir.path(), &self.pins.worker_sha256, timeout, cancel, lock)?;

        let findings_bytes =
            read_bounded_file(dir.path().join("findings"), VERIFY_FDM_MAX_OUTPUT, "invalid_output")?;
        let report_bytes =
            read_bounded_file(dir.path().join("report"), VERIFY_FDM_MAX_OUTPUT, "invalid_output")?;

        // Self-verify both artifacts strictly against the frozen manifest, policy, and pins.
        let findings = VerifyFdmFindings::parse_and_check(
            &findings_bytes,
            input_kind,
            &primary_blob.sha256,
            &manifest.policy.sha256,
            manifest.reference.as_ref().map(|r| r.sha256.as_str()),
            &policy,
            &self.pins,
        )?;
        let report = VerifyReport::parse_and_check(
            &report_bytes,
            input_kind,
            &primary_blob.sha256,
            &manifest.policy.sha256,
            manifest.reference.as_ref().map(|r| r.sha256.as_str()),
            &policy,
            &self.pins,
        )?;
        if findings.verdict != report.verdict
            || findings.gcode_sha256 != report.gcode_sha256
            || findings.effective_settings_sha256 != report.effective_settings_sha256
            || findings.checks != report.checks
            || findings.findings != report.findings
        {
            return Err("invalid_output");
        }
        if findings_bytes.len().saturating_add(report_bytes.len()) > VERIFY_FDM_MAX_OUTPUT {
            return Err("resource_limit");
        }
        Ok(vec![("findings", findings_bytes), ("report", report_bytes)])
    }
}

fn run_child(pin: &str) -> Result<()> {
    if worker_hash()? != pin {
        return Err("worker_mismatch");
    }
    let meta_bytes = read_bounded_file("meta", MAX_HEADER, "invalid_output")?;
    let meta: ChildMeta = serde_json::from_slice(&meta_bytes).map_err(|_| "invalid_output")?;
    let policy_bytes = read_bounded_file("policy", MAX_HEADER, "bad_policy")?;
    let policy = VerifyPolicy::parse(&policy_bytes)?;
    let input_bytes = read_bounded_file("input", VERIFY_FDM_MAX_INPUT, "bad_request")?;

    let reference_field = if Path::new("reference")
        .try_exists()
        .map_err(|_| "verification_failed")?
    {
        let ref_bytes = read_bounded_file("reference", VERIFY_FDM_MAX_INPUT, "bad_request")?;
        if ref_bytes.contains(&0) {
            return Err("bad_request");
        }
        let ref_text = std::str::from_utf8(&ref_bytes).map_err(|_| "bad_request")?;
        Some(ReferenceField::from_gcode(ref_text, &policy).map_err(|_| "bad_request")?)
    } else {
        None
    };

    let mut report = match meta.input_kind.as_str() {
        "gcode" => {
            if input_bytes.contains(&0) {
                return Err("bad_request");
            }
            let text = std::str::from_utf8(&input_bytes).map_err(|_| "bad_request")?;
            verify::verify_gcode_checked(text, &policy, reference_field.as_ref())?
        }
        "package" => verify::verify_package(&input_bytes, None, &policy, reference_field.as_ref())?,
        "bgcode" => {
            if !input_bytes.starts_with(&crate::bgcode::MAGIC) {
                return Err("invalid_bgcode");
            }
            verify::verify_bgcode(&input_bytes, &policy, reference_field.as_ref())?
        }
        _ => return Err("bad_request"),
    };

    report.bind_envelope(
        &meta.input_kind,
        meta.input_sha256,
        meta.policy_sha256,
        meta.reference_sha256,
        meta.pins,
    );
    let findings = report.to_findings()?;
    let findings_bytes = serde_json::to_vec(&findings).map_err(|_| "invalid_output")?;
    let report_bytes = report.to_canonical_json()?;
    write_child_output("findings", &findings_bytes)?;
    write_child_output("report", &report_bytes)?;
    Ok(())
}

fn child_exit_code(pin: &str) -> u8 {
    match run_child(pin) {
        Ok(()) => 0,
        Err("worker_mismatch" | "pin_mismatch" | "invalid_pack") => EXIT_PIN_MISMATCH,
        Err("digest_mismatch") => EXIT_DIGEST_MISMATCH,
        Err(
            "invalid_archive"
            | "invalid_bgcode"
            | "unsupported_bgcode_version"
            | "checksum_mismatch"
            | "checksum_required",
        ) => EXIT_INVALID_ARCHIVE,
        Err("invalid_output") => EXIT_INVALID_OUTPUT,
        Err("bad_policy") => EXIT_BAD_POLICY,
        Err("bad_request") => EXIT_BAD_REQUEST,
        Err("resource_limit") => EXIT_RESOURCE_LIMIT,
        Err("storage_pressure") => EXIT_STORAGE_PRESSURE,
        Err(_) => 1,
    }
}

/// Isolated `__verify_fdm` child entry point (zero supervisor lock acquisition, zero stdout).
pub fn child_entry(pin: &str) -> ExitCode {
    ExitCode::from(child_exit_code(pin))
}

fn env_bounded_usize(var: &str, default: usize, min: usize, max: usize) -> Result<usize> {
    match env::var(var) {
        Ok(raw) => {
            let v: usize = raw.parse().map_err(|_| "bad_config")?;
            if !(min..=max).contains(&v) {
                return Err("bad_config");
            }
            Ok(v)
        }
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => Err("bad_config"),
    }
}

fn env_bounded_u64(var: &str, default: u64, min: u64, max: u64) -> Result<u64> {
    match env::var(var) {
        Ok(raw) => {
            let v: u64 = raw.parse().map_err(|_| "bad_config")?;
            if !(min..=max).contains(&v) {
                return Err("bad_config");
            }
            Ok(v)
        }
        Err(env::VarError::NotPresent) => Ok(default),
        Err(_) => Err("bad_config"),
    }
}

/// Dispatch `hiram orca verify {doctor | serve [--stdio]}` under isolated `$HIRAM_HOME/orca-verify`.
pub fn run_verify_cli(hiram_root: &Path, args: &[String]) -> Result<Value> {
    private_dir(hiram_root)?;
    let home = hiram_root.join("orca-verify");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = VerifyFdmEngine::load(&home, false)?;
            Ok(json!({
                "profile": "orca-verify",
                "pins": engine.pins,
                "jobKinds": ["verify-fdm.v1"],
                "inputKinds": ["gcode", "package", "bgcode"],
                "dialects": ["marlin", "klipper"],
                "independentOfOrcaSlicer": true,
            }))
        }
        [cmd] if cmd == "serve" => serve(&home, false).map(|_| Value::Null),
        [cmd, flag] if cmd == "serve" && flag == "--stdio" => {
            serve(&home, true).map(|_| Value::Null)
        }
        _ => Err("bad_arguments"),
    }
}

pub fn serve(home: &Path, pipes: bool) -> Result<()> {
    private_dir(home)?;
    let workers = env_bounded_usize("HIRAM_ORCA_VERIFY_WORKERS", DEFAULT_WORKERS, 1, 4)?;
    let queue = env_bounded_usize("HIRAM_ORCA_VERIFY_QUEUE", DEFAULT_QUEUE, 1, 64)?;
    let timeout = env_bounded_u64("HIRAM_ORCA_VERIFY_TIMEOUT", DEFAULT_TIMEOUT_SECS, 1, 300)?;
    let db = VerifyFdmJournal::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = VerifyFdmEngine::load(home, true);
    let capabilities = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "orca-verify",
        "jobKinds": ["verify-fdm.v1"],
        "inputKinds": ["gcode", "package", "bgcode"],
        "dialects": ["marlin", "klipper"],
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "limits": {
            "inputBytes": VERIFY_FDM_MAX_INPUT,
            "policyBytes": MAX_HEADER,
            "manifestBytes": MAX_HEADER,
            "outputBytes": VERIFY_FDM_MAX_OUTPUT,
            "maxArtifactFileBytes": VERIFY_FDM_MAX_OUTPUT,
            "stagingBytes": VerifyFdmAdapter::STAGING,
            "evidenceBytes": EVIDENCE,
            "historyBytes": HISTORY_BUDGET,
            "workers": workers,
            "queue": queue,
            "timeoutSeconds": timeout,
        }
    });
    service::serve(
        &db,
        engine.ok(),
        capabilities,
        workers,
        timeout,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

/// Send one v1 protocol request against `$HIRAM_HOME/orca-verify/run/worker.sock`.
pub fn call_verify(
    home: &Path,
    authority: Option<&str>,
    op: &str,
    body: Value,
    data: Vec<u8>,
) -> Result<crate::protocol::Reply> {
    hiram_runtime::client::call(VERIFY_FDM, home, authority, op, body, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Labels, Op};
    use crate::verify::Verdict;

    #[test]
    fn child_entry_harness() {
        if let Ok(pin) = env::var("HIRAM_ORCA_VERIFY_TEST_PIN") {
            let raw = child_exit_code(&pin);
            if raw != 0 {
                std::process::exit(i32::from(raw));
            }
        }
    }

    fn upload(kind: &str, data: &[u8]) -> Op {
        Op::Put(
            Put {
                kind: kind.into(),
                sha256: sha256(data),
                bytes: data.len(),
            },
            data.to_vec(),
        )
    }

    #[test]
    fn manifest_enforces_strict_xor_and_bounds() {
        let pins = VerifyFdmPins {
            worker_sha256: "1".repeat(64),
            interpreter_sha256: "2".repeat(64),
            rules_sha256: "3".repeat(64),
        };
        let blob = |n: usize| json!({"sha256": "a".repeat(64), "bytes": n});
        // Valid gcode manifest
        let ok = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "gcode": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert!(VerifyFdmManifest::parse(&ok).is_ok());

        // Valid bgcode manifest
        let ok_bg = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "bgcode": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(
            VerifyFdmManifest::parse(&ok_bg).unwrap().primary_input().0,
            "bgcode"
        );

        // Reject gcode + bgcode or package + bgcode
        let gcode_and_bg = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "gcode": blob(100),
            "bgcode": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&gcode_and_bg), Err("bad_manifest"));

        let pkg_and_bg = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "package": blob(100),
            "bgcode": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&pkg_and_bg), Err("bad_manifest"));

        // Reject both gcode and package
        let both = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "gcode": blob(100),
            "package": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&both), Err("bad_manifest"));

        // Reject neither gcode nor package
        let neither = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&neither), Err("bad_manifest"));

        // Reject explicit null optional field
        let null_ref = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "gcode": blob(100),
            "policy": blob(50),
            "reference": null,
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&null_ref), Err("bad_manifest"));

        // Reject aggregate > 32 MiB
        let over = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "gcode": blob(VERIFY_FDM_MAX_INPUT),
            "policy": blob(1),
        }))
        .unwrap();
        assert_eq!(VerifyFdmManifest::parse(&over), Err("bad_manifest"));
    }

    #[test]
    fn policy_rejects_unpinned_slice_receipt_and_bad_bounds() {
        // Default empty object is valid (defaults to a1_mini_pla).
        assert_eq!(VerifyPolicy::parse(b"{}").unwrap(), VerifyPolicy::a1_mini_pla());

        // Unknown field rejected fail-closed.
        assert_eq!(VerifyPolicy::parse(br#"{"unknownField": 1}"#), Err("bad_policy"));

        // sliceReceiptSha256 without expectedGcodeSha256 or expectedEffectiveSettingsSha256 fails closed.
        let unpinned = format!(r#"{{"sliceReceiptSha256": "{}"}}"#, "a".repeat(64));
        assert_eq!(VerifyPolicy::parse(unpinned.as_bytes()), Err("bad_policy"));

        // sliceReceiptSha256 WITH expectedGcodeSha256 succeeds.
        let pinned = format!(
            r#"{{"sliceReceiptSha256": "{}", "expectedGcodeSha256": "{}"}}"#,
            "a".repeat(64),
            "b".repeat(64)
        );
        assert!(VerifyPolicy::parse(pinned.as_bytes()).is_ok());
    }

    #[test]
    fn adapter_executes_isolated_child_and_enforces_quota() {
        let dir = Scratch::new(&env::temp_dir()).unwrap();
        let home = dir.path().join("orca-verify");
        private_dir(&home).unwrap();
        let db = VerifyFdmJournal::open(&home.join("data"), DEFAULT_QUEUE).unwrap();
        let engine = VerifyFdmEngine::load(&home, false).unwrap();

        let gcode = b"G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E0.69847 F3600\n\
G1 X100.000 Y100.000 E0.69847\n\
G1 X80.000 Y100.000 E0.69847\n\
G1 X80.000 Y80.000 E0.69847\n";
        let policy = serde_json::to_vec(&VerifyPolicy::a1_mini_pla()).unwrap();
        let manifest = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v1",
            "pins": engine.pins,
            "gcode": {"sha256": sha256(gcode), "bytes": gcode.len()},
            "policy": {"sha256": sha256(&policy), "bytes": policy.len()},
        }))
        .unwrap();
        let mh = sha256(&manifest);

        db.handle(upload("gcode", gcode), None, &Value::Null).unwrap();
        db.handle(upload("policy", &policy), None, &Value::Null).unwrap();
        db.handle(upload("manifest", &manifest), None, &Value::Null).unwrap();
        db.handle(
            Op::Submit("unit-pass".into(), mh, Labels::default()),
            Some(&engine.pins),
            &Value::Null,
        )
        .unwrap();
        let claim = db.claim(&engine.pins).unwrap().unwrap();
        let lock = db.active_lock().unwrap();
        let out = engine.run(
            claim.inputs,
            claim.manifest,
            DEFAULT_TIMEOUT_SECS,
            &AtomicBool::new(false),
            lock,
        );
        db.finish(&claim.key, &claim.token, out).unwrap();

        let snap = db.handle(Op::Lookup("unit-pass".into()), None, &Value::Null).unwrap().0;
        assert_eq!(snap["state"], "succeeded");
        let rhash = snap["receiptSha256"].as_str().unwrap();
        let rbytes = db
            .handle(
                Op::Get("unit-pass".into(), rhash.into(), "receipt".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1;
        VerifyFdmManifest::parse(&manifest)
            .unwrap()
            .verify_terminal(&rbytes, &snap)
            .unwrap();
        let fbytes = db
            .handle(
                Op::Get("unit-pass".into(), rhash.into(), "findings".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1;
        let findings: VerifyFdmFindings = serde_json::from_slice(&fbytes).unwrap();
        assert_eq!(findings.verdict, Verdict::Pass);
        assert!(!findings.authorizes_production);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    #[test]
    fn adapter_executes_isolated_child_for_bgcode_and_rejects_corrupt_crc() {
        use crate::bgcode::{self, ChecksumType, Compression, EncodeBlock, GCodeEncoding};

        let dir = Scratch::new(&env::temp_dir()).unwrap();
        let home = dir.path().join("orca-verify");
        private_dir(&home).unwrap();
        let db = VerifyFdmJournal::open(&home.join("data"), DEFAULT_QUEUE).unwrap();
        let engine = VerifyFdmEngine::load(&home, false).unwrap();

        let gcode = "G21\nG17\nG90\nM83\nM140 S60\nM190 S60\nM104 S210\nM109 S210\n\
G0 X80.000 Y80.000 Z0.200 F6000\n\
G1 X100.000 Y80.000 E0.69847 F3600\n\
G1 X100.000 Y100.000 E0.69847\n\
G1 X80.000 Y100.000 E0.69847\n\
G1 X80.000 Y80.000 E0.69847\n";
        let bgcode_bytes = bgcode::encode_bgcode(
            ChecksumType::Crc32,
            &[EncodeBlock::GCode {
                compression: Compression::Deflate,
                encoding: GCodeEncoding::MeatPack,
                no_spaces: false,
                text: gcode,
            }],
        );
        let policy = serde_json::to_vec(&VerifyPolicy::a1_mini_pla()).unwrap();

        let run_bg = |key: &str, bg: &[u8], pol: &[u8]| -> (Value, Vec<u8>) {
            let manifest = serde_json::to_vec(&json!({
                "kind": "verify-fdm.v1",
                "pins": engine.pins,
                "bgcode": {"sha256": sha256(bg), "bytes": bg.len()},
                "policy": {"sha256": sha256(pol), "bytes": pol.len()},
            }))
            .unwrap();
            let mh = sha256(&manifest);
            db.handle(upload("bgcode", bg), None, &Value::Null).unwrap();
            db.handle(upload("policy", pol), None, &Value::Null).unwrap();
            db.handle(upload("manifest", &manifest), None, &Value::Null).unwrap();
            db.handle(
                Op::Submit(key.into(), mh, Labels::default()),
                Some(&engine.pins),
                &Value::Null,
            )
            .unwrap();
            let claim = db.claim(&engine.pins).unwrap().unwrap();
            let lock = db.active_lock().unwrap();
            let out = engine.run(
                claim.inputs,
                claim.manifest,
                DEFAULT_TIMEOUT_SECS,
                &AtomicBool::new(false),
                lock,
            );
            db.finish(&claim.key, &claim.token, out).unwrap();
            let snap = db.handle(Op::Lookup(key.into()), None, &Value::Null).unwrap().0;
            (snap, manifest)
        };

        // 1. Valid Deflate+MeatPack bgcode passes with input_kind="bgcode" and decoded gcode_sha256
        let (snap_ok, manifest_ok) = run_bg("bg-unit-pass", &bgcode_bytes, &policy);
        assert_eq!(snap_ok["state"], "succeeded");
        let rhash = snap_ok["receiptSha256"].as_str().unwrap();
        let rbytes = db
            .handle(Op::Get("bg-unit-pass".into(), rhash.into(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        VerifyFdmManifest::parse(&manifest_ok)
            .unwrap()
            .verify_terminal(&rbytes, &snap_ok)
            .unwrap();
        let fbytes = db
            .handle(Op::Get("bg-unit-pass".into(), rhash.into(), "findings".into()), None, &Value::Null)
            .unwrap()
            .1;
        let findings: VerifyFdmFindings = serde_json::from_slice(&fbytes).unwrap();
        assert_eq!(findings.verdict, Verdict::Pass);
        assert_eq!(findings.input_kind, "bgcode");
        assert_eq!(findings.input_sha256, sha256(&bgcode_bytes));
        assert_eq!(findings.gcode_sha256, sha256(gcode.as_bytes()));

        // 2. Corrupt CRC maps cleanly to `invalid_archive` (EXIT_INVALID_ARCHIVE)
        let mut corrupt = bgcode_bytes.clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        let (snap_corrupt, _) = run_bg("bg-unit-corrupt", &corrupt, &policy);
        assert_eq!(snap_corrupt["state"], "failed");
        assert_eq!(snap_corrupt["code"], "invalid_archive");

        // 3. Non-GCDE garbage fails closed with `invalid_archive`
        let (snap_bad, _) = run_bg("bg-unit-bad-magic", b"NOT_BGCODE_AT_ALL", &policy);
        assert_eq!(snap_bad["state"], "failed");
        assert_eq!(snap_bad["code"], "invalid_archive");

        // 4. CRC32 policy enforcement: ChecksumType::None fails under default requireBgcodeCrc32=true,
        //    and succeeds when requireBgcodeCrc32=false.
        let no_crc_bg = bgcode::encode_bgcode(
            ChecksumType::None,
            &[EncodeBlock::GCode {
                compression: Compression::Deflate,
                encoding: GCodeEncoding::None,
                no_spaces: false,
                text: gcode,
            }],
        );
        let (snap_nocrc_strict, _) = run_bg("bg-unit-nocrc-strict", &no_crc_bg, &policy);
        assert_eq!(snap_nocrc_strict["state"], "failed");
        assert_eq!(snap_nocrc_strict["code"], "invalid_archive");

        let mut lax_policy = VerifyPolicy::a1_mini_pla();
        lax_policy.require_bgcode_crc32 = false;
        let lax_policy_bytes = serde_json::to_vec(&lax_policy).unwrap();
        let (snap_nocrc_lax, _) = run_bg("bg-unit-nocrc-lax", &no_crc_bg, &lax_policy_bytes);
        assert_eq!(snap_nocrc_lax["state"], "succeeded");
    }
}
