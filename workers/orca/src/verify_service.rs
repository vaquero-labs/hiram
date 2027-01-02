//! Supervised independent FDM verification worker profile (`verify-fdm.v1`).
//!
//! Runs in an isolated profile directory (`$HIRAM_HOME/orca-verify`) with zero
//! dependency on OrcaSlicer binaries or `$HIRAM_HOME/orca`. Every verification
//! executes inside a monitored isolated `__verify_fdm` child process.

use crate::platform::{self, OutputCapture, ProcessLimits, Scratch};
use crate::protocol::{MAX_HEADER, Put, Wire, digest, identifier, object};
use crate::verify::{
    self, INTERPRETER_TAG, RULES_TAG, ReferenceField, Verdict, VerifyFdmFindings, VerifyFdmPins,
    VerifyPolicy, VerifyReport,
};
use crate::verify_gpu::{
    self, CadSdfSpec, FdmV2CheckId, FdmV2KinematicsSummary, FdmV2StabilitySummary,
    FdmV2ThermalSummary, FdmV2Witness, PrintheadEnvelope, VERIFY_FDM_CANONICAL_V2_KIND,
    VERIFY_FDM_TELEMETRY_V2_KIND, VERIFY_FDM_V2_SCHEMA, VerifyFdmCanonicalV2, VerifyFdmTelemetryV2,
    VerifyFdmV2Bundle, VerifyFdmV2Config,
};
use crate::{Result, sha256};
use hiram_runtime::journal::{Accounting, Adapter, Journal, QuotaPolicy, private_dir};
use hiram_runtime::service::{self, Executor};
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use hiram_verify_kernel::{KERNEL_ABI_ID, MachineProfile};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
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

// ===========================================================================
// Supervised Independent `verify-fdm.v2` Worker Profile (`orca-verify-v2`)
// ===========================================================================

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

pub type VerifyFdmV2Journal = Journal<VerifyFdmV2Adapter>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmV2Manifest {
    pub kind: String,
    pub pins: VerifyFdmV2Pins,
    pub policy: BlobRef,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub gcode: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub package: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub bgcode: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub cad_spec: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "optional_blob")]
    pub reference: Option<BlobRef>,
}

impl VerifyFdmV2Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "verify-fdm.v2" || !m.pins.valid() {
            return Err("bad_manifest");
        }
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
        for opt in [m.cad_spec.as_ref(), m.reference.as_ref()].into_iter().flatten() {
            if !digest(&opt.sha256) || opt.bytes == 0 {
                return Err("bad_manifest");
            }
            total = total.checked_add(opt.bytes).ok_or("bad_manifest")?;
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
            || r["kind"] != "verify-fdm.v2"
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
        let pins_match = serde_json::from_value::<VerifyFdmV2Pins>(r["pins"].clone())
            .is_ok_and(|p| p == self.pins);
        match state {
            "succeeded" => {
                if code != "ok" || execution == 0 || !pins_match {
                    return Err("bad_receipt");
                }
                let parsed: Vec<crate::protocol::Artifact> =
                    serde_json::from_value(r["artifacts"].clone()).map_err(|_| "bad_receipt")?;
                VERIFY_FDM_V2.artifacts(&parsed).map_err(|_| "bad_receipt")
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

/// Structured findings artifact emitted by `verify-fdm.v2` (`"findings"` role).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyFdmFindingsV2 {
    pub schema_version: u32,
    pub kind: String,
    pub kernel_abi: String,
    pub dialect: verify::Dialect,
    pub input_kind: String,
    pub input_sha256: String,
    pub gcode_sha256: String,
    pub policy_sha256: String,
    pub cad_spec_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    pub pins: VerifyFdmV2Pins,
    pub verdict: Verdict,
    pub verification_content_sha256: String,
    pub checks: BTreeMap<FdmV2CheckId, Verdict>,
    pub witnesses: Vec<FdmV2Witness>,
    #[serde(default)]
    pub warnings: Vec<FdmV2Witness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinematics_summary: Option<FdmV2KinematicsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_summary: Option<FdmV2ThermalSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stability_summary: Option<FdmV2StabilitySummary>,
    #[serde(default)]
    pub exclusion_zone_violations: u32,
    pub measured_temperature_known: bool,
    pub physical_deposition_known: bool,
    pub authorizes_production: bool,
}

/// Typed `verify-fdm.v2` policy document extending `VerifyPolicy` with optional physics
/// machine profile, printhead envelope, ambient temperature (`tAmbientC`), and bounded
/// `#![no_std]` kernel resource ceilings (`physicsMaxMemoryBytes`, `physicsMaxFuel`).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyFdmV2Policy {
    #[serde(flatten)]
    pub base: VerifyPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_flow: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treat_thermal_warnings_as_fail: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printhead: Option<PrintheadEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t_ambient_c: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physics_max_memory_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physics_max_fuel: Option<u64>,
}

impl VerifyFdmV2Policy {
    /// Parse and strictly validate a `verify-fdm.v2` policy JSON payload fail-closed.
    pub fn parse(data: &[u8]) -> Result<(VerifyPolicy, VerifyFdmV2Config)> {
        parse_v2_policy_and_config(data)
    }
}

fn parse_v2_policy_and_config(data: &[u8]) -> Result<(VerifyPolicy, VerifyFdmV2Config)> {
    if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
        return Err("bad_policy");
    }
    let mut val: Value = serde_json::from_slice(data).map_err(|_| "bad_policy")?;
    let Some(map) = val.as_object_mut() else {
        return Err("bad_policy");
    };
    let mut cfg = VerifyFdmV2Config::default();
    if let Some(mp_val) = map.remove("machineProfile") {
        let preset_name = mp_val.as_str().ok_or("bad_policy")?;
        let preset = match preset_name {
            "bambu_a1_mini" => MachineProfile::bambu_a1_mini(),
            "bambu_p1s" => MachineProfile::bambu_p1s(),
            "voron_24_klipper" => MachineProfile::voron_24_klipper(),
            "prusa_mk4" => MachineProfile::prusa_mk4(),
            "elegoo_cc2_cosmos" => MachineProfile::elegoo_cc2_cosmos(),
            _ => return Err("bad_policy"),
        };
        cfg.printhead = match preset_name {
            "bambu_a1_mini" => PrintheadEnvelope::bambu_a1_mini(),
            "bambu_p1s" => PrintheadEnvelope::bambu_p1s(),
            "voron_24_klipper" => PrintheadEnvelope::voron_24(),
            "prusa_mk4" => PrintheadEnvelope::prusa_mk4(),
            "elegoo_cc2_cosmos" => PrintheadEnvelope::elegoo_cc2(),
            _ => PrintheadEnvelope::bambu_a1_mini(),
        };
        cfg.machine_profile = Some(preset);
    }
    if let Some(sf_val) = map.remove("strictFlow") {
        cfg.physics_options.strict_hiram_flow_error = sf_val.as_bool().ok_or("bad_policy")?;
    }
    if let Some(tw_val) = map.remove("treatThermalWarningsAsFail") {
        cfg.physics_options.treat_thermal_warnings_as_fail =
            tw_val.as_bool().ok_or("bad_policy")?;
    }
    if let Some(ph_val) = map.remove("printhead") {
        let ph: PrintheadEnvelope =
            serde_json::from_value(ph_val).map_err(|_| "bad_policy")?;
        ph.validate().map_err(|_| "bad_policy")?;
        cfg.printhead = ph;
    }
    if let Some(amb_val) = map.remove("tAmbientC") {
        let t_amb = amb_val.as_f64().ok_or("bad_policy")?;
        cfg.t_ambient_c = Some(verify_gpu::validate_ambient_temp_c(t_amb)?);
    }
    if let Some(mem_val) = map.remove("physicsMaxMemoryBytes") {
        let raw_u64 = mem_val.as_u64().ok_or("bad_policy")?;
        let raw_usize = usize::try_from(raw_u64).map_err(|_| "bad_policy")?;
        let validated = verify_gpu::validate_physics_max_memory_bytes(raw_usize)?;
        cfg.physics_max_memory_bytes = Some(validated);
        cfg.kernel_memory_limit_bytes = validated;
    }
    if let Some(fuel_val) = map.remove("physicsMaxFuel") {
        let raw_u64 = fuel_val.as_u64().ok_or("bad_policy")?;
        let validated = verify_gpu::validate_physics_max_fuel(raw_u64)?;
        cfg.physics_max_fuel = Some(validated);
        cfg.kernel_fuel_limit = validated;
    }
    let clean_bytes = serde_json::to_vec(&val).map_err(|_| "bad_policy")?;
    let policy = VerifyPolicy::parse(&clean_bytes)?;
    cfg.physics_options.allow_conditional_timelapse = policy.allow_conditional_m622;
    cfg.physics_options.allow_firmware_retract = policy.firmware_retract_mm.is_some();
    Ok((policy, cfg))
}

fn parse_cad_spec(data: &[u8]) -> Result<CadSdfSpec> {
    if data.is_empty() || data.len() > VERIFY_FDM_MAX_INPUT || !object(data, true) {
        return Err("bad_request");
    }
    serde_json::from_slice(data).map_err(|_| "bad_request")
}

pub struct VerifyFdmV2Adapter {
    pub quota: QuotaPolicy,
}

impl Default for VerifyFdmV2Adapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: VERIFY_FDM_V2.output,
            },
        }
    }
}

impl Adapter for VerifyFdmV2Adapter {
    type Manifest = VerifyFdmV2Manifest;
    type Pins = VerifyFdmV2Pins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (VERIFY_FDM_MAX_INPUT + MAX_HEADER);
    const WIRE: Wire = VERIFY_FDM_V2;
    const MAX_ARTIFACT_FILE: usize = VERIFY_FDM_MAX_OUTPUT;
    const IN_FLIGHT_MEMORY: usize = 2 * VERIFY_FDM_MAX_INPUT;

    fn parse(data: &[u8]) -> Result<VerifyFdmV2Manifest> {
        VerifyFdmV2Manifest::parse(data)
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "policy" => parse_v2_policy_and_config(data).map(|_| ()),
            "cad_spec" => parse_cad_spec(data).map(|_| ()),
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
                if data.is_empty() || data.len() > VERIFY_FDM_MAX_INPUT {
                    return Err("bad_request");
                }
                Ok(())
            }
            _ => Err("bad_request"),
        }
    }

    fn inputs(m: &VerifyFdmV2Manifest) -> Vec<(&str, &str, usize)> {
        let (kind, primary) = m.primary_input();
        let mut out = vec![
            (kind, primary.sha256.as_str(), primary.bytes),
            ("policy", m.policy.sha256.as_str(), m.policy.bytes),
        ];
        if let Some(ref cs) = m.cad_spec {
            out.push(("cad_spec", cs.sha256.as_str(), cs.bytes));
        }
        if let Some(ref r) = m.reference {
            out.push(("reference", r.sha256.as_str(), r.bytes));
        }
        out
    }

    fn check(pins: &VerifyFdmV2Pins, m: &VerifyFdmV2Manifest) -> Result<()> {
        if &m.pins == pins {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }

    fn receipt(m: Option<&VerifyFdmV2Manifest>) -> Value {
        json!({
            "kind": "verify-fdm.v2",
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
pub struct VerifyFdmV2Engine {
    pub pins: VerifyFdmV2Pins,
    active: PathBuf,
}

impl VerifyFdmV2Engine {
    pub fn load(home: &Path, check_env_pins: bool) -> Result<Self> {
        let pins = VerifyFdmV2Pins {
            worker_sha256: worker_hash()?,
            interpreter_sha256: sha256(INTERPRETER_TAG.as_bytes()),
            rules_sha256: sha256(RULES_TAG.as_bytes()),
            kernel_abi_sha256: sha256(KERNEL_ABI_ID.as_bytes()),
        };
        if check_env_pins {
            let checks = [
                ("HIRAM_ORCA_VERIFY_V2_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_ORCA_VERIFY_V2_INTERPRETER_SHA256", &pins.interpreter_sha256),
                ("HIRAM_ORCA_VERIFY_V2_RULES_SHA256", &pins.rules_sha256),
                ("HIRAM_ORCA_VERIFY_V2_KERNEL_ABI_SHA256", &pins.kernel_abi_sha256),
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
struct ChildMetaV2 {
    input_kind: String,
    input_sha256: String,
    policy_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cad_spec_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference_sha256: Option<String>,
    pins: VerifyFdmV2Pins,
}

fn supervise_verify_v2_child(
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
    cmd.args(["__verify_fdm_v2", worker_pin]);
    #[cfg(test)]
    cmd.args(["--exact", "verify_service::tests::child_entry_v2_harness"])
        .env("HIRAM_ORCA_VERIFY_V2_TEST_PIN", worker_pin);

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

fn bundle_to_findings_v2(
    bundle: &VerifyFdmV2Bundle,
    input_kind: &str,
    input_sha256: String,
    policy_sha256: String,
    reference_sha256: Option<String>,
    slice_receipt_sha256: Option<String>,
    pins: VerifyFdmV2Pins,
) -> VerifyFdmFindingsV2 {
    VerifyFdmFindingsV2 {
        schema_version: VERIFY_FDM_V2_SCHEMA,
        kind: "verify-fdm.findings.v2".to_owned(),
        kernel_abi: bundle.canonical.kernel_abi.clone(),
        dialect: bundle.canonical.dialect,
        input_kind: input_kind.to_owned(),
        input_sha256,
        gcode_sha256: bundle.canonical.gcode_sha256.clone(),
        policy_sha256,
        cad_spec_sha256: bundle.canonical.cad_spec_sha256.clone(),
        reference_sha256,
        effective_settings_sha256: bundle.effective_settings_sha256.clone(),
        slice_receipt_sha256,
        pins,
        verdict: bundle.canonical.verdict,
        verification_content_sha256: bundle.verification_content_sha256.clone(),
        checks: bundle.canonical.checks.clone(),
        witnesses: bundle.canonical.witnesses.clone(),
        warnings: bundle.canonical.warnings.clone(),
        kinematics_summary: bundle.canonical.kinematics_summary.clone(),
        thermal_summary: bundle.canonical.thermal_summary.clone(),
        stability_summary: bundle.canonical.stability_summary.clone(),
        exclusion_zone_violations: bundle.canonical.exclusion_zone_violations,
        measured_temperature_known: false,
        physical_deposition_known: false,
        authorizes_production: false,
    }
}

impl Executor<VerifyFdmV2Adapter> for VerifyFdmV2Engine {
    fn pins(&self) -> &VerifyFdmV2Pins {
        &self.pins
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(code, "invalid_pack" | "worker_mismatch")
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: VerifyFdmV2Manifest,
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
        let expected_len =
            2 + usize::from(manifest.cad_spec.is_some()) + usize::from(manifest.reference.is_some());
        if inputs.len() != expected_len {
            return Err("integrity_lost");
        }
        let (input_kind, primary_blob) = manifest.primary_input();
        let primary_bytes = &inputs[0];
        let policy_bytes = &inputs[1];
        let mut cursor = 2usize;
        let cad_bytes = if manifest.cad_spec.is_some() {
            let b = inputs.get(cursor).map(Vec::as_slice);
            cursor += 1;
            b
        } else {
            None
        };
        let ref_bytes = if manifest.reference.is_some() {
            inputs.get(cursor).map(Vec::as_slice)
        } else {
            None
        };

        if primary_bytes.len() != primary_blob.bytes
            || sha256(primary_bytes) != primary_blob.sha256
            || policy_bytes.len() != manifest.policy.bytes
            || sha256(policy_bytes) != manifest.policy.sha256
        {
            return Err("integrity_lost");
        }
        if let Some(ref cs_blob) = manifest.cad_spec
            && (cad_bytes.map(<[u8]>::len) != Some(cs_blob.bytes)
                || cad_bytes.map(sha256).as_deref() != Some(cs_blob.sha256.as_str()))
        {
            return Err("integrity_lost");
        }
        if let Some(ref ref_blob) = manifest.reference
            && (ref_bytes.map(<[u8]>::len) != Some(ref_blob.bytes)
                || ref_bytes.map(sha256).as_deref() != Some(ref_blob.sha256.as_str()))
        {
            return Err("integrity_lost");
        }
        let (policy, _) = parse_v2_policy_and_config(policy_bytes)?;

        private_dir(&self.active)?;
        let dir = Scratch::new(&self.active)?;
        fs::write(dir.path().join("input"), primary_bytes).map_err(|_| "storage_pressure")?;
        fs::write(dir.path().join("policy"), policy_bytes).map_err(|_| "storage_pressure")?;
        if let Some(cb) = cad_bytes {
            fs::write(dir.path().join("cad_spec"), cb).map_err(|_| "storage_pressure")?;
        }
        if let Some(rb) = ref_bytes {
            fs::write(dir.path().join("reference"), rb).map_err(|_| "storage_pressure")?;
        }
        let meta = ChildMetaV2 {
            input_kind: input_kind.to_owned(),
            input_sha256: primary_blob.sha256.clone(),
            policy_sha256: manifest.policy.sha256.clone(),
            cad_spec_sha256: manifest.cad_spec.as_ref().map(|c| c.sha256.clone()),
            reference_sha256: manifest.reference.as_ref().map(|r| r.sha256.clone()),
            pins: self.pins.clone(),
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(|_| "invalid_output")?;
        fs::write(dir.path().join("meta"), meta_bytes).map_err(|_| "storage_pressure")?;

        supervise_verify_v2_child(dir.path(), &self.pins.worker_sha256, timeout, cancel, lock)?;

        let findings_bytes =
            read_bounded_file(dir.path().join("findings"), VERIFY_FDM_MAX_OUTPUT, "invalid_output")?;
        let canonical_bytes =
            read_bounded_file(dir.path().join("canonical"), VERIFY_FDM_MAX_OUTPUT, "invalid_output")?;
        let telemetry_bytes =
            read_bounded_file(dir.path().join("telemetry"), VERIFY_FDM_MAX_OUTPUT, "invalid_output")?;

        // Self-verify all 3 artifacts strictly against manifest, pins, and canonical invariants.
        let canon_val: Value =
            serde_json::from_slice(&canonical_bytes).map_err(|_| "invalid_output")?;
        verify_gpu::validate_no_non_canonical_keys(&canon_val).map_err(|_| "invalid_output")?;
        let canonical: VerifyFdmCanonicalV2 =
            serde_json::from_slice(&canonical_bytes).map_err(|_| "invalid_output")?;
        let findings: VerifyFdmFindingsV2 =
            serde_json::from_slice(&findings_bytes).map_err(|_| "invalid_output")?;
        let telemetry: VerifyFdmTelemetryV2 =
            serde_json::from_slice(&telemetry_bytes).map_err(|_| "invalid_output")?;

        let actual_content_sha = sha256(&canonical_bytes);
        if canonical.schema_version != VERIFY_FDM_V2_SCHEMA
            || canonical.kind != VERIFY_FDM_CANONICAL_V2_KIND
            || canonical.authorizes_production
            || canonical.measured_temperature_known
            || canonical.physical_deposition_known
            || findings.schema_version != VERIFY_FDM_V2_SCHEMA
            || findings.kind != "verify-fdm.findings.v2"
            || findings.authorizes_production
            || findings.measured_temperature_known
            || findings.physical_deposition_known
            || findings.input_kind != input_kind
            || findings.input_sha256 != primary_blob.sha256
            || findings.policy_sha256 != manifest.policy.sha256
            || findings.pins != self.pins
            || findings.verdict != canonical.verdict
            || findings.checks != canonical.checks
            || findings.verification_content_sha256 != actual_content_sha
            || telemetry.kind != VERIFY_FDM_TELEMETRY_V2_KIND
            || telemetry.verification_content_sha256 != actual_content_sha
        {
            return Err("invalid_output");
        }
        if let Some(ref exp) = policy.expected_gcode_sha256
            && &findings.gcode_sha256 != exp
        {
            return Err("digest_mismatch");
        }
        if let Some(ref exp) = policy.expected_effective_settings_sha256
            && findings.effective_settings_sha256.as_deref() != Some(exp.as_str())
        {
            return Err("digest_mismatch");
        }
        let total_out = findings_bytes
            .len()
            .saturating_add(canonical_bytes.len())
            .saturating_add(telemetry_bytes.len());
        if total_out > VERIFY_FDM_MAX_OUTPUT {
            return Err("resource_limit");
        }
        Ok(vec![
            ("findings", findings_bytes),
            ("canonical", canonical_bytes),
            ("telemetry", telemetry_bytes),
        ])
    }
}

fn run_child_v2(pin: &str) -> Result<()> {
    if worker_hash()? != pin {
        return Err("worker_mismatch");
    }
    let meta_bytes = read_bounded_file("meta", MAX_HEADER, "invalid_output")?;
    let meta: ChildMetaV2 = serde_json::from_slice(&meta_bytes).map_err(|_| "invalid_output")?;
    let policy_bytes = read_bounded_file("policy", MAX_HEADER, "bad_policy")?;
    let (policy, cfg) = parse_v2_policy_and_config(&policy_bytes)?;
    let input_bytes = read_bounded_file("input", VERIFY_FDM_MAX_INPUT, "bad_request")?;

    let cad_spec = if Path::new("cad_spec")
        .try_exists()
        .map_err(|_| "verification_failed")?
    {
        let cb = read_bounded_file("cad_spec", VERIFY_FDM_MAX_INPUT, "bad_request")?;
        Some(parse_cad_spec(&cb)?)
    } else {
        None
    };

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

    let bundle = match meta.input_kind.as_str() {
        "gcode" => {
            if input_bytes.contains(&0) {
                return Err("bad_request");
            }
            let text = std::str::from_utf8(&input_bytes).map_err(|_| "bad_request")?;
            if let Some(ref exp) = policy.expected_gcode_sha256
                && &sha256(text.as_bytes()) != exp
            {
                return Err("digest_mismatch");
            }
            verify_gpu::verify_fdm_v2_with_reference(
                text,
                &policy,
                cad_spec.as_ref(),
                reference_field.as_ref(),
                &cfg,
            )?
        }
        "package" => verify_gpu::verify_fdm_v2_package(
            &input_bytes,
            &policy,
            cad_spec.as_ref(),
            reference_field.as_ref(),
            &cfg,
        )?,
        "bgcode" => {
            if !input_bytes.starts_with(&crate::bgcode::MAGIC) {
                return Err("invalid_bgcode");
            }
            verify_gpu::verify_fdm_v2_bgcode(
                &input_bytes,
                &policy,
                cad_spec.as_ref(),
                reference_field.as_ref(),
                &cfg,
            )?
        }
        _ => return Err("bad_request"),
    };

    let findings = bundle_to_findings_v2(
        &bundle,
        &meta.input_kind,
        meta.input_sha256,
        meta.policy_sha256,
        meta.reference_sha256,
        policy.slice_receipt_sha256.clone(),
        meta.pins,
    );
    let findings_bytes = serde_json::to_vec(&findings).map_err(|_| "invalid_output")?;
    let telemetry_bytes = serde_json::to_vec(&bundle.telemetry).map_err(|_| "invalid_output")?;
    write_child_output("findings", &findings_bytes)?;
    write_child_output("canonical", &bundle.canonical_bytes)?;
    write_child_output("telemetry", &telemetry_bytes)?;
    Ok(())
}

fn child_v2_exit_code(pin: &str) -> u8 {
    match run_child_v2(pin) {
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
        Err("bad_policy" | "bad_v2_config" | "invalid_printhead_envelope") => EXIT_BAD_POLICY,
        Err("bad_request") => EXIT_BAD_REQUEST,
        Err("resource_limit") => EXIT_RESOURCE_LIMIT,
        Err("storage_pressure") => EXIT_STORAGE_PRESSURE,
        Err(_) => 1,
    }
}

/// Isolated `__verify_fdm_v2` child entry point (zero supervisor lock acquisition, zero stdout).
pub fn child_entry_v2(pin: &str) -> ExitCode {
    ExitCode::from(child_v2_exit_code(pin))
}

fn run_one_shot_v2_check(args: &[String]) -> Result<Value> {
    let mut gcode_path: Option<&str> = None;
    let mut pkg_path: Option<&str> = None;
    let mut bgcode_path: Option<&str> = None;
    let mut policy_path: Option<&str> = None;
    let mut cad_path: Option<&str> = None;
    let mut ref_path: Option<&str> = None;
    let mut cli_ambient_temp_c: Option<f64> = None;
    let mut cli_physics_max_memory_bytes: Option<usize> = None;
    let mut cli_physics_max_fuel: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args.get(i + 1).map(String::as_str).ok_or("bad_arguments")?;
        match flag {
            "--gcode" => gcode_path = Some(val),
            "--package" => pkg_path = Some(val),
            "--bgcode" => bgcode_path = Some(val),
            "--policy" => policy_path = Some(val),
            "--cad-spec" => cad_path = Some(val),
            "--reference" => ref_path = Some(val),
            "--ambient-temp-c" => {
                let parsed: f64 = val.parse().map_err(|_| "bad_policy")?;
                cli_ambient_temp_c = Some(verify_gpu::validate_ambient_temp_c(parsed)?);
            }
            "--physics-max-memory-bytes" => {
                let parsed: usize = val.parse().map_err(|_| "bad_policy")?;
                cli_physics_max_memory_bytes =
                    Some(verify_gpu::validate_physics_max_memory_bytes(parsed)?);
            }
            "--physics-max-fuel" => {
                let parsed: u64 = val.parse().map_err(|_| "bad_policy")?;
                cli_physics_max_fuel = Some(verify_gpu::validate_physics_max_fuel(parsed)?);
            }
            _ => return Err("bad_arguments"),
        }
        i += 2;
    }

    let (input_kind, input_path) = match (gcode_path, pkg_path, bgcode_path) {
        (Some(p), None, None) => ("gcode", p),
        (None, Some(p), None) => ("package", p),
        (None, None, Some(p)) => ("bgcode", p),
        _ => return Err("bad_arguments"),
    };

    let input_bytes = read_bounded_file(input_path, VERIFY_FDM_MAX_INPUT, "bad_request")?;
    let (policy_bytes, policy, mut cfg) = if let Some(pp) = policy_path {
        let pb = read_bounded_file(pp, MAX_HEADER, "bad_policy")?;
        let (pol, cfg) = parse_v2_policy_and_config(&pb)?;
        (pb, pol, cfg)
    } else {
        let pol = VerifyPolicy::a1_mini_pla();
        let pb = serde_json::to_vec(&pol).map_err(|_| "bad_policy")?;
        (pb, pol, VerifyFdmV2Config::default())
    };
    if let Some(t_amb) = cli_ambient_temp_c {
        cfg.t_ambient_c = Some(t_amb);
    }
    if let Some(mem) = cli_physics_max_memory_bytes {
        cfg.physics_max_memory_bytes = Some(mem);
        cfg.kernel_memory_limit_bytes = mem;
    }
    if let Some(fuel) = cli_physics_max_fuel {
        cfg.physics_max_fuel = Some(fuel);
        cfg.kernel_fuel_limit = fuel;
    }
    let cad_spec = if let Some(cp) = cad_path {
        let cb = read_bounded_file(cp, VERIFY_FDM_MAX_INPUT, "bad_request")?;
        Some(parse_cad_spec(&cb)?)
    } else {
        None
    };
    let (reference_field, ref_sha) = if let Some(rp) = ref_path {
        let rb = read_bounded_file(rp, VERIFY_FDM_MAX_INPUT, "bad_request")?;
        if rb.contains(&0) {
            return Err("bad_request");
        }
        let rt = std::str::from_utf8(&rb).map_err(|_| "bad_request")?;
        let rf = ReferenceField::from_gcode(rt, &policy).map_err(|_| "bad_request")?;
        (Some(rf), Some(sha256(&rb)))
    } else {
        (None, None)
    };

    let bundle = match input_kind {
        "gcode" => {
            if input_bytes.contains(&0) {
                return Err("bad_request");
            }
            let text = std::str::from_utf8(&input_bytes).map_err(|_| "bad_request")?;
            if let Some(ref exp) = policy.expected_gcode_sha256
                && &sha256(text.as_bytes()) != exp
            {
                return Err("digest_mismatch");
            }
            verify_gpu::verify_fdm_v2_with_reference(
                text,
                &policy,
                cad_spec.as_ref(),
                reference_field.as_ref(),
                &cfg,
            )?
        }
        "package" => verify_gpu::verify_fdm_v2_package(
            &input_bytes,
            &policy,
            cad_spec.as_ref(),
            reference_field.as_ref(),
            &cfg,
        )?,
        "bgcode" => verify_gpu::verify_fdm_v2_bgcode(
            &input_bytes,
            &policy,
            cad_spec.as_ref(),
            reference_field.as_ref(),
            &cfg,
        )?,
        _ => return Err("bad_arguments"),
    };
    if let Some(ref exp) = policy.expected_gcode_sha256
        && &bundle.canonical.gcode_sha256 != exp
    {
        return Err("digest_mismatch");
    }
    if let Some(ref exp) = policy.expected_effective_settings_sha256
        && bundle.effective_settings_sha256.as_deref() != Some(exp.as_str())
    {
        return Err("digest_mismatch");
    }

    let pins = VerifyFdmV2Pins {
        worker_sha256: worker_hash()?,
        interpreter_sha256: sha256(INTERPRETER_TAG.as_bytes()),
        rules_sha256: sha256(RULES_TAG.as_bytes()),
        kernel_abi_sha256: sha256(KERNEL_ABI_ID.as_bytes()),
    };
    let findings = bundle_to_findings_v2(
        &bundle,
        input_kind,
        sha256(&input_bytes),
        sha256(&policy_bytes),
        ref_sha,
        policy.slice_receipt_sha256.clone(),
        pins,
    );
    Ok(json!({
        "kind": "verify-fdm.v2",
        "verdict": bundle.canonical.verdict,
        "authorizesProduction": false,
        "measuredTemperatureKnown": false,
        "physicalDepositionKnown": false,
        "verificationContentSha256": bundle.verification_content_sha256,
        "canonical": bundle.canonical,
        "findings": findings,
        "telemetry": bundle.telemetry,
    }))
}

/// Dispatch `hiram orca verify-v2 {doctor | serve [--stdio] | check ...}` under isolated
/// `$HIRAM_HOME/orca-verify-v2`.
pub fn run_verify_v2_cli(hiram_root: &Path, args: &[String]) -> Result<Value> {
    if let Some((first, rest)) = args.split_first()
        && first == "check"
    {
        return run_one_shot_v2_check(rest);
    }
    private_dir(hiram_root)?;
    let home = hiram_root.join("orca-verify-v2");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = VerifyFdmV2Engine::load(&home, false)?;
            Ok(json!({
                "profile": "orca-verify-v2",
                "pins": engine.pins,
                "kernelAbi": KERNEL_ABI_ID,
                "jobKinds": ["verify-fdm.v2"],
                "inputKinds": ["gcode", "package", "bgcode"],
                "roles": ["findings", "canonical", "telemetry"],
                "dialects": ["marlin", "klipper"],
                "independentOfOrcaSlicer": true,
            }))
        }
        [cmd] if cmd == "serve" => serve_v2(&home, false).map(|_| Value::Null),
        [cmd, flag] if cmd == "serve" && flag == "--stdio" => {
            serve_v2(&home, true).map(|_| Value::Null)
        }
        _ => Err("bad_arguments"),
    }
}

pub fn serve_v2(home: &Path, pipes: bool) -> Result<()> {
    private_dir(home)?;
    let workers = env_bounded_usize("HIRAM_ORCA_VERIFY_WORKERS", DEFAULT_WORKERS, 1, 4)?;
    let queue = env_bounded_usize("HIRAM_ORCA_VERIFY_QUEUE", DEFAULT_QUEUE, 1, 64)?;
    let timeout = env_bounded_u64("HIRAM_ORCA_VERIFY_TIMEOUT", DEFAULT_TIMEOUT_SECS, 1, 300)?;
    let db = VerifyFdmV2Journal::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = VerifyFdmV2Engine::load(home, true);
    let capabilities = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "orca-verify-v2",
        "kernelAbi": KERNEL_ABI_ID,
        "jobKinds": ["verify-fdm.v2"],
        "inputKinds": ["gcode", "package", "bgcode"],
        "roles": ["findings", "canonical", "telemetry"],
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
            "stagingBytes": VerifyFdmV2Adapter::STAGING,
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

/// Send one v1 protocol request against `$HIRAM_HOME/orca-verify-v2/run/worker.sock`.
pub fn call_verify_v2(
    home: &Path,
    authority: Option<&str>,
    op: &str,
    body: Value,
    data: Vec<u8>,
) -> Result<crate::protocol::Reply> {
    hiram_runtime::client::call(VERIFY_FDM_V2, home, authority, op, body, data)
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

    #[test]
    fn child_entry_v2_harness() {
        if let Ok(pin) = env::var("HIRAM_ORCA_VERIFY_V2_TEST_PIN") {
            let raw = child_v2_exit_code(&pin);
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

    #[test]
    fn manifest_v2_enforces_strict_xor_and_bounds() {
        let pins = VerifyFdmV2Pins {
            worker_sha256: "1".repeat(64),
            interpreter_sha256: "2".repeat(64),
            rules_sha256: "3".repeat(64),
            kernel_abi_sha256: "4".repeat(64),
        };
        let blob = |n: usize| json!({"sha256": "b".repeat(64), "bytes": n});

        let ok_bg = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": pins,
            "bgcode": blob(256),
            "policy": blob(64),
            "cadSpec": blob(128),
        }))
        .unwrap();
        let parsed = VerifyFdmV2Manifest::parse(&ok_bg).unwrap();
        assert_eq!(parsed.primary_input().0, "bgcode");
        assert!(parsed.cad_spec.is_some());

        // Reject gcode + bgcode together
        let both = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": pins,
            "gcode": blob(100),
            "bgcode": blob(100),
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmV2Manifest::parse(&both), Err("bad_manifest"));

        // Reject missing primary input
        let none = serde_json::to_vec(&json!({
            "kind": "verify-fdm.v2",
            "pins": pins,
            "policy": blob(50),
        }))
        .unwrap();
        assert_eq!(VerifyFdmV2Manifest::parse(&none), Err("bad_manifest"));
    }

    #[test]
    fn adapter_v2_executes_isolated_child_for_gcode_and_bgcode() {
        use crate::bgcode::{self, ChecksumType, Compression, EncodeBlock, GCodeEncoding};

        let dir = Scratch::new(&env::temp_dir()).unwrap();
        let home = dir.path().join("orca-verify-v2");
        private_dir(&home).unwrap();
        let db = VerifyFdmV2Journal::open(&home.join("data"), DEFAULT_QUEUE).unwrap();
        let engine = VerifyFdmV2Engine::load(&home, false).unwrap();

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
                no_spaces: true,
                text: gcode,
            }],
        );
        let policy = serde_json::to_vec(&VerifyPolicy::a1_mini_pla()).unwrap();

        let run_v2 = |key: &str, kind: &str, data: &[u8]| -> (Value, Vec<u8>) {
            let mut m = json!({
                "kind": "verify-fdm.v2",
                "pins": engine.pins,
                "policy": {"sha256": sha256(&policy), "bytes": policy.len()},
            });
            m[kind] = json!({"sha256": sha256(data), "bytes": data.len()});
            let manifest = serde_json::to_vec(&m).unwrap();
            let mh = sha256(&manifest);
            db.handle(upload(kind, data), None, &Value::Null).unwrap();
            db.handle(upload("policy", &policy), None, &Value::Null).unwrap();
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

        let (snap_gc, man_gc) = run_v2("v2-unit-gcode", "gcode", gcode.as_bytes());
        assert_eq!(snap_gc["state"], "succeeded");
        let rhash_gc = snap_gc["receiptSha256"].as_str().unwrap();
        let rbytes_gc = db
            .handle(
                Op::Get("v2-unit-gcode".into(), rhash_gc.into(), "receipt".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1;
        VerifyFdmV2Manifest::parse(&man_gc)
            .unwrap()
            .verify_terminal(&rbytes_gc, &snap_gc)
            .unwrap();
        let canon_gc = db
            .handle(
                Op::Get("v2-unit-gcode".into(), rhash_gc.into(), "canonical".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1;
        let find_gc: VerifyFdmFindingsV2 = serde_json::from_slice(
            &db.handle(
                Op::Get("v2-unit-gcode".into(), rhash_gc.into(), "findings".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1,
        )
        .unwrap();
        let tele_gc: VerifyFdmTelemetryV2 = serde_json::from_slice(
            &db.handle(
                Op::Get("v2-unit-gcode".into(), rhash_gc.into(), "telemetry".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1,
        )
        .unwrap();
        assert_eq!(find_gc.verdict, Verdict::Pass);
        assert!(!find_gc.authorizes_production);
        assert!(!find_gc.measured_temperature_known);
        assert!(!find_gc.physical_deposition_known);
        assert_eq!(find_gc.verification_content_sha256, sha256(&canon_gc));
        assert_eq!(tele_gc.verification_content_sha256, sha256(&canon_gc));

        let (snap_bg, _) = run_v2("v2-unit-bgcode", "bgcode", &bgcode_bytes);
        assert_eq!(snap_bg["state"], "succeeded");
        let rhash_bg = snap_bg["receiptSha256"].as_str().unwrap();
        let canon_bg = db
            .handle(
                Op::Get("v2-unit-bgcode".into(), rhash_bg.into(), "canonical".into()),
                None,
                &Value::Null,
            )
            .unwrap()
            .1;
        assert_eq!(
            sha256(&canon_gc),
            sha256(&canon_bg),
            "decoded .bgcode must produce bit-identical verify-fdm.canonical.v2 bytes"
        );
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    }

    #[test]
    fn v2_policy_parses_and_validates_ambient_temp_and_physics_budgets_fail_closed() {
        let pol = VerifyFdmV2Policy {
            base: VerifyPolicy::bambu_p1s_pla(),
            machine_profile: Some("bambu_p1s".to_owned()),
            t_ambient_c: Some(25.0),
            physics_max_memory_bytes: Some(verify_gpu::MAX_ALLOWED_PHYSICS_MEMORY_BYTES),
            physics_max_fuel: Some(verify_gpu::MAX_ALLOWED_PHYSICS_FUEL),
            ..VerifyFdmV2Policy::default()
        };
        let bytes = serde_json::to_vec(&pol).unwrap();
        let (_, cfg) = VerifyFdmV2Policy::parse(&bytes).unwrap();
        assert_eq!(cfg.t_ambient_c, Some(25.0));
        assert_eq!(
            cfg.physics_max_memory_bytes,
            Some(verify_gpu::MAX_ALLOWED_PHYSICS_MEMORY_BYTES)
        );
        assert_eq!(
            cfg.physics_max_fuel,
            Some(verify_gpu::MAX_ALLOWED_PHYSICS_FUEL)
        );

        for invalid in [
            r#"{"tAmbientC": -50.1}"#,
            r#"{"tAmbientC": 200.1}"#,
            r#"{"tAmbientC": null}"#,
            r#"{"physicsMaxMemoryBytes": 0}"#,
            r#"{"physicsMaxMemoryBytes": 134217729}"#,
            r#"{"physicsMaxFuel": 0}"#,
            r#"{"physicsMaxFuel": 2000000001}"#,
        ] {
            assert_eq!(
                VerifyFdmV2Policy::parse(invalid.as_bytes()).unwrap_err(),
                "bad_policy",
                "expected bad_policy for {invalid}"
            );
        }
    }
}
