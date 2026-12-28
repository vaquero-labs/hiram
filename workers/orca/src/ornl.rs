//! Out-of-process `ORNLSlicer` (`GPL-3.0-only`) console adapter under isolated `$HIRAM_HOME/ornl`.
//!
//! Strictly NEVER linked in-process: pins an external `ORNLSlicer` CLI binary by SHA-256
//! (`HIRAM_ORNL_BIN` or `$HIRAM_HOME/ornl/bin/{slicer2_cli,ORNLSlicer}`), runs every slice
//! in a monitored scratch subprocess (`env_clear()`, active lock fence, bounded wall/CPU/RSS),
//! stores payloads via Wave 2A/2B `OBJECTS` CAS (`64 MiB` max input / `256 MiB` max output),
//! and splits non-deterministic `elapsedMs` & generator timestamps strictly into `telemetry`.

use crate::platform::{self, OutputCapture, ProcessLimits, Scratch};
use crate::protocol::{MAX_HEADER, Put, Wire, digest, identifier, object};
use crate::service::{motion_equivalence_sha256, extract_generator_timestamp_comments};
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
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub const ORNL_LICENSE: &str = "GPL-3.0-only";
pub const ORNL_BIN_ENV: &str = "HIRAM_ORNL_BIN";
pub const ORNL_MAX_INPUT: usize = 64 << 20;
pub const ORNL_MAX_OUTPUT: usize = 256 << 20;

pub const ORNL_WIRE: Wire = Wire {
    uploads: &[("mesh", ORNL_MAX_INPUT), ("settings", MAX_HEADER)],
    roles: &["gcode", "report", "telemetry"],
    output: ORNL_MAX_OUTPUT,
};

pub const ORNL_EVIDENCE: usize = 2 << 30;
pub const ORNL_HISTORY_BUDGET: usize = 256 << 20;
pub const ORNL_HISTORY_MIN_HEADROOM: usize = 1 << 20;
pub const ORNL_MIN_FREE_DISK: u64 = 16 << 20;

const DEFAULT_WORKERS: usize = 1;
const DEFAULT_QUEUE: usize = 16;
const DEFAULT_TIMEOUT_SECS: u64 = 300;
const ORNL_ADAPTER_TAG: &str = "hiram-ornl-console-v1";

pub type OrnlJournal = Journal<OrnlAdapter>;
pub type OrnlFiles = Vec<(&'static str, Vec<u8>)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrnlBlobRef {
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OrnlPins {
    pub worker_sha256: String,
    pub engine_sha256: String,
    pub adapter_sha256: String,
}

impl OrnlPins {
    pub fn valid(&self) -> bool {
        [&self.worker_sha256, &self.engine_sha256, &self.adapter_sha256]
            .iter()
            .all(|s| digest(s))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OrnlManifest {
    pub kind: String,
    pub pins: OrnlPins,
    pub mesh: OrnlBlobRef,
    pub settings: OrnlBlobRef,
}

impl OrnlManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "slice-ornl.v1" || !m.pins.valid() {
            return Err("bad_manifest");
        }
        if !digest(&m.mesh.sha256)
            || !(1..=ORNL_MAX_INPUT).contains(&m.mesh.bytes)
            || !digest(&m.settings.sha256)
            || !(1..=MAX_HEADER).contains(&m.settings.bytes)
        {
            return Err("bad_manifest");
        }
        let total = m.mesh.bytes.checked_add(m.settings.bytes).ok_or("bad_manifest")?;
        if total > ORNL_MAX_INPUT {
            return Err("bad_manifest");
        }
        Ok(m)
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
            || r["kind"] != "slice-ornl.v1"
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
        let pins_match = serde_json::from_value::<OrnlPins>(r["pins"].clone())
            .is_ok_and(|p| p == self.pins);
        match state {
            "succeeded" => {
                if code != "ok" || execution == 0 || !pins_match {
                    return Err("bad_receipt");
                }
                let parsed: Vec<crate::protocol::Artifact> =
                    serde_json::from_value(r["artifacts"].clone()).map_err(|_| "bad_receipt")?;
                ORNL_WIRE.artifacts(&parsed).map_err(|_| "bad_receipt")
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
                if execution > 0 && !pins_match {
                    return Err("bad_receipt");
                }
                Ok(())
            }
            _ => Err("bad_receipt"),
        }
    }
}

/// Canonical, deterministic ORNL slice report (zero wall-clock timestamps or `elapsedMs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OrnlCanonicalReport {
    pub schema_version: u32,
    pub kind: String,
    pub mesh_sha256: String,
    pub settings_sha256: String,
    pub motion_equivalence_sha256: String,
    pub line_count: usize,
    pub extrusion_moves: usize,
    pub engine_license: String,
    pub external_process_only: bool,
    pub linked_in_process: bool,
}

/// Volatile per-execution telemetry strictly isolated into the `telemetry` artifact role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OrnlTelemetry {
    pub schema_version: u32,
    pub kind: String,
    pub elapsed_ms: u64,
    pub raw_gcode_sha256: String,
    pub generator_timestamp_comments: Vec<String>,
}

pub struct OrnlAdapter {
    pub quota: QuotaPolicy,
}

impl Default for OrnlAdapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: ORNL_EVIDENCE,
                history_budget: ORNL_HISTORY_BUDGET,
                history_headroom: ORNL_HISTORY_MIN_HEADROOM,
                min_free_disk: ORNL_MIN_FREE_DISK,
                wire_output: ORNL_WIRE.output,
            },
        }
    }
}

impl Adapter for OrnlAdapter {
    type Manifest = OrnlManifest;
    type Pins = OrnlPins;
    type Outputs = OrnlFiles;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (ORNL_MAX_INPUT + MAX_HEADER);
    const WIRE: Wire = ORNL_WIRE;
    const MAX_ARTIFACT_FILE: usize = ORNL_MAX_OUTPUT;
    const IN_FLIGHT_MEMORY: usize = 2 * ORNL_MAX_INPUT;
    const CAS_ENABLED: bool = true;

    fn parse(data: &[u8]) -> Result<OrnlManifest> {
        OrnlManifest::parse(data)
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "mesh" => {
                if data.is_empty() || data.len() > ORNL_MAX_INPUT {
                    return Err("bad_request");
                }
                Ok(())
            }
            "settings" => {
                if data.is_empty() || data.len() > MAX_HEADER || !object(data, true) {
                    return Err("bad_request");
                }
                Ok(())
            }
            _ => Err("bad_request"),
        }
    }

    fn inputs(m: &OrnlManifest) -> Vec<(&str, &str, usize)> {
        vec![
            ("mesh", m.mesh.sha256.as_str(), m.mesh.bytes),
            ("settings", m.settings.sha256.as_str(), m.settings.bytes),
        ]
    }

    fn check(pins: &OrnlPins, m: &OrnlManifest) -> Result<()> {
        if &m.pins == pins {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }

    fn receipt(m: Option<&OrnlManifest>) -> Value {
        json!({
            "kind": "slice-ornl.v1",
            "pins": m.map(|m| &m.pins),
        })
    }

    fn artifacts(output: &OrnlFiles) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }

    fn validate_outputs(_manifest: Option<&OrnlManifest>, output: &OrnlFiles) -> Result<()> {
        let report_bytes = output
            .iter()
            .find(|(r, _)| *r == "report")
            .map(|(_, d)| d.as_slice())
            .ok_or("invalid_output")?;
        let val: Value = serde_json::from_slice(report_bytes).map_err(|_| "invalid_output")?;
        if val.get("elapsedMs").is_some() || val.get("generatedAt").is_some() {
            return Err("invalid_output");
        }
        let parsed: OrnlCanonicalReport =
            serde_json::from_slice(report_bytes).map_err(|_| "invalid_output")?;
        if parsed.engine_license != ORNL_LICENSE
            || !parsed.external_process_only
            || parsed.linked_in_process
        {
            return Err("invalid_output");
        }
        let telemetry_bytes = output
            .iter()
            .find(|(r, _)| *r == "telemetry")
            .map(|(_, d)| d.as_slice())
            .ok_or("invalid_output")?;
        let tel: OrnlTelemetry =
            serde_json::from_slice(telemetry_bytes).map_err(|_| "invalid_output")?;
        if tel.schema_version != 1 || tel.kind != "slice-ornl.telemetry.v1" {
            return Err("invalid_output");
        }
        Ok(())
    }

    fn store(db: &Db, key: &str, output: &OrnlFiles) -> Result<()> {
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

fn is_executable_file(path: &Path) -> bool {
    path.is_absolute()
        && fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
}

/// Resolve the pinned external `ORNLSlicer` binary path from `HIRAM_ORNL_BIN` or
/// `$HIRAM_HOME/ornl/bin/{slicer2_cli,ORNLSlicer}`. Never uses unpinned ambient PATH.
pub fn discover_ornl_binary(home: &Path) -> Result<PathBuf> {
    if let Some(raw) = env::var_os(ORNL_BIN_ENV) {
        if raw.is_empty() {
            return Err("engine_not_installed");
        }
        let candidate = PathBuf::from(raw);
        if is_executable_file(&candidate) {
            return candidate.canonicalize().map_err(|_| "engine_not_installed");
        }
        return Err("engine_not_installed");
    }
    for name in ["slicer2_cli", "ORNLSlicer", "ORNLSlicer2"] {
        let candidate = home.join("bin").join(name);
        if is_executable_file(&candidate) {
            return candidate.canonicalize().map_err(|_| "engine_not_installed");
        }
    }
    Err("engine_not_installed")
}

fn worker_hash() -> Result<String> {
    let exe = env::current_exe().map_err(|_| "worker_mismatch")?;
    platform::installed_digest_cached(&exe).map_err(|_| "worker_mismatch")
}

#[derive(Clone, Debug)]
pub struct OrnlEngine {
    pub pins: OrnlPins,
    pub binary: PathBuf,
    active: PathBuf,
}

impl OrnlEngine {
    /// Load and pin the external `ORNLSlicer` binary. Returns `Err("engine_not_installed")`
    /// cleanly when no external `ORNLSlicer` binary is installed.
    pub fn load(home: &Path, check_env_pins: bool) -> Result<Self> {
        let binary = discover_ornl_binary(home)?;
        let engine_sha256 =
            platform::installed_digest_cached(&binary).map_err(|_| "engine_not_installed")?;
        let worker_sha256 = worker_hash()?;
        let adapter_sha256 = sha256(ORNL_ADAPTER_TAG.as_bytes());
        let pins = OrnlPins {
            worker_sha256,
            engine_sha256,
            adapter_sha256,
        };
        if check_env_pins {
            for (var, expected) in [
                ("HIRAM_ORNL_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_ORNL_ENGINE_SHA256", &pins.engine_sha256),
                ("HIRAM_ORNL_ADAPTER_SHA256", &pins.adapter_sha256),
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
            platform::installed_digest_cached(&self.binary).map_err(|_| "engine_not_installed")?;
        if current != self.pins.engine_sha256 {
            return Err("invalid_pack");
        }
        Ok(())
    }

    pub fn doctor_json(home: &Path) -> Value {
        let loaded = Self::load(home, false);
        json!({
            "profile": "ornl",
            "home": home,
            "jobKinds": ["slice-ornl.v1"],
            "ready": loaded.is_ok(),
            "blocked": loaded.as_ref().err(),
            "pins": loaded.as_ref().ok().map(|e| &e.pins),
            "binary": loaded.as_ref().ok().map(|e| &e.binary),
            "engine": {
                "name": "ORNLSlicer",
                "license": ORNL_LICENSE,
                "linkage": "out_of_process_external_only",
                "linkedInProcess": false,
                "envOverride": ORNL_BIN_ENV,
            },
            "limits": {
                "inputBytes": ORNL_MAX_INPUT,
                "outputBytes": ORNL_MAX_OUTPUT,
                "casEnabled": true,
            },
        })
    }
}

fn find_generated_gcode(out_dir: &Path) -> Result<PathBuf> {
    let direct = out_dir.join("output.gcode");
    if direct.is_file() {
        return Ok(direct);
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(out_dir).map_err(|_| "invalid_output")?.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gcode") || e.eq_ignore_ascii_case("nc"))
        {
            found.push(p);
        }
    }
    if found.len() != 1 {
        return Err("invalid_output");
    }
    Ok(found.pop().unwrap())
}

impl Executor<OrnlAdapter> for OrnlEngine {
    fn pins(&self) -> &OrnlPins {
        &self.pins
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(
            code,
            "engine_not_installed" | "invalid_pack" | "worker_mismatch" | "engine_terminated"
        )
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: OrnlManifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<OrnlFiles> {
        if manifest.pins != self.pins || inputs.len() != 2 {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        self.verify_binary_pin()?;

        let mesh = &inputs[0];
        let settings = &inputs[1];
        if mesh.len() != manifest.mesh.bytes
            || sha256(mesh) != manifest.mesh.sha256
            || settings.len() != manifest.settings.bytes
            || sha256(settings) != manifest.settings.sha256
        {
            return Err("integrity_lost");
        }

        private_dir(&self.active)?;
        let scratch = Scratch::new(&self.active)?;
        let mesh_path = scratch.path().join("input.stl");
        let settings_path = scratch.path().join("settings.s2c");
        let out_dir = scratch.path().join("out");
        let out_gcode = out_dir.join("output.gcode");
        fs::create_dir(&out_dir)
            .and_then(|_| fs::write(&mesh_path, mesh))
            .and_then(|_| fs::write(&settings_path, settings))
            .map_err(|_| "storage_pressure")?;

        let mut cmd = Command::new(&self.binary);
        cmd.current_dir(scratch.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", scratch.path())
            .env("TMPDIR", scratch.path())
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .arg("--input_stl_files")
            .arg(&mesh_path)
            .arg("--input_global_settings")
            .arg(&settings_path)
            .arg("--output_location")
            .arg(&out_gcode)
            .stdin(Stdio::null());

        let t0 = Instant::now();
        let monitored = platform::run_monitored(
            &mut cmd,
            timeout,
            Some(cancel),
            Some(lock),
            ProcessLimits {
                max_file_bytes: ORNL_MAX_OUTPUT as u64,
                max_cpu_secs: timeout.saturating_add(5),
            },
            OutputCapture::diagnostics(65_536),
        )?;
        let elapsed_ms = t0.elapsed().as_millis() as u64;

        if !monitored.status.success() {
            return Err("engine_failed");
        }

        let gcode_path = find_generated_gcode(&out_dir)?;
        let meta = gcode_path.symlink_metadata().map_err(|_| "invalid_output")?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > ORNL_MAX_OUTPUT as u64 {
            return Err("resource_limit");
        }
        let gcode_bytes = fs::read(&gcode_path).map_err(|_| "invalid_output")?;
        if gcode_bytes.contains(&0) {
            return Err("invalid_output");
        }
        let gcode_text = std::str::from_utf8(&gcode_bytes).map_err(|_| "invalid_output")?;
        let line_count = gcode_text.lines().count();
        let extrusion_moves = gcode_text
            .lines()
            .filter(|line| {
                let code = line.split(';').next().unwrap_or("").trim();
                (code.starts_with("G1 ") || code.starts_with("G01 "))
                    && (code.contains(" E") || code.contains(" e"))
                    && (code.contains(" X") || code.contains(" Y"))
            })
            .count();

        let report = OrnlCanonicalReport {
            schema_version: 1,
            kind: "slice-ornl.report.v1".to_owned(),
            mesh_sha256: manifest.mesh.sha256,
            settings_sha256: manifest.settings.sha256,
            motion_equivalence_sha256: motion_equivalence_sha256(gcode_text),
            line_count,
            extrusion_moves,
            engine_license: ORNL_LICENSE.to_owned(),
            external_process_only: true,
            linked_in_process: false,
        };
        let telemetry = OrnlTelemetry {
            schema_version: 1,
            kind: "slice-ornl.telemetry.v1".to_owned(),
            elapsed_ms,
            raw_gcode_sha256: sha256(&gcode_bytes),
            generator_timestamp_comments: extract_generator_timestamp_comments(gcode_text),
        };
        let report_bytes = serde_json::to_vec(&report).map_err(|_| "invalid_output")?;
        let telemetry_bytes = serde_json::to_vec(&telemetry).map_err(|_| "invalid_output")?;
        let total = gcode_bytes
            .len()
            .saturating_add(report_bytes.len())
            .saturating_add(telemetry_bytes.len());
        if total > ORNL_MAX_OUTPUT {
            return Err("resource_limit");
        }
        Ok(vec![
            ("gcode", gcode_bytes),
            ("report", report_bytes),
            ("telemetry", telemetry_bytes),
        ])
    }
}

/// Dispatch `hiram orca ornl {doctor | serve [--stdio]}` under isolated `$HIRAM_HOME/ornl`.
pub fn run_ornl_cli(hiram_root: &Path, args: &[String]) -> Result<Value> {
    private_dir(hiram_root)?;
    let home = hiram_root.join("ornl");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => Ok(OrnlEngine::doctor_json(&home)),
        [cmd] if cmd == "serve" => serve(&home, false).map(|_| Value::Null),
        [cmd, flag] if cmd == "serve" && flag == "--stdio" => {
            serve(&home, true).map(|_| Value::Null)
        }
        _ => Err("bad_arguments"),
    }
}

pub fn serve(home: &Path, pipes: bool) -> Result<()> {
    private_dir(home)?;
    let db = OrnlJournal::open(&home.join("data"), DEFAULT_QUEUE)?;
    db.collect()?;
    let engine = OrnlEngine::load(home, true);
    let capabilities = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "ornl",
        "jobKinds": ["slice-ornl.v1"],
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "engine": {
            "name": "ORNLSlicer",
            "license": ORNL_LICENSE,
            "linkage": "out_of_process_external_only",
            "linkedInProcess": false,
        },
        "limits": {
            "inputBytes": ORNL_MAX_INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": ORNL_MAX_OUTPUT,
            "casEnabled": true,
            "workers": DEFAULT_WORKERS,
            "queue": DEFAULT_QUEUE,
            "timeoutSeconds": DEFAULT_TIMEOUT_SECS,
        }
    });
    service::serve(
        &db,
        engine.ok(),
        capabilities,
        DEFAULT_WORKERS,
        DEFAULT_TIMEOUT_SECS,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}
