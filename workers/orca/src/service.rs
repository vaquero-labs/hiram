use crate::journal::{Journal, Orca, Outputs, Pins, private_dir};
use crate::orca::{Config, Engine, SliceStageTimings, ThreadPolicy, effective_thread_policy, last_slice_telemetry};
use crate::profiles::PrinterProfileRegistry;
use crate::project::BUILT_INS;
use crate::protocol::*;
use crate::{Result, archive, sha256};
use hiram_runtime::journal::{Accounting, Adapter, Journal as RuntimeJournal, QuotaPolicy};
use hiram_runtime::service::{self, Executor};
use hiram_runtime::sqlite::{
    Db,
    Param::{Blob, Text},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------
// Wave 2C `slice.v2` CAS-backed profile (`64 MiB` in / `256 MiB` out)
// with canonical `report` + isolated `telemetry` role (`slice.v1` frozen untouched)
// ---------------------------------------------------------------------------

pub const SLICE_V2_MAX_INPUT: usize = 64 << 20;
pub const SLICE_V2_MAX_OUTPUT: usize = 256 << 20;

pub const SLICE_V2: Wire = Wire {
    uploads: &[("project", SLICE_V2_MAX_INPUT)],
    roles: &["sliced_package", "report", "telemetry"],
    output: SLICE_V2_MAX_OUTPUT,
};

pub const SLICE_V2_EVIDENCE: usize = 2 << 30;
pub const SLICE_V2_HISTORY_BUDGET: usize = 256 << 20;
pub const SLICE_V2_HISTORY_MIN_HEADROOM: usize = 1 << 20;
pub const SLICE_V2_MIN_FREE_DISK: u64 = 16 << 20;

pub type SliceV2Journal = RuntimeJournal<SliceV2Adapter>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceV2Manifest {
    pub kind: String,
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
    pub plan_sha256: String,
    pub project: Project,
    pub plate: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printer_profile: Option<String>,
}

impl SliceV2Manifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_HEADER || !object(data, false) {
            return Err("bad_manifest");
        }
        let m: Self = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        if m.kind != "slice.v2"
            || m.plate != 1
            || !(1..=SLICE_V2_MAX_INPUT).contains(&m.project.bytes)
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
        if let Some(ref pid) = m.printer_profile
            && PrinterProfileRegistry::locked().get(pid).is_err()
        {
            return Err("bad_manifest");
        }
        Ok(m)
    }

    pub fn to_v1_manifest(&self) -> Manifest {
        Manifest {
            kind: "slice.v1".to_owned(),
            worker_sha256: self.worker_sha256.clone(),
            pack_sha256: self.pack_sha256.clone(),
            profiles_sha256: self.profiles_sha256.clone(),
            plan_sha256: self.plan_sha256.clone(),
            project: self.project.clone(),
            plate: self.plate,
        }
    }
}

/// Deterministic `slice.v2` canonical report (`report` role).
/// Strictly excludes wall-clock `elapsedMs`, generator timestamps, and raw timestamped G-code hashes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceV2Report {
    pub schema_version: u32,
    pub kind: String,
    pub plate: u8,
    pub effective_settings_sha256: String,
    pub motion_equivalence_sha256: String,
    pub estimates: Value,
    pub layers: u64,
    pub printer_profile_id: String,
    pub printer_profile_sha256: String,
    pub validation: Value,
}

/// Isolated volatile execution telemetry (`telemetry` role in `slice.v2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SliceV2Telemetry {
    pub schema_version: u32,
    pub kind: String,
    pub elapsed_ms: u64,
    pub raw_gcode_sha256: String,
    pub generator_timestamp_comments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_timings: Option<SliceStageTimings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tbb_num_threads: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omp_num_threads: Option<usize>,
}

pub struct SliceV2Outputs {
    pub package: Vec<u8>,
    pub report: Vec<u8>,
    pub telemetry: Vec<u8>,
}

/// Compute a canonical motion-equivalence SHA-256 digest over a G-code stream by stripping
/// comments (`;` and `(...)`), collapsing whitespace, dropping empty lines, and uppercasing
/// command words. Volatile generator timestamps and comment formatting do not alter this digest.
pub fn motion_equivalence_sha256(gcode: &str) -> String {
    let mut canonical = String::with_capacity(gcode.len());
    for raw_line in gcode.lines() {
        let before_semi = raw_line.split(';').next().unwrap_or("");
        let mut stripped = String::with_capacity(before_semi.len());
        let mut paren_depth = 0u32;
        for ch in before_semi.chars() {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                _ if paren_depth == 0 => stripped.push(ch),
                _ => {}
            }
        }
        let mut first = true;
        for token in stripped.split_ascii_whitespace() {
            if !first {
                canonical.push(' ');
            }
            first = false;
            canonical.push_str(&token.to_ascii_uppercase());
        }
        if !first {
            canonical.push('\n');
        }
    }
    sha256(canonical.as_bytes())
}

/// Extract non-deterministic generator/timestamp header comments from G-code so they can
/// be preserved strictly inside the isolated `telemetry` artifact role.
pub fn extract_generator_timestamp_comments(gcode: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in gcode.lines().take(256) {
        let trimmed = line.trim();
        if !trimmed.starts_with(';') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("generated by")
            || lower.contains("generated on")
            || lower.contains("timestamp")
            || lower.contains("date:")
            || lower.contains("time:")
            || lower.contains("elapsed")
            || lower.contains("slicing time")
        {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Split a sliced output (`package`, `gcode`, v1-shaped inspection `report_json`) into
/// `slice.v2`'s deterministic canonical `report` and isolated volatile `telemetry`.
#[allow(clippy::too_many_arguments)]
pub fn split_slice_v2_outputs(
    package: Vec<u8>,
    gcode: &str,
    v1_report_bytes: &[u8],
    elapsed_ms: u64,
    printer_profile_id: &str,
    printer_profile_sha256: &str,
    stage_timings: Option<SliceStageTimings>,
    thread_policy: Option<ThreadPolicy>,
) -> Result<SliceV2Outputs> {
    let v1: Value = serde_json::from_slice(v1_report_bytes).map_err(|_| "invalid_output")?;
    let effective_settings_sha256 = v1["effectiveSettingsSha256"]
        .as_str()
        .filter(|s| digest(s))
        .ok_or("invalid_output")?
        .to_owned();
    let layers = v1["layers"].as_u64().filter(|&n| n > 0).ok_or("invalid_output")?;
    let estimates = v1.get("estimates").cloned().ok_or("invalid_output")?;
    let validation = v1.get("validation").cloned().ok_or("invalid_output")?;
    let plate = v1["plate"].as_u64().and_then(|n| u8::try_from(n).ok()).unwrap_or(1);

    let report = SliceV2Report {
        schema_version: 2,
        kind: "slice.report.v2".to_owned(),
        plate,
        effective_settings_sha256,
        motion_equivalence_sha256: motion_equivalence_sha256(gcode),
        estimates,
        layers,
        printer_profile_id: printer_profile_id.to_owned(),
        printer_profile_sha256: printer_profile_sha256.to_owned(),
        validation,
    };
    let telemetry = SliceV2Telemetry {
        schema_version: 2,
        kind: "slice.telemetry.v2".to_owned(),
        elapsed_ms,
        raw_gcode_sha256: sha256(gcode.as_bytes()),
        generator_timestamp_comments: extract_generator_timestamp_comments(gcode),
        stage_timings,
        tbb_num_threads: thread_policy.map(|t| t.tbb_num_threads),
        omp_num_threads: thread_policy.map(|t| t.omp_num_threads),
    };
    let report_bytes = serde_json::to_vec(&report).map_err(|_| "invalid_output")?;
    let telemetry_bytes = serde_json::to_vec(&telemetry).map_err(|_| "invalid_output")?;
    if package
        .len()
        .saturating_add(report_bytes.len())
        .saturating_add(telemetry_bytes.len())
        > SLICE_V2_MAX_OUTPUT
    {
        return Err("resource_limit");
    }
    Ok(SliceV2Outputs {
        package,
        report: report_bytes,
        telemetry: telemetry_bytes,
    })
}

pub struct SliceV2Adapter {
    pub approved_projects: Vec<String>,
    pub quota: QuotaPolicy,
}

impl Default for SliceV2Adapter {
    fn default() -> Self {
        Self {
            approved_projects: Vec::new(),
            quota: QuotaPolicy {
                evidence_budget: SLICE_V2_EVIDENCE,
                history_budget: SLICE_V2_HISTORY_BUDGET,
                history_headroom: SLICE_V2_HISTORY_MIN_HEADROOM,
                min_free_disk: SLICE_V2_MIN_FREE_DISK,
                wire_output: SLICE_V2_MAX_OUTPUT,
            },
        }
    }
}

impl Adapter for SliceV2Adapter {
    type Pins = Pins;
    type Manifest = SliceV2Manifest;
    type Outputs = SliceV2Outputs;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (SLICE_V2_MAX_INPUT + MAX_HEADER);
    const WIRE: Wire = SLICE_V2;
    const MAX_ARTIFACT_FILE: usize = SLICE_V2_MAX_OUTPUT;
    const IN_FLIGHT_MEMORY: usize = 2 * SLICE_V2_MAX_INPUT;
    const CAS_ENABLED: bool = true;

    fn parse(data: &[u8]) -> Result<SliceV2Manifest> {
        SliceV2Manifest::parse(data)
    }

    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        if put.kind != "project" || data.is_empty() || data.len() > SLICE_V2_MAX_INPUT {
            return Err("bad_project");
        }
        if !crate::project::permitted(data, &put.sha256, &self.approved_projects) {
            return Err("bad_project");
        }
        Ok(())
    }

    fn inputs(m: &SliceV2Manifest) -> Vec<(&str, &str, usize)> {
        vec![("project", m.project.sha256.as_str(), m.project.bytes)]
    }

    fn check(pins: &Pins, m: &SliceV2Manifest) -> Result<()> {
        pins.check(&m.to_v1_manifest())
    }

    fn receipt(m: Option<&SliceV2Manifest>) -> Value {
        json!({
            "kind": "slice.v2",
            "workerSha256": m.map(|m| &m.worker_sha256),
            "packSha256": m.map(|m| &m.pack_sha256),
            "profilesSha256": m.map(|m| &m.profiles_sha256),
        })
    }

    fn artifacts(output: &SliceV2Outputs) -> Vec<(&str, &[u8])> {
        vec![
            ("sliced_package", &output.package),
            ("report", &output.report),
            ("telemetry", &output.telemetry),
        ]
    }

    fn validate_outputs(_manifest: Option<&SliceV2Manifest>, output: &SliceV2Outputs) -> Result<()> {
        let rep_val: Value = serde_json::from_slice(&output.report).map_err(|_| "invalid_output")?;
        if rep_val.get("elapsedMs").is_some()
            || rep_val.get("generatedAt").is_some()
            || rep_val.get("rawGcodeSha256").is_some()
        {
            return Err("invalid_output");
        }
        let rep: SliceV2Report =
            serde_json::from_slice(&output.report).map_err(|_| "invalid_output")?;
        if rep.schema_version != 2
            || rep.kind != "slice.report.v2"
            || !digest(&rep.effective_settings_sha256)
            || !digest(&rep.motion_equivalence_sha256)
        {
            return Err("invalid_output");
        }
        let tel: SliceV2Telemetry =
            serde_json::from_slice(&output.telemetry).map_err(|_| "invalid_output")?;
        if tel.schema_version != 2
            || tel.kind != "slice.telemetry.v2"
            || !digest(&tel.raw_gcode_sha256)
        {
            return Err("invalid_output");
        }
        Ok(())
    }

    fn store(db: &Db, key: &str, output: &SliceV2Outputs) -> Result<()> {
        for (role, data) in Self::artifacts(output) {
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
        let removed = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(removed)
    }
}

#[derive(Clone)]
pub struct SliceV2Engine {
    pub inner: Engine,
    pub config: Config,
}

impl Executor<SliceV2Adapter> for SliceV2Engine {
    fn pins(&self) -> &Pins {
        &self.inner.pins
    }

    fn blocks_queue(code: &str) -> bool {
        <Engine as Executor<Orca>>::blocks_queue(code)
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: SliceV2Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: std::fs::File,
    ) -> Result<SliceV2Outputs> {
        let registry = PrinterProfileRegistry::locked();
        let profile = registry.resolve(
            manifest
                .printer_profile
                .as_deref()
                .or(self.config.printer_profile.as_deref()),
        )?;
        let thread_policy = effective_thread_policy(&self.config)?;
        let v1_manifest = manifest.to_v1_manifest();
        let out = self.inner.slice_with_profile(
            &inputs[0],
            &v1_manifest,
            profile,
            thread_policy,
            timeout,
            cancel,
            Some(lock),
        )?;
        let files = archive::unpack_isolated(&out.package, SLICE_V2_MAX_OUTPUT)?;
        let gcode_bytes = files.get("metadata/plate_1.gcode").ok_or("invalid_output")?;
        let gcode_text = std::str::from_utf8(gcode_bytes).map_err(|_| "invalid_output")?;
        let tel = last_slice_telemetry();
        let elapsed_ms = tel.as_ref().map_or(0, |t| t.stages.engine_exec_ms);
        split_slice_v2_outputs(
            out.package,
            gcode_text,
            &out.report,
            elapsed_ms,
            &profile.id,
            &profile.profile_sha256(),
            tel.map(|t| t.stages),
            Some(thread_policy),
        )
    }
}

/// Dispatch `hiram orca slice-v2 {doctor | serve [--stdio]}` under isolated `$HIRAM_HOME/orca-v2`.
pub fn run_slice_v2_cli(hiram_root: &Path, args: &[String]) -> Result<Value> {
    private_dir(hiram_root)?;
    let orca_home = hiram_root.join("orca");
    let v2_home = hiram_root.join("orca-v2");
    private_dir(&v2_home)?;
    let config = Config::read(&orca_home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = Engine::load(&orca_home);
            Ok(json!({
                "profile": "orca-v2",
                "home": v2_home,
                "jobKinds": ["slice.v2"],
                "ready": engine.is_ok(),
                "blocked": engine.as_ref().err(),
                "pins": engine.as_ref().ok().map(|e| &e.pins),
                "telemetrySplit": true,
                "casEnabled": true,
                "limits": {
                    "projectBytes": SLICE_V2_MAX_INPUT,
                    "manifestBytes": MAX_HEADER,
                    "outputBytes": SLICE_V2_MAX_OUTPUT,
                }
            }))
        }
        [cmd] if cmd == "serve" => serve_v2(&orca_home, &v2_home, config, false).map(|_| Value::Null),
        [cmd, flag] if cmd == "serve" && flag == "--stdio" => {
            serve_v2(&orca_home, &v2_home, config, true).map(|_| Value::Null)
        }
        _ => Err("bad_arguments"),
    }
}

pub fn serve_v2(orca_home: &Path, v2_home: &Path, config: Config, pipes: bool) -> Result<()> {
    private_dir(v2_home)?;
    let mut db = SliceV2Journal::open(&v2_home.join("data"), config.queue_limit)?;
    db.adapter.approved_projects = config.approved_projects.clone();
    db.collect()?;
    let engine = Engine::load(orca_home).map(|inner| SliceV2Engine {
        inner,
        config: config.clone(),
    });
    let pins = engine.as_ref().ok().map(|e| &e.inner.pins);
    let mut projects = config.approved_projects.clone();
    projects.extend(BUILT_INS.map(sha256));
    let capabilities = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "orca-v2",
        "ready": engine.is_ok(),
        "pins": pins,
        "blocked": engine.as_ref().err(),
        "jobKinds": ["slice.v2"],
        "telemetrySplit": true,
        "casEnabled": true,
        "ioBackend": "cas",
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "limits": {
            "projectBytes": SLICE_V2_MAX_INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": SLICE_V2_MAX_OUTPUT,
            "workers": config.workers,
            "queue": config.queue_limit,
            "timeoutSeconds": config.timeout_seconds,
        },
        "approvedProjects": projects,
    });
    service::serve(
        &db,
        engine.ok(),
        capabilities,
        config.workers,
        config.timeout_seconds,
        (!pipes).then_some(v2_home.join("run/worker.sock")),
    )
}

impl Executor<Orca> for Engine {
    fn pins(&self) -> &Pins {
        &self.pins
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: std::fs::File,
    ) -> Result<Outputs> {
        self.slice(&inputs[0], &manifest, timeout, cancel, Some(lock))
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(
            code,
            "engine_unavailable"
                | "engine_terminated"
                | "invalid_pack"
                | "pack_missing"
                | "profile_unapproved"
        )
    }
}

pub fn serve(home: &Path, config: Config, pipes: bool) -> Result<()> {
    let gate = crate::tools::migrate::guard(home)?;
    private_dir(home)?;
    let mut db = Journal::open(&home.join("data"), config.queue_limit)?;
    drop(gate);
    db.adapter.approved_projects = config.approved_projects.clone();
    db.collect()?;
    let engine = Engine::load(home);
    let pins = engine.as_ref().ok().map(|e| &e.pins);
    let mut projects = config.approved_projects.clone();
    projects.extend(BUILT_INS.map(sha256));
    let capabilities = json!({
        "authority":db.authority, "protocol":1, "ready":engine.is_ok(), "pins":pins,
        "blocked":engine.as_ref().err(), "jobKinds":["slice.v1"], "ioBackend":"portable",
        "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
        "limits":{"projectBytes":MAX_PROJECT,"manifestBytes":MAX_HEADER,
                  "outputBytes":MAX_OUTPUT,"workers":config.workers,
                  "queue":config.queue_limit,"timeoutSeconds":config.timeout_seconds},
        "approvedProjects":projects,
    });
    service::serve(
        &db,
        engine.ok(),
        capabilities,
        config.workers,
        config.timeout_seconds,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiram_runtime::platform::{OutputCapture, ProcessLimits, Scratch, random_id, run_monitored};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn test_pins() -> Pins {
        Pins {
            worker_sha256: "1".repeat(64),
            pack_sha256: "2".repeat(64),
            profiles_sha256: "3".repeat(64),
        }
    }

    fn pid_is_gone(pid: libc::pid_t) -> bool {
        if pid <= 0 {
            return true;
        }
        // SAFETY: kill(pid, 0) checks process existence without delivering any signal.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    #[test]
    fn orca_recovery_worker_helper() {
        let Ok(data_str) = std::env::var("HIRAM_ORCA_UNIT_RECOVERY_DATA") else {
            return;
        };
        let sig = PathBuf::from(std::env::var("HIRAM_ORCA_UNIT_RECOVERY_SIG").unwrap());
        let data = PathBuf::from(data_str);
        let pins = test_pins();
        let db = Journal::open(&data, 1).unwrap();
        let claim = db.claim(&pins).unwrap().unwrap();
        let scratch = Scratch::new(&data.join("active")).unwrap();
        fs::write(scratch.path().join("prepared.3mf"), &claim.inputs[0]).unwrap();
        let lock = db.active_lock().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "(sleep 30) & \
             GPID=$!; \
             printf '%s\\n%s\\n%s\\n' \"$1\" \"$$\" \"$GPID\" > \"$2.tmp\"; \
             mv \"$2.tmp\" \"$2\"; \
             sleep 30",
            "sh",
        ])
        .arg(&claim.token)
        .arg(&sig);
        let _ = run_monitored(
            &mut cmd,
            30,
            Some(&AtomicBool::new(false)),
            Some(lock),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        );
    }

    /// Mirrors `workers/orca/tests/live.rs::live_restart` end-to-end against Orca's real
    /// `Journal`, `BASELINE` 3MF fixture, `QuotaPolicy`, `Scratch` under `data/active`,
    /// and `platform::run_monitored`, proving automatic lock release, descendant fencing,
    /// clean `data/active`, `execution == 2`, and one verified terminal `slice.v1` receipt.
    #[test]
    fn orca_live_interruption_recovers_lock_scratch_and_completes_execution_two() {
        let root = std::env::temp_dir()
            .join(format!("hiram-orca-rec-{}-{}", std::process::id(), random_id().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let data = root.join("data");
        let pins = test_pins();
        let body = crate::orca::BASELINE;
        let mut manifest = Manifest::parse(include_bytes!("../spec/v1/manifest.json")).unwrap();
        manifest.project = Project { sha256: sha256(body), bytes: body.len() };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let mh = sha256(&raw);

        let admitted = {
            let db = Journal::open(&data, 1).unwrap();
            db.handle(
                Op::Put(Put { kind: "project".into(), sha256: sha256(body), bytes: body.len() }, body.to_vec()),
                None,
                &Value::Null,
            )
            .unwrap();
            db.handle(
                Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: raw.len() }, raw.clone()),
                None,
                &Value::Null,
            )
            .unwrap();
            let first = db
                .handle(Op::Submit("boss".into(), mh.clone(), Default::default()), Some(&pins), &Value::Null)
                .unwrap()
                .0;
            assert_eq!(
                first,
                db.handle(Op::Submit("boss".into(), mh.clone(), Default::default()), Some(&pins), &Value::Null)
                    .unwrap()
                    .0
            );
            first
        };

        let sig = root.join("orca-sig.txt");
        let mut worker = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "service::tests::orca_recovery_worker_helper", "--nocapture"])
            .env("HIRAM_ORCA_UNIT_RECOVERY_DATA", &data)
            .env("HIRAM_ORCA_UNIT_RECOVERY_SIG", &sig)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let dl = Instant::now() + Duration::from_secs(10);
        while !sig.exists() {
            assert!(Instant::now() < dl, "orca recovery worker never reached slice phase");
            assert!(worker.try_wait().unwrap().is_none(), "orca worker exited before kill point");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            fs::read_dir(data.join("active"))
                .unwrap()
                .flatten()
                .any(|e| e.path().join("prepared.3mf").is_file()),
            "expected prepared.3mf inside active scratch before SIGKILL"
        );
        let info = fs::read_to_string(&sig).unwrap();
        let mut lines = info.lines();
        let stale_token = lines.next().unwrap().to_owned();
        let cpid: libc::pid_t = lines.next().unwrap().parse().unwrap();
        let gpid: libc::pid_t = lines.next().unwrap().parse().unwrap();

        // Abruptly SIGKILL the Orca worker mid-slice (exact live_restart failure trigger).
        worker.kill().unwrap();
        let _ = worker.wait();

        // Journal::open must automatically acquire worker.lock + active.lock well within 5 s.
        let t0 = Instant::now();
        let db = loop {
            match Journal::open(&data, 1) {
                Ok(db) => break db,
                Err("spool_locked") if t0.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(code) => panic!("orca journal recovery failed: {code}"),
            }
        };
        assert!(t0.elapsed() < Duration::from_secs(5));

        // Verify both child and grandchild exited automatically with zero manual intervention.
        let pdl = Instant::now() + Duration::from_secs(3);
        for pid in [cpid, gpid] {
            while !pid_is_gone(pid) {
                assert!(Instant::now() < pdl, "descendant pid {pid} survived orca SIGKILL");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(fs::read_dir(data.join("active")).unwrap().count(), 0);
        assert_eq!(
            db.finish("boss", &stale_token, Err("engine_failed")),
            Err("stale_execution")
        );

        // Execution 2 runs cleanly on the same job and commits ONE terminal receipt.
        let claim2 = db.claim(&pins).unwrap().unwrap();
        assert_eq!(claim2.key, "boss");
        assert_eq!(claim2.inputs[0], body);
        let scratch2 = Scratch::new(&data.join("active")).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf 'PK\\003\\004sliced' > \"$1/out.3mf\"", "sh"])
            .arg(scratch2.path());
        let mon = run_monitored(
            &mut cmd,
            10,
            Some(&AtomicBool::new(false)),
            Some(db.active_lock().unwrap()),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        )
        .unwrap();
        assert!(mon.status.success());
        let pkg = fs::read(scratch2.path().join("out.3mf")).unwrap();
        drop(scratch2);
        let report = serde_json::to_vec(&json!({"estimatedSeconds": 42, "filamentGrams": 12.5})).unwrap();
        db.finish(&claim2.key, &claim2.token, Ok(Outputs { package: pkg.clone(), report: report.clone() }))
            .unwrap();

        let job = db
            .handle(Op::Submit("boss".into(), mh, Default::default()), Some(&pins), &Value::Null)
            .unwrap()
            .0;
        assert_eq!(job["jobId"], admitted["jobId"]);
        assert_eq!(job["execution"], 2);
        assert_eq!(job["state"], "succeeded");
        let rhash = job["receiptSha256"].as_str().unwrap().to_owned();
        let receipt = db
            .handle(Op::Get("boss".into(), rhash.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(sha256(&receipt), rhash);
        let rbody: Value = serde_json::from_slice(&receipt).unwrap();
        for entry in rbody["artifacts"].as_array().unwrap() {
            let role = entry["role"].as_str().unwrap();
            let bytes = db
                .handle(Op::Get("boss".into(), rhash.clone(), role.into()), None, &Value::Null)
                .unwrap()
                .1;
            assert_eq!(entry["sha256"], sha256(&bytes));
            assert_eq!(entry["bytes"], bytes.len());
        }
        db.handle(Op::Ack("boss".into(), rhash.clone()), None, &Value::Null).unwrap();
        assert_eq!(
            db.handle(Op::Get("boss".into(), rhash, "receipt".into()), None, &Value::Null)
                .unwrap()
                .1,
            receipt
        );
        assert_eq!(fs::read_dir(data.join("active")).unwrap().count(), 0);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
        drop(db);
        let _ = fs::remove_dir_all(&root);
    }
}
