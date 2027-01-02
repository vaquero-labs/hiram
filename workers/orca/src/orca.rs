pub(crate) mod pack;

use crate::journal::{Outputs, Pins, private_dir};
use crate::profiles::{BAMBU_A1_MINI_ID, PrinterProfile, PrinterProfileRegistry};
pub use crate::project::{BASELINE, approved};
use crate::protocol::{MAX_OUTPUT, Manifest};
use crate::{Result, archive, inspect, platform, project, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Instant;

pub const VALIDATE_PROJECT_ARG: &str = "__validate-project";
pub const INSPECT_PACKAGE_ARG: &str = "__inspect-package";
pub const TBB_THREADS_ENV: &str = "HIRAM_ORCA_TBB_THREADS";
pub const MAX_TBB_THREADS: usize = 16;
const DEFAULT_MAX_TBB_PER_SLOT: usize = 4;

static SLICE_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_SLICE_TELEMETRY: OnceLock<Mutex<Option<SliceTelemetry>>> = OnceLock::new();

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadPolicySource {
    Env,
    Config,
    SlotBoundedDefault,
}

/// Effective child thread-contention policy injected into every OrcaSlicer spawn
/// (`TBB_NUM_THREADS=<n>`, `OMP_NUM_THREADS=1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadPolicy {
    pub tbb_num_threads: usize,
    pub omp_num_threads: usize,
    pub source: ThreadPolicySource,
    pub available_parallelism: usize,
    pub worker_slots: usize,
}

/// Per-stage wall-clock timings captured for each slice attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SliceStageTimings {
    pub verify_install_ms: u64,
    pub validate_project_ms: u64,
    pub prepare_scratch_ms: u64,
    pub engine_exec_ms: u64,
    pub read_outputs_ms: u64,
    pub inspect_ms: u64,
    pub cleanup_ms: u64,
    pub total_ms: u64,
}

/// Structured telemetry recorded per slice execution (never embedded inside canonical receipts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SliceTelemetry {
    pub attempt: u64,
    pub outcome: String,
    pub printer_profile_id: String,
    pub tbb_num_threads: usize,
    pub omp_num_threads: usize,
    pub thread_policy_source: ThreadPolicySource,
    pub stages: SliceStageTimings,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub scratch_cleaned: bool,
}

fn record_slice_telemetry(telemetry: SliceTelemetry) {
    let lock = LAST_SLICE_TELEMETRY.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(telemetry);
    }
}

/// Return the most recent `SliceTelemetry` recorded in this process.
pub fn last_slice_telemetry() -> Option<SliceTelemetry> {
    LAST_SLICE_TELEMETRY
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
}

/// Deterministically resolve effective `TBB_NUM_THREADS` and `OMP_NUM_THREADS=1`
/// from (in precedence order): `HIRAM_ORCA_TBB_THREADS` env override, `config.tbb_num_threads`,
/// or a slot-bounded default `(available_parallelism / workers).clamp(1, 4)` preventing
/// cross-slot oversubscription.
pub fn resolve_thread_policy(
    config: &Config,
    env_override: Option<&str>,
    available_parallelism: usize,
) -> Result<ThreadPolicy> {
    let avail = available_parallelism.max(1);
    let slots = config.workers.max(1);
    let (tbb, source) = if let Some(raw) = env_override {
        let trimmed = raw.trim();
        let parsed: usize = trimmed.parse().map_err(|_| "bad_config")?;
        if !(1..=MAX_TBB_THREADS).contains(&parsed) {
            return Err("bad_config");
        }
        (parsed, ThreadPolicySource::Env)
    } else if let Some(cfg_threads) = config.tbb_num_threads {
        if !(1..=MAX_TBB_THREADS).contains(&cfg_threads) {
            return Err("bad_config");
        }
        (cfg_threads, ThreadPolicySource::Config)
    } else {
        let bounded = (avail / slots).clamp(1, DEFAULT_MAX_TBB_PER_SLOT);
        (bounded, ThreadPolicySource::SlotBoundedDefault)
    };
    Ok(ThreadPolicy {
        tbb_num_threads: tbb,
        omp_num_threads: 1,
        source,
        available_parallelism: avail,
        worker_slots: slots,
    })
}

/// Resolve effective child thread policy using the live host CPU count and
/// `HIRAM_ORCA_TBB_THREADS` environment variable (failing closed on malformed values).
pub fn effective_thread_policy(config: &Config) -> Result<ThreadPolicy> {
    let env_val = match std::env::var(TBB_THREADS_ENV) {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => return Err("bad_config"),
    };
    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    resolve_thread_policy(config, env_val.as_deref(), avail)
}

/// Inject `TBB_NUM_THREADS=<n>` and `OMP_NUM_THREADS=1` (plus deterministic `TZ=UTC`)
/// onto a child `Command` after `env_clear()`.
pub fn apply_child_thread_env(command: &mut Command, policy: ThreadPolicy) {
    command
        .env("TBB_NUM_THREADS", policy.tbb_num_threads.to_string())
        .env("OMP_NUM_THREADS", policy.omp_num_threads.to_string())
        .env("TZ", "UTC");
}

#[allow(clippy::too_many_arguments)]
pub fn build_slice_command(
    launcher: &Path,
    external: bool,
    home: &Path,
    dir: &Path,
    input: &Path,
    config_dir: &Path,
    out_dir: &Path,
    profile_paths: &[PathBuf],
    thread_policy: ThreadPolicy,
) -> Result<Command> {
    if profile_paths.len() != 3 {
        return Err("invalid_pack");
    }
    let settings = format!(
        "{};{}",
        profile_paths[0].display(),
        profile_paths[1].display()
    );
    let mut command = Command::new(launcher);
    command
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", config_dir)
        .env("XDG_CACHE_HOME", dir)
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8");
    apply_child_thread_env(&mut command, thread_policy);
    command
        .arg(input)
        .arg("--datadir")
        .arg(config_dir)
        .arg("--outputdir")
        .arg(out_dir)
        .arg("--load-settings")
        .arg(settings)
        .arg("--load-filaments")
        .arg(&profile_paths[2])
        .args([
            "--orient",
            "0",
            "--arrange",
            "0",
            "--slice",
            "1",
            "--strict",
            "--export-statistics",
            "--export-3mf",
            "candidate.gcode.3mf",
        ])
        .stdin(Stdio::null());
    if !external {
        command.env("APPDIR", home.join("orca-2.5.3"));
    }
    Ok(command)
}

fn signal_name(sig: i32) -> &'static str {
    match sig {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        libc::SIGXCPU => "SIGXCPU",
        libc::SIGXFSZ => "SIGXFSZ",
        _ => "SIG_OTHER",
    }
}

/// Resolve the isolated subprocess validator boundary for `__validate-project` or
/// `__inspect-package`. Production `hiram` and `hiram-orca` binaries ALWAYS execute
/// validation out-of-process (`hiram orca __validate-project` / `hiram-orca __validate-project`).
pub(crate) fn resolve_validator_boundary(
    home: &Path,
    mode: &str,
) -> Option<archive::SubprocessBoundary> {
    if let Some(override_exe) = std::env::var_os("HIRAM_ORCA_VALIDATOR_EXE") {
        let p = PathBuf::from(override_exe);
        return Some(archive::SubprocessBoundary::new(p, vec![mode.to_owned()]));
    }
    if let Ok(exe) = std::env::current_exe() {
        let fname = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == "hiram-orca" || fname == "hiram-orca.exe" {
            return Some(archive::SubprocessBoundary::new(exe, vec![mode.to_owned()]));
        }
        if fname == "hiram" || fname == "hiram.exe" {
            return Some(archive::SubprocessBoundary::new(
                exe,
                vec!["orca".to_owned(), mode.to_owned()],
            ));
        }
    }
    if let Some(sibling) = home.parent().map(|p| p.join("bin/hiram-orca"))
        && let Ok(meta) = fs::metadata(&sibling)
        && meta.is_file()
        && (meta.permissions().mode() & 0o111 != 0)
    {
        return Some(archive::SubprocessBoundary::new(sibling, vec![mode.to_owned()]));
    }
    None
}

fn diagnostics_enabled() -> bool {
    std::env::var_os("HIRAM_ORCA_DIAGNOSTICS").is_some_and(|v| !v.is_empty() && v != "0")
}

fn tail_utf8(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub approved_projects: Vec<String>,
    pub workers: usize,
    pub queue_limit: usize,
    pub timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tbb_num_threads: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printer_profile: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            approved_projects: vec![],
            workers: 1,
            queue_limit: 16,
            timeout_seconds: 300,
            tbb_num_threads: None,
            printer_profile: None,
        }
    }
}

impl Config {
    pub fn read(home: &Path) -> Result<Self> {
        let data = match fs::read(home.join("config/worker.json")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            _ => return Err("bad_config"),
        };
        let c: Self = serde_json::from_slice(&data).map_err(|_| "bad_config")?;
        if !(1..=4).contains(&c.workers)
            || !(1..=64).contains(&c.queue_limit)
            || !(1..=1800).contains(&c.timeout_seconds)
        {
            return Err("bad_config");
        }
        if let Some(tbb) = c.tbb_num_threads
            && !(1..=MAX_TBB_THREADS).contains(&tbb)
        {
            return Err("bad_config");
        }
        if let Some(ref profile_id) = c.printer_profile
            && PrinterProfileRegistry::locked().get(profile_id).is_err()
        {
            return Err("bad_config");
        }
        if c.approved_projects.len() > 128
            || !c.approved_projects.iter().all(|d| crate::protocol::digest(d))
        {
            return Err("bad_config");
        }
        Ok(c)
    }

    pub fn resolved_printer_profile(&self) -> Result<PrinterProfile> {
        let reg = PrinterProfileRegistry::locked();
        Ok(reg.resolve(self.printer_profile.as_deref())?.clone())
    }
}

#[derive(Clone, PartialEq)]
pub struct Engine {
    home: PathBuf,
    pub(crate) launcher: PathBuf,
    pub(crate) external: bool,
    pub(crate) profiles: Vec<PathBuf>,
    pub pins: Pins,
}

fn read_output(path: PathBuf) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
    if !meta.is_file() || meta.len() > MAX_OUTPUT as u64 { return Err("invalid_output"); }
    fs::read(path).map_err(|_| "invalid_output")
}

impl Engine {
    fn project_digest(&self, project: &[u8]) -> Result<String> {
        let config = Config::read(&self.home)?;
        let digest = sha256(project);
        if project::BUILT_INS.contains(&project) {
            return Ok(digest);
        }
        if !config.approved_projects.iter().any(|d| d == &digest) {
            return Err("bad_project");
        }
        if let Some(boundary) = resolve_validator_boundary(&self.home, VALIDATE_PROJECT_ARG) {
            project::validate_custom_project_via_subprocess(project, &boundary)?;
        } else {
            project::validate_custom_project(project)?;
        }
        Ok(digest)
    }

    pub fn doctor_json(&self, config: &Config) -> Value {
        let trust = self.trust_diagnostics();
        let registry = PrinterProfileRegistry::locked();
        let active_profile = registry
            .resolve(config.printer_profile.as_deref())
            .unwrap_or_else(|_| registry.default_profile());
        let thread_policy = effective_thread_policy(config).ok();
        json!({
            "pins": self.pins,
            "config": config,
            "trust": trust,
            "trustCacheHit": trust.as_ref().map(|t| t.trust_cache_hit),
            "bundleEntries": trust.as_ref().map(|t| t.bundle_entries),
            "bytesHashed": trust.as_ref().map(|t| t.bytes_hashed),
            "threadPolicy": thread_policy,
            "tbbNumThreads": thread_policy.map(|t| t.tbb_num_threads),
            "ompNumThreads": thread_policy.map(|t| t.omp_num_threads),
            "printerProfile": {
                "id": active_profile.id,
                "displayName": active_profile.display_name,
                "profileSha256": active_profile.profile_sha256(),
            },
            "supportedPrinterProfiles": registry.summary_json(),
        })
    }

    pub fn manifest(&self, project: &[u8]) -> Result<Value> {
        let digest = self.project_digest(project)?;
        let mut value = json!(self.pins);
        value["kind"] = json!("slice.v1");
        value["plate"] = json!(1);
        value["planSha256"] = json!(digest);
        value["project"] = json!({"sha256":digest,"bytes":project.len()});
        Ok(value)
    }

    pub fn slice(
        &self,
        project: &[u8],
        manifest: &Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: Option<File>,
    ) -> Result<Outputs> {
        let worker_cfg = Config::read(&self.home)?;
        let thread_policy = effective_thread_policy(&worker_cfg)?;
        let profile = worker_cfg.resolved_printer_profile()?;
        self.slice_with_profile(project, manifest, &profile, thread_policy, timeout, cancel, lock)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn slice_with_profile(
        &self,
        project: &[u8],
        manifest: &Manifest,
        profile: &PrinterProfile,
        thread_policy: ThreadPolicy,
        timeout: u64,
        cancel: &AtomicBool,
        lock: Option<File>,
    ) -> Result<Outputs> {
        profile.validate()?;
        let total_start = Instant::now();
        let mut stages = SliceStageTimings::default();

        let t_verify = Instant::now();
        self.verify_installation()?;
        self.pins.check(manifest)?;
        stages.verify_install_ms = t_verify.elapsed().as_millis() as u64;

        let t_proj = Instant::now();
        let digest = self.project_digest(project)?;
        if project.len() != manifest.project.bytes || digest != manifest.project.sha256 {
            return Err("bad_project");
        }
        stages.validate_project_ms = t_proj.elapsed().as_millis() as u64;

        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        let attempt = SLICE_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let has_lock = lock.is_some();
        let root = self.home.join(if has_lock { "data/active" } else { "data/work" });
        private_dir(&root)?;
        let active_entries_before = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);

        let t_prep = Instant::now();
        let scratch = platform::Scratch::new(&root)?;
        let dir = scratch.path().to_path_buf();
        let input = dir.join("prepared.3mf");
        let out = dir.join("out");
        let config_dir = dir.join("config");
        let system = config_dir.join("system");
        fs::create_dir(&out)
            .and_then(|_| fs::create_dir_all(&system))
            .and_then(|_| fs::write(&input, project))
            .map_err(|_| "storage_pressure")?;
        for path in &self.profiles {
            fs::copy(path, system.join(path.file_name().ok_or("invalid_pack")?))
                .map_err(|_| "storage_pressure")?;
        }
        let profile_paths = inspect::profiles_for(&config_dir, profile)?;
        let mut command = build_slice_command(
            &self.launcher,
            self.external,
            &self.home,
            &dir,
            &input,
            &config_dir,
            &out,
            &profile_paths,
            thread_policy,
        )?;
        stages.prepare_scratch_ms = t_prep.elapsed().as_millis() as u64;

        let t_exec = Instant::now();
        let monitored_res = platform::run_monitored_detailed(
            &mut command,
            timeout,
            Some(cancel),
            lock,
            platform::ProcessLimits::default(),
            platform::OutputCapture::diagnostics(65536),
        );
        stages.engine_exec_ms = t_exec.elapsed().as_millis() as u64;

        let monitored = match monitored_res {
            Ok(m) => m,
            Err(failure) => {
                let code = failure.code;
                let t_clean = Instant::now();
                drop(scratch);
                stages.cleanup_ms = t_clean.elapsed().as_millis() as u64;
                stages.total_ms = total_start.elapsed().as_millis() as u64;
                let scratch_cleaned = !dir.exists();
                let active_entries_after = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);
                let exit_code = failure.status.and_then(|s| s.code());
                let signal = failure.status.and_then(|s| s.signal());
                record_slice_telemetry(SliceTelemetry {
                    attempt,
                    outcome: code.to_owned(),
                    printer_profile_id: profile.id.clone(),
                    tbb_num_threads: thread_policy.tbb_num_threads,
                    omp_num_threads: thread_policy.omp_num_threads,
                    thread_policy_source: thread_policy.source,
                    stages: stages.clone(),
                    exit_code,
                    signal,
                    scratch_cleaned,
                });
                if diagnostics_enabled() {
                    eprintln!(
                        "[hiram-orca-diag] {}",
                        json!({
                            "attempt": attempt,
                            "supervisorPid": std::process::id(),
                            "outcome": code,
                            "printerProfileId": profile.id,
                            "tbbNumThreads": thread_policy.tbb_num_threads,
                            "ompNumThreads": thread_policy.omp_num_threads,
                            "threadPolicy": thread_policy,
                            "stages": stages,
                            "exitCode": exit_code,
                            "signal": signal,
                            "signalName": signal.map(signal_name),
                            "monitor": failure.diagnostics,
                            "lockFenceSupplied": has_lock,
                            "activeEntriesBefore": active_entries_before,
                            "activeEntriesAfter": active_entries_after,
                            "scratchDir": dir,
                            "scratchCleaned": scratch_cleaned,
                            "stdoutBytes": failure.stdout.len(),
                            "stderrBytes": failure.stderr.len(),
                            "stdoutTail": tail_utf8(&failure.stdout, 2048),
                            "stderrTail": tail_utf8(&failure.stderr, 2048),
                            "elapsedMs": stages.total_ms,
                        })
                    );
                }
                return Err(code);
            }
        };
        let signal = monitored.status.signal();
        let result = if monitored.status.success() {
            Ok(())
        } else if signal.is_some() {
            Err("engine_terminated")
        } else {
            Err("engine_failed")
        };
        let outputs_res = match result {
            Ok(()) => (|| -> Result<Outputs> {
                let t_read = Instant::now();
                let package = read_output(out.join("candidate.gcode.3mf"))?;
                let gcode = read_output(out.join("plate_1.gcode"))?;
                stages.read_outputs_ms = t_read.elapsed().as_millis() as u64;

                let elapsed = t_exec.elapsed().as_millis();
                let t_insp = Instant::now();
                let report = if profile.id == BAMBU_A1_MINI_ID
                    && let Some(boundary) =
                        resolve_validator_boundary(&self.home, INSPECT_PACKAGE_ARG)
                {
                    inspect::report_via_subprocess(&package, &gcode, project, elapsed, &boundary)?
                } else {
                    inspect::report_for_profile(&package, &gcode, project, elapsed, profile)?
                };
                stages.inspect_ms = t_insp.elapsed().as_millis() as u64;
                if package.len() + report.len() > MAX_OUTPUT {
                    return Err("resource_limit");
                }
                Ok(Outputs { package, report })
            })(),
            Err(code) => Err(code),
        };
        let t_clean = Instant::now();
        drop(scratch);
        stages.cleanup_ms = t_clean.elapsed().as_millis() as u64;
        stages.total_ms = total_start.elapsed().as_millis() as u64;
        let scratch_cleaned = !dir.exists();
        let active_entries_after = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);
        let outcome = match &outputs_res {
            Ok(_) => "ok",
            Err(code) => code,
        };
        record_slice_telemetry(SliceTelemetry {
            attempt,
            outcome: outcome.to_owned(),
            printer_profile_id: profile.id.clone(),
            tbb_num_threads: thread_policy.tbb_num_threads,
            omp_num_threads: thread_policy.omp_num_threads,
            thread_policy_source: thread_policy.source,
            stages: stages.clone(),
            exit_code: monitored.status.code(),
            signal,
            scratch_cleaned,
        });
        if diagnostics_enabled() {
            let diag_record = json!({
                "attempt": attempt,
                "supervisorPid": std::process::id(),
                "outcome": outcome,
                "printerProfileId": profile.id,
                "tbbNumThreads": thread_policy.tbb_num_threads,
                "ompNumThreads": thread_policy.omp_num_threads,
                "threadPolicy": thread_policy,
                "stages": stages,
                "exitCode": monitored.status.code(),
                "signal": signal,
                "signalName": signal.map(signal_name),
                "monitor": monitored.diagnostics,
                "lockFenceSupplied": has_lock,
                "activeEntriesBefore": active_entries_before,
                "activeEntriesAfter": active_entries_after,
                "scratchDir": dir,
                "scratchCleaned": scratch_cleaned,
                "stdoutBytes": monitored.stdout.len(),
                "stderrBytes": monitored.stderr.len(),
                "stdoutTail": if outputs_res.is_err() { Value::String(tail_utf8(&monitored.stdout, 2048)) } else { Value::Null },
                "stderrTail": if outputs_res.is_err() { Value::String(tail_utf8(&monitored.stderr, 2048)) } else { Value::Null },
                "elapsedMs": stages.total_ms,
            });
            eprintln!("[hiram-orca-diag] {diag_record}");
        }
        outputs_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_boundary_uses_exact_child_flags_and_fails_closed_on_crash() {
        let scratch = platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let home = scratch.path().join("orca");
        let bin_dir = scratch.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let fake_bin = bin_dir.join("hiram-orca");
        fs::write(&fake_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let b_proj = resolve_validator_boundary(&home, VALIDATE_PROJECT_ARG).unwrap();
        assert_eq!(b_proj.program, fake_bin);
        assert_eq!(b_proj.args, vec![VALIDATE_PROJECT_ARG]);

        let b_insp = resolve_validator_boundary(&home, INSPECT_PACKAGE_ARG).unwrap();
        assert_eq!(b_insp.program, fake_bin);
        assert_eq!(b_insp.args, vec![INSPECT_PACKAGE_ARG]);

        // Crashing validator (SIGSEGV) returns Err("bad_project") via run_monitored (no polling).
        let crash = archive::SubprocessBoundary::new("/bin/sh", vec!["-c".into(), "kill -11 $$".into()]);
        assert_eq!(project::validate_custom_project_via_subprocess(BASELINE, &crash), Err("bad_project"));
    }

    #[test]
    fn mock_descendant_fault_injection_reproduces_exec2_recovery_cleanly() {
        // Reproduces live_restart's exact exec-1 SIGKILL -> active.lock fence handoff ->
        // scratch cleanup -> exec-2 clean completion with structured MonitorDiagnostics.
        let scratch = platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let data = scratch.path().join("data");
        let active = data.join("active");
        fs::create_dir_all(&active).unwrap();
        let lock_path = data.join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&lock_path).unwrap();

        // Exec 1: child spawns a long-sleeping grandchild in its process group, then
        // gets terminated by SIGKILL via cancel/kill_group; verify lock handoff & cleanup.
        let work1 = platform::Scratch::new(&active).unwrap();
        let lock1 = File::options().read(true).open(&lock_path).unwrap();
        let mut cmd1 = Command::new("/bin/sh");
        cmd1.args(["-c", "(sleep 30) & kill -9 $$"]).stdin(Stdio::null());
        let m1 = platform::run_monitored(
            &mut cmd1,
            10,
            None,
            Some(lock1),
            platform::ProcessLimits::default(),
            platform::OutputCapture::diagnostics(4096),
        )
        .unwrap();
        assert_eq!(m1.status.signal(), Some(libc::SIGKILL));
        assert_eq!(m1.diagnostics.post_reap_signal, Some(libc::SIGKILL));
        assert!(m1.diagnostics.lock_fence_present);
        assert!(m1.diagnostics.lock_fence_reopened);
        let work1_path = work1.path().to_path_buf();
        drop(work1);
        assert!(!work1_path.exists());
        assert_eq!(fs::read_dir(&active).unwrap().count(), 0);

        // Lock must be immediately free for exclusive recovery check.
        let ex = File::options().write(true).open(&lock_path).unwrap();
        ex.try_lock().unwrap();
        drop(ex);

        // Exec 2: runs cleanly in fresh scratch, completes with exit code 0, signal None,
        // and leaves data/active empty after drop.
        let work2 = platform::Scratch::new(&active).unwrap();
        let lock2 = File::options().read(true).open(&lock_path).unwrap();
        let mut cmd2 = Command::new("/bin/sh");
        cmd2.args(["-c", "printf 'exec2-ok'"]).stdin(Stdio::null());
        let m2 = platform::run_monitored(
            &mut cmd2,
            10,
            None,
            Some(lock2),
            platform::ProcessLimits::default(),
            platform::OutputCapture::diagnostics(4096),
        )
        .unwrap();
        assert!(m2.status.success());
        assert_eq!(m2.status.signal(), None);
        assert_eq!(m2.diagnostics.pre_kill_waitid_rc, Some(0));
        assert_eq!(m2.diagnostics.post_reap_code, Some(0));
        assert_eq!(m2.diagnostics.post_reap_signal, None);
        assert_eq!(m2.stdout, b"exec2-ok");
        drop(work2);
        assert_eq!(fs::read_dir(&active).unwrap().count(), 0);
    }

    #[test]
    fn build_slice_command_pins_deterministic_utf8_locale_and_isolated_dirs() {
        let scratch = platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let home = scratch.path().join("orca");
        let dir = scratch.path().join("job");
        let cfg = dir.join("config");
        let out = dir.join("out");
        let input = dir.join("prepared.3mf");
        let profiles = vec![
            cfg.join("p.json"),
            cfg.join("m.json"),
            cfg.join("f.json"),
        ];
        let policy = ThreadPolicy {
            tbb_num_threads: 4,
            omp_num_threads: 1,
            source: ThreadPolicySource::SlotBoundedDefault,
            available_parallelism: 12,
            worker_slots: 1,
        };
        let cmd = build_slice_command(
            Path::new("/bin/echo"),
            false,
            &home,
            &dir,
            &input,
            &cfg,
            &out,
            &profiles,
            policy,
        )
        .unwrap();
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
            .collect();
        assert_eq!(envs.get("LANG").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(envs.get("LC_ALL").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(envs.get("TZ").map(String::as_str), Some("UTC"));
        assert_eq!(envs.get("HOME").map(Path::new), Some(dir.as_path()));
        assert_eq!(envs.get("TMPDIR").map(Path::new), Some(dir.as_path()));
        assert_eq!(envs.get("XDG_CONFIG_HOME").map(Path::new), Some(cfg.as_path()));
        assert_eq!(envs.get("XDG_CACHE_HOME").map(Path::new), Some(dir.as_path()));
        assert_eq!(envs.get("OMP_NUM_THREADS").map(String::as_str), Some("1"));
        assert_eq!(envs.get("TBB_NUM_THREADS").map(String::as_str), Some("4"));
    }

    #[test]
    fn deadline_failure_records_signal_and_cleans_scratch() {
        let scratch = platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let data = scratch.path().join("data");
        let active = data.join("active");
        fs::create_dir_all(&active).unwrap();
        let lock_path = data.join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&lock_path).unwrap();

        let work = platform::Scratch::new(&active).unwrap();
        let work_path = work.path().to_path_buf();
        let lock = File::options().read(true).open(&lock_path).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf 'stuck-diag\\n' >&2; exec sleep 30"])
            .stdin(Stdio::null());
        let failure = platform::run_monitored_detailed(
            &mut cmd,
            1,
            None,
            Some(lock),
            platform::ProcessLimits::default(),
            platform::OutputCapture::diagnostics(4096),
        )
        .err()
        .expect("expected deadline failure");
        drop(work);
        assert!(!work_path.exists());
        assert_eq!(fs::read_dir(&active).unwrap().count(), 0);
        assert_eq!(failure.code, "deadline");
        assert_eq!(failure.diagnostics.wait_outcome, "deadline");
        assert_eq!(failure.status.and_then(|s| s.signal()), Some(libc::SIGKILL));
        assert_eq!(failure.stderr, b"stuck-diag\n");
    }
}
