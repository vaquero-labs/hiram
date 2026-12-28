pub(crate) mod pack;

use crate::{Result, archive, inspect, platform, project, sha256};
pub use crate::project::{BASELINE, approved};
use crate::journal::{Outputs, Pins, private_dir};
use crate::protocol::{Manifest, MAX_OUTPUT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

pub const VALIDATE_PROJECT_ARG: &str = "__validate-project";
pub const INSPECT_PACKAGE_ARG: &str = "__inspect-package";

static SLICE_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(0);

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
}

impl Default for Config {
    fn default() -> Self { Self { approved_projects: vec![], workers: 1, queue_limit: 16, timeout_seconds: 300 } }
}

impl Config {
    pub fn read(home: &Path) -> Result<Self> {
        let data = match fs::read(home.join("config/worker.json")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            _ => return Err("bad_config"),
        };
        let c: Self = serde_json::from_slice(&data).map_err(|_| "bad_config")?;
        if !(1..=4).contains(&c.workers) || !(1..=64).contains(&c.queue_limit) ||
            !(1..=1800).contains(&c.timeout_seconds) { return Err("bad_config"); }
        if c.approved_projects.len() > 128 ||
            !c.approved_projects.iter().all(|d| crate::protocol::digest(d)) {
            return Err("bad_config");
        }
        Ok(c)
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
        json!({
            "pins": self.pins,
            "config": config,
            "trust": trust,
            "trustCacheHit": trust.as_ref().map(|t| t.trust_cache_hit),
            "bundleEntries": trust.as_ref().map(|t| t.bundle_entries),
            "bytesHashed": trust.as_ref().map(|t| t.bytes_hashed),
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

    pub fn slice(&self, project: &[u8], manifest: &Manifest, timeout: u64,
                 cancel: &AtomicBool, lock: Option<File>) -> Result<Outputs> {
        self.verify_installation()?;
        self.pins.check(manifest)?;
        let digest = self.project_digest(project)?;
        if project.len() != manifest.project.bytes || digest != manifest.project.sha256 {
            return Err("bad_project");
        }
        if cancel.load(Ordering::Acquire) { return Err("cancelled"); }
        let attempt = SLICE_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        let has_lock = lock.is_some();
        let root = self.home.join(if has_lock { "data/active" } else { "data/work" });
        private_dir(&root)?;
        let active_entries_before = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);
        let scratch = platform::Scratch::new(&root)?;
        let dir = scratch.path().to_path_buf();
        let input = dir.join("prepared.3mf");
        let out = dir.join("out");
        let config = dir.join("config");
        let system = config.join("system");
        fs::create_dir(&out).and_then(|_| fs::create_dir_all(&system))
            .and_then(|_| fs::write(&input, project)).map_err(|_| "storage_pressure")?;
        for path in &self.profiles {
            fs::copy(path, system.join(path.file_name().ok_or("invalid_pack")?))
                .map_err(|_| "storage_pressure")?;
        }
        let profiles = inspect::profiles(&config)?;
        let start = Instant::now();
        let settings = format!("{};{}", profiles[0].display(), profiles[1].display());
        let mut command = Command::new(&self.launcher);
        command.current_dir(&dir).env_clear().env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir).env("TMPDIR", &dir).env("XDG_CONFIG_HOME", &config)
            .env("XDG_CACHE_HOME", &dir).env("LANG", "C.UTF-8")
            .arg(&input).arg("--datadir").arg(&config).arg("--outputdir").arg(&out)
            .arg("--load-settings").arg(settings).arg("--load-filaments").arg(&profiles[2])
            .args(["--orient", "0", "--arrange", "0", "--slice", "1", "--strict",
                   "--export-statistics", "--export-3mf", "candidate.gcode.3mf"])
            .stdin(Stdio::null());
        if !self.external { command.env("APPDIR", self.home.join("orca-2.5.3")); }
        let monitored_res = platform::run_monitored(
            &mut command,
            timeout,
            Some(cancel),
            lock,
            platform::ProcessLimits::default(),
            platform::OutputCapture::diagnostics(65536),
        );
        let monitored = match monitored_res {
            Ok(m) => m,
            Err(code) => {
                drop(scratch);
                let scratch_cleaned = !dir.exists();
                let active_entries_after = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);
                if diagnostics_enabled() {
                    eprintln!(
                        "[hiram-orca-diag] {}",
                        json!({
                            "attempt": attempt,
                            "pid": std::process::id(),
                            "outcome": code,
                            "lockFenceSupplied": has_lock,
                            "activeEntriesBefore": active_entries_before,
                            "activeEntriesAfter": active_entries_after,
                            "scratchDir": dir,
                            "scratchCleaned": scratch_cleaned,
                            "elapsedMs": start.elapsed().as_millis(),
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
                let package = read_output(out.join("candidate.gcode.3mf"))?;
                let gcode = read_output(out.join("plate_1.gcode"))?;
                let elapsed = start.elapsed().as_millis();
                let report = if let Some(boundary) =
                    resolve_validator_boundary(&self.home, INSPECT_PACKAGE_ARG)
                {
                    inspect::report_via_subprocess(&package, &gcode, project, elapsed, &boundary)?
                } else {
                    inspect::report(&package, &gcode, project, elapsed)?
                };
                if package.len() + report.len() > MAX_OUTPUT {
                    return Err("resource_limit");
                }
                Ok(Outputs { package, report })
            })(),
            Err(code) => Err(code),
        };
        drop(scratch);
        let scratch_cleaned = !dir.exists();
        let active_entries_after = fs::read_dir(&root).map(|it| it.count()).unwrap_or(0);
        if diagnostics_enabled() {
            let outcome = match &outputs_res {
                Ok(_) => "ok",
                Err(code) => code,
            };
            let diag_record = json!({
                "attempt": attempt,
                "supervisorPid": std::process::id(),
                "outcome": outcome,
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
                "elapsedMs": start.elapsed().as_millis(),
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
}
