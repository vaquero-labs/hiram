pub(crate) mod pack;

use crate::{Result, inspect, platform, project};
pub use crate::project::{BASELINE, approved};
use crate::journal::{Outputs, Pins, private_dir};
use crate::protocol::{Manifest, MAX_OUTPUT};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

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

pub(crate) struct Scratch(pub(crate) PathBuf);
impl Scratch {
    pub(crate) fn new(parent: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = parent.join(platform::random_id()?);
        fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|_| "storage_pressure")?;
        Ok(Self(dir))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn drain(mut stream: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut log = Vec::new();
        let _ = stream.by_ref().take(65536).read_to_end(&mut log);
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
        log
    })
}

fn read_output(path: PathBuf) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
    if !meta.is_file() || meta.len() > MAX_OUTPUT as u64 { return Err("invalid_output"); }
    fs::read(path).map_err(|_| "invalid_output")
}

impl Engine {
    fn project_digest(&self, project: &[u8]) -> Result<String> {
        let config = Config::read(&self.home)?;
        project::approved_digest(project, &config.approved_projects)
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
        let root = self.home.join(if lock.is_some() { "data/active" } else { "data/work" });
        private_dir(&root)?;
        let scratch = Scratch::new(&root)?;
        let dir = &scratch.0;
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
        command.current_dir(dir).env_clear().env("PATH", "/usr/bin:/bin")
            .env("HOME", dir).env("TMPDIR", dir).env("XDG_CONFIG_HOME", &config)
            .env("XDG_CACHE_HOME", dir).env("LANG", "C.UTF-8")
            .arg(&input).arg("--datadir").arg(&config).arg("--outputdir").arg(&out)
            .arg("--load-settings").arg(settings).arg("--load-filaments").arg(&profiles[2])
            .args(["--orient", "0", "--arrange", "0", "--slice", "1", "--strict",
                   "--export-statistics", "--export-3mf", "candidate.gcode.3mf"])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if !self.external { command.env("APPDIR", self.home.join("orca-2.5.3")); }
        platform::prepare(&mut command, lock);
        let mut child = command.spawn().map_err(|_| "engine_unavailable")?;
        let stdout = drain(child.stdout.take().unwrap());
        let stderr = drain(child.stderr.take().unwrap());
        let result = loop {
            if cancel.load(Ordering::Acquire) { break Err("cancelled"); }
            if start.elapsed() > Duration::from_secs(timeout) { break Err("deadline"); }
            match child.try_wait() {
                Ok(Some(s)) if s.success() => break Ok(()),
                Ok(Some(s)) if s.signal().is_some() => break Err("engine_terminated"),
                Ok(Some(_)) | Err(_) => break Err("engine_failed"),
                Ok(None) => thread::sleep(Duration::from_millis(40)),
            }
        };
        platform::kill_group(child.id());
        child.wait().map_err(|_| "engine_failed")?;
        let logs = [stdout.join().unwrap_or_default(), stderr.join().unwrap_or_default()];
        if result.is_err() && std::env::var_os("HIRAM_ORCA_DIAGNOSTICS").is_some() {
            for bytes in logs { eprintln!("{:?}", String::from_utf8_lossy(&bytes)); }
        }
        result?;
        let package = read_output(out.join("candidate.gcode.3mf"))?;
        let gcode = read_output(out.join("plate_1.gcode"))?;
        let report = inspect::report(&package, &gcode, project, start.elapsed().as_millis())?;
        if package.len() + report.len() > MAX_OUTPUT { return Err("resource_limit"); }
        Ok(Outputs { package, report })
    }
}
