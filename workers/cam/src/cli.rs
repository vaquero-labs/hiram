//! Analysis preview for the fixed NIST corpus. No programming engine.
use crate::{ANALYZE, AnalysisPins, INPUT, Manifest};
use hiram_runtime::{
    Result,
    journal::{Adapter, Journal, private_dir},
    platform,
    protocol::*,
    service::{self, Executor},
    sha256,
    sqlite::{
        Db,
        Param::{Blob, Text},
    },
};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[path = "install.rs"]
mod install;

const FIXTURES: &str = include_str!("../examples/fixtures/SHA256SUMS");
const EVIDENCE: usize = 512 << 20;
const QUEUE: usize = 2;
const TIMEOUT: u64 = 60;

#[derive(Default)]
struct Analysis;

type Files = Vec<(&'static str, Vec<u8>)>;

impl Adapter for Analysis {
    type Manifest = Manifest;
    type Pins = AnalysisPins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = ANALYZE;

    fn parse(data: &[u8]) -> Result<Manifest> {
        match Manifest::parse(data)? {
            m @ Manifest::Analyze { drawing: None, .. } => Ok(m),
            _ => Err("unsupported_capability"),
        }
    }
    fn validate(&self, put: &Put, _: &[u8]) -> Result<()> {
        if put.kind != "step"
            || !FIXTURES.lines().any(|line| line.split_whitespace().next() == Some(&put.sha256))
        {
            return Err("unapproved_input");
        }
        Ok(())
    }
    fn inputs(m: &Manifest) -> Vec<(&str, &str, usize)> {
        let Manifest::Analyze { step, .. } = m else { unreachable!() };
        vec![("step", &step.sha256, step.bytes)]
    }
    fn check(pins: &AnalysisPins, m: &Manifest) -> Result<()> {
        if matches!(m, Manifest::Analyze {pins: actual,..} if actual==pins) {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }
    fn receipt(m: Option<&Manifest>) -> Value {
        let pins = m.and_then(|m| match m {
            Manifest::Analyze { pins, .. } => Some(pins),
            _ => None,
        });
        json!({"kind":"analyze.v1","pins":pins})
    }
    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn reserve(db: &Db, cancel: bool) -> Result<()> {
        // Include a control frame for each retained receipt and metadata.
        // Unfinished jobs retain their full output reservation until commit.
        let used = db.one(
            "SELECT (SELECT coalesce(sum(length(data)),0) FROM artifacts),
                     count(*), count(*) FILTER (WHERE receipt IS NULL) FROM jobs",
            &[],
        )?;
        let n = |i| used.text(i)?.parse::<usize>().map_err(|_| "journal_error");
        let outstanding = n(2)? + usize::from(!cancel);
        if n(0)? + (n(1)? + 1) * MAX_HEADER + outstanding * ANALYZE.output > EVIDENCE {
            return Err("storage_pressure");
        }
        Ok(())
    }
    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
        for (role, data) in output {
            db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        Ok(db
            .one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?
            .bytes(0)
            .to_vec())
    }
    fn expire(db: &Db, key: &str) -> Result<()> {
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(())
    }
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Scratch {
    fn new(root: &Path) -> Result<Self> {
        let path = root.join(platform::random_id()?);
        private_dir(&path)?;
        let dir = Self(path);
        fs::write(dir.0.join("occt.py"), include_bytes!("../occt.py")).map_err(|_| "storage_pressure")?;
        Ok(dir)
    }

    fn command(&self, python: &Path) -> Command {
        let mut cmd = Command::new(python);
        cmd.env_clear()
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("TMPDIR", &self.0)
            .env("PATH", "/usr/bin:/bin")
            .args(["-I", "-B", "occt.py"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    }
}

#[derive(Clone)]
struct Engine {
    python: PathBuf,
    pins: AnalysisPins,
    active: PathBuf,
}

impl Engine {
    fn load(home: &Path, require_pins: bool) -> Result<Self> {
        let python =
            env::var_os("HIRAM_CAM_PYTHON").map(PathBuf::from).unwrap_or_else(|| install::python(home));
        Self::probe(home, python, require_pins)
    }

    fn probe(home: &Path, python: PathBuf, require_pins: bool) -> Result<Self> {
        if !python.is_absolute() || !python.is_file() {
            return Err("pack_missing");
        }
        let scratch = Scratch::new(&home.join("data/probe"))?;
        let out = scratch
            .command(&python)
            .arg("--probe")
            .stdout(Stdio::piped())
            .output()
            .map_err(|_| "engine_unavailable")?;
        let hash = String::from_utf8(out.stdout).map_err(|_| "invalid_pack")?;
        if !out.status.success() || !digest(hash.trim()) {
            return Err("invalid_pack");
        }
        let pins = AnalysisPins {
            worker_sha256: platform::installed_digest(&env::current_exe().map_err(|_| "worker_mismatch")?)?,
            brep_pack_sha256: hash.trim().into(),
        };
        if require_pins
            && (env::var("HIRAM_CAM_BREP_PACK_SHA256").as_ref() != Ok(&pins.brep_pack_sha256)
                || env::var("HIRAM_CAM_WORKER_SHA256").as_ref() != Ok(&pins.worker_sha256))
        {
            return Err("pin_mismatch");
        }
        Ok(Self { python, pins, active: home.join("data/active") })
    }
}

// Check the single indexed mesh emitted by occt.py against the face ranges.
fn mesh_triangles(glb: &[u8]) -> Result<u64> {
    let invalid = "invalid_output";
    let word = |offset: usize| -> Result<usize> {
        let bytes = glb.get(offset..offset + 4).ok_or(invalid)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    };
    if !glb.starts_with(b"glTF\x02\0\0\0") || word(8)? != glb.len() || glb.get(16..20) != Some(b"JSON") {
        return Err(invalid);
    }
    let end = 20 + word(12)?;
    let doc: Value = serde_json::from_slice(glb.get(20..end).ok_or(invalid)?).map_err(|_| invalid)?;
    let bytes = word(end)?;
    let data = end + 8;
    let indices = &doc["accessors"][1];
    let vertices = doc["accessors"][0]["count"].as_u64().ok_or(invalid)?;
    let count = indices["count"].as_u64().ok_or(invalid)?;
    if glb.get(end + 4..data) != Some(b"BIN\0")
        || data + bytes != glb.len()
        || doc["buffers"][0]["byteLength"] != bytes
        || doc["meshes"][0]["primitives"][0]["indices"] != 1
        || doc["meshes"][0]["primitives"][0]["attributes"]["POSITION"] != 0
        || indices["componentType"] != 5125
        || vertices == 0
        || vertices > (bytes / 12) as u64
        || count > (bytes / 4) as u64
        || doc["bufferViews"][1]["byteOffset"] != vertices * 12
        || vertices * 12 + count * 4 != bytes as u64
        || count % 3 != 0
        || glb[data + vertices as usize * 12..]
            .chunks_exact(4)
            .any(|i| u32::from_le_bytes(i.try_into().unwrap()) as u64 >= vertices)
    {
        return Err(invalid);
    }
    Ok(count / 3)
}

fn verified(dir: &Path, hash: &str) -> Result<Files> {
    let mut files = Files::new();
    let mut budget = ANALYZE.output;
    for &role in ANALYZE.roles {
        let path = dir.join(role);
        let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
        if !meta.is_file() || !(1..=budget as u64).contains(&meta.len()) {
            return Err("resource_limit");
        }
        budget -= meta.len() as usize;
        files.push((role, fs::read(path).map_err(|_| "invalid_output")?));
    }
    let decode = |i: usize| serde_json::from_slice::<Value>(&files[i].1).map_err(|_| "invalid_output");
    let (metrics, features, glb, map) = (decode(0)?, decode(1)?, &files[2].1, decode(3)?);
    let faces = map["faces"].as_array().ok_or("invalid_output")?;
    let surfaces = features["surfaces"].as_array().ok_or("invalid_output")?;
    let expected = mesh_triangles(glb)?;
    if map["glbSha256"] != sha256(glb)
        || map["stepSha256"] != hash
        || metrics["stepSha256"] != hash
        || metrics["units"] != "mm"
        || !["volumeMm3", "areaMm2"].iter().all(|k| metrics[k].as_f64().is_some_and(|v| v > 0.0))
        || features["requiresReview"] != true
        || faces.is_empty()
        || metrics["faces"] != faces.len()
        || surfaces.len() != faces.len()
    {
        return Err("invalid_output");
    }
    let mut triangles = 0u64;
    for (i, f) in faces.iter().enumerate() {
        if f["id"] != i || surfaces[i]["face"] != i || f["firstTriangle"] != triangles {
            return Err("invalid_output");
        }
        let count = f["triangles"].as_u64().filter(|n| *n > 0).ok_or("invalid_output")?;
        triangles = triangles.checked_add(count).ok_or("invalid_output")?;
    }
    if metrics["triangles"] != triangles || triangles != expected {
        return Err("invalid_output");
    }
    Ok(files)
}

impl Executor<Analysis> for Engine {
    fn pins(&self) -> &AnalysisPins {
        &self.pins
    }
    fn blocks_queue(code: &str) -> bool {
        matches!(code, "engine_unavailable" | "invalid_pack")
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        let Manifest::Analyze { step, .. } = manifest else { return Err("bad_manifest") };
        let dir = Scratch::new(&self.active)?;
        fs::write(dir.0.join("input.step"), &inputs[0]).map_err(|_| "storage_pressure")?;
        let mut cmd = dir.command(&self.python);
        platform::prepare(&mut cmd, Some(lock));
        let mut child = cmd.arg(&self.pins.brep_pack_sha256).spawn().map_err(|_| "engine_unavailable")?;
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                platform::kill_group(child.id());
                let _ = child.wait();
                return Err(if cancel.load(Ordering::Acquire) { "cancelled" } else { "deadline" });
            }
            match child.try_wait() {
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Ok(Some(s)) if s.success() => break,
                Ok(Some(s)) if s.code() == Some(3) => return Err("invalid_pack"),
                _ => return Err("analysis_failed"),
            }
        }
        verified(&dir.0, &step.sha256)
    }
}

fn demo(home: &Path, out: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if out.try_exists().map_err(|_| "output_unavailable")? {
        return Err("output_unavailable");
    }
    let engine = Engine::load(home, false)?;
    let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let hash = sha256(step);
    let raw = serde_json::to_vec(&json!({"kind":"analyze.v1","pins":engine.pins,
        "step":{"sha256":hash,"bytes":step.len()}}))
    .map_err(|_| "bad_manifest")?;
    // One-shot jobs stay outside the supervised worker's active directory.
    let scratch = Scratch::new(&home.join("demo"))?;
    let lock = File::open(&scratch.0).map_err(|_| "bad_spool")?;
    let engine = Engine { active: scratch.0.clone(), ..engine };
    let files =
        engine.run(vec![step.to_vec()], Analysis::parse(&raw)?, TIMEOUT, &AtomicBool::new(false), lock)?;
    fs::DirBuilder::new().mode(0o700).create(out).map_err(|_| "output_unavailable")?;
    for (role, bytes) in files {
        let file = match role {
            "metrics" => "metrics.json",
            "features" => "features.json",
            "glb" => "preview.glb",
            "face_map" => "face_map.json",
            _ => return Err("invalid_output"),
        };
        fs::write(out.join(file), bytes).map_err(|_| "storage_pressure")?;
    }
    fs::write(out.join("manifest.json"), raw).map_err(|_| "storage_pressure")?;
    println!("{}", json!({"ok":true,"sample":"NIST FTC 09","stepSha256":hash,"requiresReview":true}));
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    let root = if let Some(p) = env::var_os("HIRAM_HOME") {
        PathBuf::from(p)
    } else {
        env::var_os("HIRAM_CAM_SOURCE_ROOT")
            .map(PathBuf::from)
            .or_else(env::home_dir)
            .ok_or("bad_config")?
            .join(".hiram")
    };
    if !root.is_absolute() {
        return Err("bad_config");
    }
    private_dir(&root)?;
    let home = root.join("cam");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "demo" => return demo(&home, Path::new("cam-result")),
        [cmd, flag, dir] if cmd == "demo" && flag == "--out" => return demo(&home, Path::new(dir)),
        [cmd, ..] if cmd == "install" || cmd == "doctor" => {
            let engine = match &args[1..] {
                [] if cmd == "doctor" => Engine::load(&home, false)?,
                [] => install::run(&home, None)?,
                [flag, path] if cmd == "install" && flag == "--from-dir" => {
                    install::run(&home, Some(Path::new(path)))?
                }
                _ => return Err("bad_arguments"),
            };
            println!("{}", json!({"pins":engine.pins,"jobKinds":["analyze.v1"]}));
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let db = Journal::<Analysis>::open(&home.join("data"), QUEUE)?;
    db.collect()?;
    let engine = Engine::load(&home, true);
    let caps = json!({"authority":db.authority,"protocol":1,"jobKinds":["analyze.v1"],"ready":engine.is_ok(),
        "blocked":engine.as_ref().err(),"pins":engine.as_ref().ok().map(|e|&e.pins),
        "approvedSteps":FIXTURES.lines().filter_map(|s|s.split_whitespace().next()).collect::<Vec<_>>(),
        "limits":{"inputBytes":INPUT,"manifestBytes":MAX_HEADER,"outputBytes":ANALYZE.output,
            "stagingBytes":Analysis::STAGING,"evidenceBytes":EVIDENCE,"workers":1,"queue":QUEUE,"timeoutSeconds":TIMEOUT}});
    service::serve(&db, engine.ok(), caps, 1, TIMEOUT, (!pipes).then_some(home.join("run/worker.sock")))
}

pub fn entry(args: Vec<String>) -> ExitCode {
    if args.is_empty() || args == ["--help"] {
        println!(
            "Hiram CAM · NIST STEP analysis preview\n  install [--from-dir DIR] | demo [--out NEW_DIR] | doctor | serve [--stdio]"
        );
        return ExitCode::SUCCESS;
    }
    if args == ["--version"] {
        println!("hiram-cam {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if let Err(code) = run(&args) {
        eprintln!("hiram-cam: {code}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
