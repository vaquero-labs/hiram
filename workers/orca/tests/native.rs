//! Exercise the compiled program outside a checkout, with no helper on PATH.
use hiram_orca::sha256;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const EXE: &str = env!("CARGO_BIN_EXE_hiram-orca");
const PRESETS: [&str; 3] = ["BBL.opc", "OrcaFilamentLibrary.opc", "Custom.opc"];

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Temp {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "orca-native-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(EXE);
        cmd.env_clear().env("HOME", &self.0).env("PATH", "/nonexistent").current_dir(&self.0);
        cmd
    }

    fn vendor(&self) -> Command {
        let bin = self.0.join("vendor/bin");
        let profiles = self.0.join("vendor/resources/profiles");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&profiles).unwrap();
        for name in PRESETS {
            fs::write(profiles.join(name), name).unwrap();
        }
        // A valid native executable for preflight. The installer must never invoke it.
        let cli = bin.join("orca-slicer");
        fs::copy(EXE, &cli).unwrap();
        let mut cmd = self.command();
        cmd.env("HIRAM_ORCA_CLI", &cli).env("HIRAM_ORCA_CLI_SHA256", sha256(&fs::read(cli).unwrap()));
        cmd
    }
}

fn ok(cmd: &mut Command) -> Output {
    let result = cmd.output().unwrap();
    assert!(
        result.status.success(),
        "{cmd:?} {} {} {}",
        result.status,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn fails(cmd: &mut Command, msg: &str) {
    let result = cmd.output().unwrap();
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success() && error.contains(msg), "{cmd:?} {error}");
}

#[test]
fn local_engine_is_pinned_and_does_not_need_environment_at_runtime() {
    let temp = Temp::new();
    let home = temp.0.join(".hiram");
    let cli = temp.0.join("vendor/bin/orca-slicer");
    let mut installer = temp.vendor();
    ok(installer.args(["install", "--link"]));
    ok(temp.command().arg("install"));
    let link = temp.0.join(".local/bin/hiram-orca");
    assert_eq!(link.canonicalize().unwrap(), home.join("bin/hiram-orca"));
    assert_eq!(home.join("orca/bin/orcaslicer").canonicalize().unwrap(), cli);
    let pack = home.join("orca/orca-2.5.3");
    let meta: serde_json::Value = serde_json::from_slice(&fs::read(pack.join("orca.json")).unwrap()).unwrap();
    assert_eq!(meta["external"], true);
    assert!(meta.get("releaseSha256").is_none());
    assert_eq!(pack.read_dir().unwrap().count(), 3);
    ok(Command::new(link).env_clear().current_dir(temp.0.join("vendor")).arg("doctor"));
    let lock = File::open(home.join("orca/data/worker.lock")).unwrap();
    lock.try_lock().unwrap();
    fails(temp.command().arg("install"), "Stop");
    drop(lock);
    let other = temp.0.join("vendor/bin/other");
    fs::copy(&cli, &other).unwrap();
    fails(installer.env("HIRAM_ORCA_CLI", other), "already pinned");
    fs::write(temp.0.join("vendor/resources/profiles/BBL.opc"), "new").unwrap();
    fails(installer.env("HIRAM_ORCA_CLI", &cli), "Profiles already pinned");
    fs::write(&cli, b"changed").unwrap();
    fails(temp.command().arg("install"), "invalid_pack");
    assert_eq!(home.join("orca/bin/orcaslicer").canonicalize().unwrap(), cli);
}

#[test]
fn rejects_partial_or_untrusted_inputs_before_publishing() {
    let temp = Temp::new();
    let mut local = temp.vendor();
    local.arg("install");
    let cli = temp.0.join("vendor/bin/orca-slicer");
    let profiles = temp.0.join("vendor/resources/profiles");
    fails(temp.command().arg("install").env("HIRAM_ORCA_CLI", &cli), "SHA256");
    fails(temp.command().arg("install").env("HIRAM_ORCA_PROFILES", &profiles), "SHA256");
    fails(temp.command().arg("install").env("HIRAM_ORCA_CLI", "relative"), "absolute");
    fails(
        temp.command()
            .arg("install")
            .env("HIRAM_ORCA_CLI", &cli)
            .env("HIRAM_ORCA_CLI_SHA256", "0".repeat(64)),
        "SHA-256 mismatch",
    );
    let moved = temp.0.join("preset caches");
    fs::rename(profiles, &moved).unwrap();
    fails(&mut local, "HIRAM_ORCA_PROFILES");
    assert!(!temp.0.join(".hiram").exists());
    let image = temp.0.join("image");
    fs::write(&image, "#!/bin/sh\ntouch unexpected_execution\n").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
    fails(temp.command().args(["install", "--from-file", "image"]), "SHA-256 mismatch");
    assert!(!temp.0.join(".hiram/orca/orca-2.5.3").exists());
    ok(local.env("HIRAM_ORCA_PROFILES", moved).arg("--engine-only"));
    assert!(!temp.0.join(".hiram/bin/hiram-orca").exists());
    symlink(&cli, temp.0.join(".hiram/bin/hiram-orca")).unwrap();
    fails(temp.command().arg("install"), "worker symlink");
}

#[test]
fn embedded_tools_are_independent_of_the_worker_and_checkout() {
    let temp = Temp::new();
    let run = |args: &[&str]| ok(temp.command().args(args));
    run(&["fixtures", "--check"]);
    run(&["fixtures", "fixtures"]);
    run(&["prepare", "models"]);
    assert_eq!(fs::read(temp.0.join("fixtures/baseline.3mf")).unwrap(), hiram_orca::orca::BASELINE);
    for name in ["box.3mf", "lid.3mf", "NOTICES.txt", "worker.json"] {
        assert!(temp.0.join("models").join(name).is_file());
    }
    fs::write(temp.0.join("part.stl"), include_bytes!("../examples/source/lid.stl")).unwrap();
    run(&["prepare", "--stl", "part.stl", "--out", "new.3mf"]);
    let custom = fs::read(temp.0.join("new.3mf")).unwrap();
    assert!(hiram_orca::orca::approved(&custom, &[sha256(&custom)]));
    assert!(!hiram_orca::orca::approved(&custom, &[]));
    let table = run(&["perf"]).stdout;
    assert!(String::from_utf8_lossy(&table).contains("250.37"));
    fs::write(temp.0.join("report.json"), include_bytes!("../benchmarks/results/m3-pro-examples.json"))
        .unwrap();
    assert_eq!(table, run(&["bench", "--show", "report.json"]).stdout);
    assert!(!temp.0.join(".hiram").exists());
}

#[test]
fn source_layout_and_command_selection_are_explicit() {
    let t = Temp::new();
    let source = t.0.join("source");
    fs::create_dir(&source).unwrap();
    ok(t.vendor().env("HIRAM_ORCA_SOURCE_ROOT", &source).arg("install"));
    let root = source.join(".hiram");
    assert!(!t.0.join(".hiram").exists());
    for path in ["bin/hiram", "bin/hiram-orca", "orca/fixtures/baseline.3mf",
                 "orca/fixtures/reinforced.3mf", "orca/bin/orcaslicer"] {
        assert!(root.join(path).is_file(), "{path}");
    }
    let cli = root.join("bin/hiram");
    ok(Command::new(&cli).env_clear().args(["orca", "doctor"]));
    assert!(!Command::new(&cli).args(["cam", "doctor"]).env_clear().output().unwrap().status.success());
    let output = t.command().arg("doctor").env("HIRAM_HOME", "relative").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stdout).contains("bad_config"));
    let explicit = t.0.join("custom");
    fs::create_dir_all(explicit.join("cam")).unwrap();
    fs::set_permissions(&explicit, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(explicit.join("cam/untouched"), b"private").unwrap();
    ok(t.vendor().env("HIRAM_ORCA_SOURCE_ROOT", source).env("HIRAM_HOME", &explicit).arg("install"));
    assert!(explicit.join("orca/bin/orcaslicer").is_file());
    assert_eq!(fs::read(explicit.join("cam/untouched")).unwrap(), b"private");
}
