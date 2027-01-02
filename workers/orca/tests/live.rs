//! Exercise process loss and the inherited journal lock directly. The
//! built-in prove command also checks the v1 transport.
use hiram_orca::{journal::Journal, orca::Engine, protocol::{Op, Put}, sha256};
use serde_json::Value;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const BODY: &[u8] = hiram_orca::orca::BASELINE;

struct TempHome(PathBuf);
impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn launch(home: &Path, engine: &Engine, journal: &Journal) {
    let c = journal.claim(&engine.pins).unwrap().unwrap();
    let output = engine.slice(&c.inputs[0], &c.manifest, 300, &AtomicBool::new(false),
                              Some(journal.active_lock().unwrap()));
    journal.finish(&c.key, &c.token, output).unwrap();
    assert!(home.join("data").exists());
}

#[test]
#[ignore = "requires the installed release and real headless slicing"]
fn live_restart() {
    if let Some(dir) = std::env::var_os("HIRAM_ORCA_TEST_RESTART") {
        let home = Path::new(&dir);
        let engine = Engine::load(home).unwrap();
        let journal = Journal::open(&home.join("data"), 1).unwrap();
        launch(home, &engine, &journal);
        return;
    }
    let source = PathBuf::from(std::env::var_os("HIRAM_HOME")
        .unwrap_or_else(|| ".hiram".into())).join("orca").canonicalize().unwrap();
    let home = std::env::temp_dir().join(format!("orca-restart-{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
    let _cleanup = TempHome(home.clone());
    for name in ["bin","orca-2.5.3"] {
        std::os::unix::fs::symlink(source.join(name), home.join(name)).unwrap();
    }
    let engine = Engine::load(&home).unwrap();
    let data = home.join("data");
    let journal = Journal::open(&data, 1).unwrap();
    let raw = engine.manifest(BODY).unwrap().to_string();
    let submit = || Op::Submit("boss".into(), sha256(raw.as_bytes()),Default::default());
    let request = |db: &Journal, op| db.handle(op,Some(&engine.pins),&Value::Null).unwrap();
    for (kind,bytes) in [("project",BODY),("manifest",raw.as_bytes())] {
        let p = Put { kind: kind.into(), sha256: sha256(bytes), bytes: bytes.len() };
        request(&journal,Op::Put(p,bytes.to_vec()));
    }
    let admitted = request(&journal,submit()).0;
    assert_eq!(admitted,request(&journal,submit()).0);
    drop(journal);
    let mut worker = Command::new(std::env::current_exe().unwrap())
        .args(["--exact","live_restart","--ignored"]).env("HIRAM_ORCA_TEST_RESTART",&home)
        .spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(330);
    loop {
        assert!(worker.try_wait().unwrap().is_none(),"worker exited before the kill point");
        if let Ok(entries) = data.join("active").read_dir() {
            if entries.flatten().any(|e| e.path().join("prepared.3mf").is_file()) { break; }
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(50));
    worker.kill().unwrap();
    worker.wait().unwrap();
    let db = loop {
        match Journal::open(&data, 1) {
            Ok(db) => break db,
            Err("spool_locked") if Instant::now() < deadline =>
                std::thread::sleep(Duration::from_millis(50)),
            Err(code) => panic!("{code}"),
        }
    };
    assert_eq!(data.join("active").read_dir().unwrap().count(), 0);
    launch(&home, &engine, &db);
    let job = request(&db,submit()).0;
    assert_eq!(admitted["jobId"],job["jobId"]);
    assert_eq!(job["execution"],2);
    assert_eq!(job["state"],"succeeded","{job}");
    let hash = job["receiptSha256"].as_str().unwrap();
    let fetch = |role: &str| request(&db,Op::Get("boss".into(),hash.into(),role.into())).1;
    let receipt = fetch("receipt");
    assert_eq!(sha256(&receipt),hash);
    let body: Value = serde_json::from_slice(&receipt).unwrap();
    for entry in body["artifacts"].as_array().unwrap() {
        let bytes = fetch(entry["role"].as_str().unwrap());
        assert_eq!(entry["sha256"],sha256(&bytes));
        assert_eq!(entry["bytes"],bytes.len());
    }
    request(&db,Op::Ack("boss".into(),hash.into()));
    assert_eq!(fetch("receipt"),receipt);
    drop(db);
    drop(_cleanup);
    assert!(!home.exists());
}
