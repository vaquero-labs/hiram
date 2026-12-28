use hiram_orca::{journal::*, protocol::*, sha256};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROJECT: &[u8] = hiram_orca::orca::BASELINE;
const MANIFEST: &[u8] = include_bytes!("../spec/v1/manifest.json");

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("orca-test-{}-{}",std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)));
        assert!(!dir.exists());
        Temp(dir)
    }
    fn open(&self) -> Journal {
        // Other tests spawn children concurrently. A close-on-exec descriptor
        // can still hold the previous lock briefly between fork and exec.
        // Keep live-writer exclusion assertions on Journal::open directly.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match Journal::open(&self.0, 1) {
                Err("spool_locked") if std::time::Instant::now() < deadline =>
                    std::thread::sleep(std::time::Duration::from_millis(5)),
                result => return result.unwrap(),
            }
        }
    }
}
impl Drop for Temp {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}
fn pins() -> Pins {
    Pins { worker_sha256:"1".repeat(64), pack_sha256:"2".repeat(64), profiles_sha256:"3".repeat(64) }
}

fn rpc(db: &Journal, op: Op) -> hiram_orca::Result<Reply> {
    db.handle(op, Some(&pins()), &Value::Null)
}

fn stage(db: &Journal) -> String {
    let mut m = Manifest::parse(MANIFEST).unwrap();
    m.project = Project { sha256:sha256(PROJECT), bytes:PROJECT.len() };
    let manifest = serde_json::to_vec(&m).unwrap();
    for (kind, bytes) in [("project",PROJECT),("manifest",&manifest[..])] {
        let p = Put { kind:kind.into(),sha256:sha256(bytes),bytes:bytes.len() };
        rpc(db, Op::Put(p, bytes.to_vec())).unwrap();
    }
    sha256(&manifest)
}

#[test]
fn golden_and_rejections() {
    let submit = include_bytes!("../spec/v1/submit.json");
    let queued: Value = serde_json::from_slice(include_bytes!("../spec/v1/queued.json")).unwrap();
    assert_eq!(queued["body"]["manifestSha256"], sha256(MANIFEST));
    let raw = |control: &[u8], tail: &[u8]| {
        let frame = [&(control.len() as u32).to_be_bytes()[..], control,tail].concat();
        read_request(&mut frame.as_slice(),"shop-01",&mut String::new())
    };
    assert!(matches!(raw(submit,&[]),Ok(Op::Submit(k,h,_)) if k=="demo-boss-a" && h==sha256(MANIFEST)));
    assert!(raw(submit,b"extra").is_err());
    let s = std::str::from_utf8(submit).unwrap();
    for invalid in [r#""tags":["x","x"]"#, r#""tags":["a/b"]"#, r#""tags":[12]"#,
                    r#""metadata":{"agent":"one","agent":"two"}"#, r#""metadata":{"x":false}"#,
                    r#""metadata":{"a":"\n"}"#, r#""metadata":{"k":""}"#, r#""jobId":"own""#] {
        let msg = s.replace("\"key\":", &format!("{invalid},\"key\":"));
        assert!(raw(msg.as_bytes(), &[]).is_err(), "{msg}");
    }
    for invalid in [s.replace("\"v\":1","\"v\":1,\"v\":1"),s.replace("shop-01","wrong"),
        s.replace("\"key\":", "\"other\":0,\"key\":"),s.replace("\"key\":","\"key\":\"a\",\"key\":"),
        s.replace("demo-boss-a","/etc/passwd"),s.replace("\"v\":1","\"v\":2")] {
        assert!(raw(invalid.as_bytes(),&[]).is_err());
    }
    let put = json!({"v":1,"id":"i","authority":"shop-01","op":"put",
        "body":{"kind":"project","sha256":sha256(b"ab"),"bytes":2}}).to_string();
    assert!(raw(put.as_bytes(),b"a").is_err());
    assert!(raw(put.as_bytes(),b"abc").is_err());
    assert!(raw(put.as_bytes(),b"ab").is_ok());
    assert!(read_header(&mut &65537u32.to_be_bytes()[..]).is_err());
    assert!(raw(put.replace("\"bytes\":2","\"bytes\":2.0").as_bytes(),b"ab").is_err());
    assert_ne!(sha256(MANIFEST),sha256(&MANIFEST[..MANIFEST.len()-1]));
}

#[test]
fn success_vectors_match_journal_and_payload_hashes() {
    let temp = Temp::new();
    let db = temp.open();
    let report = include_bytes!("../spec/v1/report.json");
    let receipt = include_bytes!("../spec/v1/receipt.json");
    let mut expected: Value = serde_json::from_slice(receipt).unwrap();
    let mut reply: Value = serde_json::from_slice(include_bytes!("../spec/v1/succeeded.json")).unwrap();
    let snapshot = &mut reply["body"];
    assert_eq!(snapshot["receiptSha256"], sha256(receipt));
    assert_eq!(snapshot["manifestSha256"], sha256(MANIFEST));
    for field in ["authority", "key", "jobId", "manifestSha256", "state", "execution", "code"] {
        assert_eq!(snapshot[field], expected[field]);
    }

    // Substitute the locally staged project, generated identities and clock.
    // A stub package keeps this test independent of a slicer installation.
    let hash = stage(&db);
    let key = snapshot["key"].as_str().unwrap().to_owned();
    let first = rpc(&db, Op::Submit(key.clone(), hash, Labels::default())).unwrap().0;
    let claim = db.claim(&pins()).unwrap().unwrap();
    let package = b"test package";
    db.finish(&key, &claim.token, Ok(Outputs {
        package: package.to_vec(), report: report.to_vec(),
    })).unwrap();
    let actual = rpc(&db, Op::Lookup(key.clone())).unwrap().0;
    for field in ["authority", "jobId", "manifestSha256"] {
        snapshot[field] = first[field].clone();
        expected[field] = first[field].clone();
    }
    snapshot["receiptSha256"] = actual["receiptSha256"].clone();
    let digest = actual["receiptSha256"].as_str().unwrap().to_owned();
    let raw = rpc(&db, Op::Get(key, digest.clone(), "receipt".into())).unwrap().1;
    assert_eq!(sha256(&raw), digest);
    let recorded: Value = serde_json::from_slice(&raw).unwrap();
    expected["finishedAt"] = recorded["finishedAt"].clone();
    expected["artifacts"][0]["sha256"] = json!(sha256(package));
    expected["artifacts"][0]["bytes"] = json!(package.len());
    assert_eq!(expected, recorded);
    assert_eq!(reply, response("call-2", Ok(actual.into())).0);
}

#[test]
fn stdio_preserves_tombstone_without_engine() {
    use std::process::{Command, Stdio};
    let temp = Temp::new();
    let start = || Command::new(env!("CARGO_BIN_EXE_hiram-orca"))
        .args(["serve", "--stdio"]).env("HIRAM_HOME",&temp.0)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().unwrap();
    let mut worker = start();
    let call = |worker: &mut std::process::Child, authority: Value, op: &str, body: Value| {
        let header = json!({"v":1,"id":"t","authority":authority,"op":op,"body":body});
        write_frame(worker.stdin.as_mut().unwrap(), header.into()).unwrap();
        let raw = read_header(worker.stdout.as_mut().unwrap()).unwrap();
        let reply: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
        reply["body"].clone()
    };
    let caps = call(&mut worker, Value::Null, "capabilities", json!({}));
    assert_eq!(caps["ready"], false);
    let intent = json!({"key":"cancelled","manifestSha256":sha256(MANIFEST)});
    let first = call(&mut worker, caps["authority"].clone(), "cancel", intent.clone());
    assert_eq!(first["state"],"cancelled");
    assert!(worker.wait().unwrap().success());
    let mut next = start();
    let replay = call(&mut next, caps["authority"].clone(), "submit", intent);
    assert_eq!(replay,first);
    assert!(next.wait().unwrap().success());
}

#[test]
fn first_labels_and_generated_id_survive_replay() {
    let temp = Temp::new();
    let db = temp.open();
    let digest = stage(&db);
    let tagged = json!({"v":1,"id":"one","authority":"shop-01","op":"submit",
        "body":{"key":"part","manifestSha256":digest,"tags":["quote","v2"],
                "metadata":{"source":"agent","ref":"order 1"}}});
    let mut frame = vec![];
    write_frame(&mut frame,tagged.into()).unwrap();
    let op = read_request(&mut frame.as_slice(),"shop-01",&mut String::new()).unwrap();
    let first = rpc(&db,op).unwrap().0;
    assert_eq!(first["tags"],json!(["quote","v2"]));
    assert_eq!(first["metadata"]["ref"],"order 1");
    let id = first["jobId"].as_str().unwrap();
    assert_eq!(id.len(),36);
    assert_eq!(&id[14..15],"4");
    assert!("89ab".contains(&id[19..20]));
    drop(db);
    let db = temp.open();
    let labels = Labels::parse(br#"{"tags":["changed"]}"#).unwrap();
    assert_eq!(rpc(&db,Op::Submit("part".into(),digest,labels)).unwrap().0,first);
    let claim = db.claim(&pins()).unwrap().unwrap();
    db.finish("part",&claim.token,Err("deadline")).unwrap();
    let last = rpc(&db,Op::Lookup("part".into())).unwrap().0;
    assert_eq!(last["metadata"],first["metadata"]);
    assert_eq!(last["jobId"],first["jobId"]);
    assert_eq!(last["execution"],1);
    let long = json!({"metadata":{"x":"x".repeat(257)}});
    assert!(Labels::parse(long.to_string().as_bytes()).is_err());
    let many = json!({"tags":(0..17).map(|i| i.to_string()).collect::<Vec<_>>()});
    assert!(Labels::parse(many.to_string().as_bytes()).is_err());
}

#[test]
fn replay_and_cancellation_fence() {
    let temp = Temp::new();
    let db = temp.open();
    assert!(matches!(Journal::open(&temp.0,1),Err("spool_locked")));
    let h = stage(&db);
    let op = || Op::Submit("k".into(),h.clone(),Default::default());
    let snapshot = rpc(&db,op()).unwrap().0;
    for _ in 0..100 {
        assert_eq!(db.handle(op(),None,&Value::Null).unwrap().0, snapshot);
    }
    assert_eq!(rpc(&db,Op::Submit("x".into(),h.clone(),Default::default())).unwrap_err(),"busy");
    assert_eq!(rpc(&db,Op::Lookup("x".into())).unwrap_err(),"unknown_key");
    let first = db.claim(&pins()).unwrap().unwrap();
    let authority = db.authority.clone();
    drop(db);
    let db = temp.open();
    assert_eq!(db.authority,authority);
    let second = db.claim(&pins()).unwrap().unwrap();
    assert_ne!(first.token,second.token);
    assert_eq!(db.finish("k",&first.token,Err("engine_failed")),Err("stale_execution"));
    assert_eq!(rpc(&db,Op::Cancel("k".into(),h.clone())).unwrap().0["state"],"cancelling");
    db.finish("k",&second.token,Err("engine_failed")).unwrap();
    let terminal = rpc(&db,op()).unwrap().0;
    assert_eq!(terminal["state"],"cancelled");
    assert_eq!(terminal["execution"],2);
    assert_eq!(terminal["jobId"],snapshot["jobId"]);
    assert_eq!(db.finish("k",&second.token,Err("engine_failed")),Err("stale_execution"));
}

#[test]
fn tombstone_receipt_ack_and_conflict() {
    let temp = Temp::new();
    let db = temp.open();
    let h = sha256(MANIFEST);
    let t = rpc(&db,Op::Cancel("pre".into(),h.clone())).unwrap().0;
    assert_eq!(t["execution"],0);
    assert_eq!(rpc(&db,Op::Submit("pre".into(),h.clone(),Default::default())).unwrap().0,t);
    assert_eq!(rpc(&db,Op::Submit("pre".into(),"a".repeat(64),Default::default())).unwrap_err(),"key_conflict");
    assert_eq!(rpc(&db,Op::Ack("pre".into(),h)).unwrap_err(),"receipt_mismatch");
    let receipt = t["receiptSha256"].as_str().unwrap();
    let get = || Op::Get("pre".into(),receipt.into(),"receipt".into());
    let bytes = rpc(&db,get()).unwrap().1;
    assert_eq!(sha256(&bytes),receipt);
    let ack = || Op::Ack("pre".into(),receipt.into());
    let acknowledged = rpc(&db,ack()).unwrap().0;
    drop(db);
    let db = temp.open();
    assert_eq!(rpc(&db,ack()).unwrap().0,acknowledged);
    assert_eq!(rpc(&db,get()).unwrap().1,bytes);
    assert_eq!(acknowledged["availability"],"acknowledged");
}

#[test]
fn deadline_receipt_survives_restart_without_reexecution() {
    let temp = Temp::new();
    let db = temp.open();
    let digest = stage(&db);
    let submit = || Op::Submit("slow".into(), digest.clone(), Default::default());
    let queued = rpc(&db, submit()).unwrap().0;
    let claim = db.claim(&pins()).unwrap().unwrap();
    db.finish("slow", &claim.token, Err("deadline")).unwrap();
    let failed = rpc(&db, Op::Lookup("slow".into())).unwrap().0;
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["code"], "deadline");
    assert_eq!(failed["jobId"], queued["jobId"]);
    drop(db);

    let db = temp.open();
    assert_eq!(rpc(&db, submit()).unwrap().0, failed);
    assert!(db.claim(&pins()).unwrap().is_none());
    let hash = failed["receiptSha256"].as_str().unwrap();
    let bytes = rpc(&db, Op::Get("slow".into(), hash.into(), "receipt".into())).unwrap().1;
    assert_eq!(sha256(&bytes), hash);
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt["artifacts"], json!([]));
    assert_eq!(receipt["execution"], 1);
}

#[test]
fn two_losses_exhaust_budget() {
    let temp = Temp::new();
    let db = temp.open();
    let h = stage(&db);
    rpc(&db,Op::Submit("lost".into(),h,Default::default())).unwrap();
    let job = db.claim(&pins()).unwrap().unwrap();
    assert_eq!(job.key,"lost");
    assert_eq!(job.inputs[0], PROJECT);
    drop(db);
    let db = temp.open();
    db.claim(&pins()).unwrap().unwrap();
    drop(db);
    let db = temp.open();
    assert_eq!(rpc(&db,Op::Lookup("lost".into())).unwrap().0["code"],"owner_lost");
    assert!(db.claim(&pins()).unwrap().is_none());
}

#[test]
fn concurrent_admission_and_abrupt_exit() {
    // One process owns the journal. Submitters race for its writer queue.
    if let Ok(spool) = std::env::var("HIRAM_ORCA_TEST_CRASH_SPOOL") {
        let db = Journal::open(std::path::Path::new(&spool), 1).unwrap();
        let h = stage(&db);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut clients = Vec::new();
        for _ in 0..100 {
            let tx = tx.clone();
            let h = h.clone();
            clients.push(std::thread::spawn(move || {
                let (reply, result) = std::sync::mpsc::sync_channel::<String>(1);
                tx.send((Op::Submit("burst".into(),h,Default::default()),reply)).unwrap();
                result.recv().unwrap()
            }));
        }
        drop(tx);
        for (op, reply) in rx {
            let snapshot = rpc(&db,op).unwrap().0;
            reply.send(snapshot["jobId"].as_str().unwrap().to_owned()).unwrap();
        }
        let ids: std::collections::HashSet<_> = clients.into_iter().map(|c| c.join().unwrap()).collect();
        assert_eq!(ids.len(), 1);
        db.claim(&pins()).unwrap().unwrap();
        // Skip all connection and lock destructors after the claim commit.
        std::process::exit(42);
    }
    let dir = Temp::new();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","concurrent_admission_and_abrupt_exit"])
        .env("HIRAM_ORCA_TEST_CRASH_SPOOL", &dir.0)
        .status().unwrap();
    assert_eq!(result.code(), Some(42));
    let db = dir.open();
    let current = rpc(&db,Op::Lookup("burst".into())).unwrap().0;
    assert_eq!(current["execution"],1);
    assert_eq!(current["state"],"queued");
    assert_eq!(current["revision"],3);
    let retry = db.claim(&pins()).unwrap().unwrap();
    db.finish("burst",&retry.token,Err("engine_failed")).unwrap();
    let terminal = rpc(&db,Op::Lookup("burst".into())).unwrap().0;
    assert_eq!(terminal["state"],"failed");
    assert_eq!(terminal["execution"],2);
    assert_eq!(terminal["jobId"],current["jobId"]);
    assert!(db.claim(&pins()).unwrap().is_none());
}

#[test]
fn artifact_commit_membership_and_ack() {
    // Exercise SQLite byte storage directly. These buffers never enter the engine.
    let dir = Temp::new();
    let db = dir.open();
    let h = stage(&db);
    rpc(&db,Op::Submit("archive".into(),h.clone(),Default::default())).unwrap();
    let claim = db.claim(&pins()).unwrap().unwrap();
    let bytes = vec![0, 1, 2, 0, 0xff];
    db.finish("archive", &claim.token, Ok(Outputs {
        package: bytes.clone(), report: b"{}".to_vec(),
    })).unwrap();
    drop(db);
    let db = dir.open();
    let status = rpc(&db,Op::Cancel("archive".into(),h)).unwrap().0;
    assert_eq!(status["state"],"succeeded");
    let hash = status["receiptSha256"].as_str().unwrap();
    let get = |key: &str, role: &str| Op::Get(key.into(),hash.into(),role.into());
    assert_eq!(rpc(&db,get("missing","report")).unwrap_err(),"unknown_key");
    assert_eq!(rpc(&db,get("archive","sliced_package")).unwrap().1,bytes);
    assert_eq!(rpc(&db,get("archive","report")).unwrap().1,b"{}");
    let receipt = rpc(&db,get("archive","receipt")).unwrap().1;
    assert_eq!(sha256(&receipt),hash);
    rpc(&db,Op::Ack("archive".into(),hash.into())).unwrap();
    assert_eq!(rpc(&db,get("archive","receipt")).unwrap().1,receipt);
}

fn migrate(old: &std::path::Path, new: &std::path::Path, mode: &str, expected: bool) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hiram-orca"))
        .env_clear().env("HIRAM_HOME", new)
        .args(["migrate", "--from"]).arg(old).arg(mode).output().unwrap();
    assert_eq!(output.status.success(), expected, "{mode}: {} {}", String::from_utf8_lossy(&output.stdout),
               String::from_utf8_lossy(&output.stderr));
}

fn start_blocked(root: &std::path::Path) {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_hiram-orca"))
        .env_clear().env("HIRAM_HOME", root).args(["serve","--stdio"]).output().unwrap();
    assert!(!status.status.success());
    assert!(status.stdout.is_empty());
}

#[test]
fn migration_preserves_v1_evidence_and_fences_both_directions() {
    use std::fs;
    let temp = Temp::new();
    let old = temp.0.join(".orcaworker");
    let new = temp.0.join(".hiram");
    let state = new.join(".orca-migration");
    let target = new.join("orca");
    let data = old.join("data");
    private_dir(&old).unwrap();
    private_dir(&old.join("bin")).unwrap();
    fs::write(old.join("bin/orca-worker"), b"original").unwrap();
    let db = Journal::open(&data, 1).unwrap();
    let hash = stage(&db);
    let submit = || Op::Submit("legacy".into(),hash.clone(), Labels::default());
    rpc(&db,submit()).unwrap();
    let claim = db.claim(&pins()).unwrap().unwrap();
    migrate(&old,&new,"--dry-run",false); // live writer
    db.finish("legacy",&claim.token, Ok(Outputs {
        package: b"package".to_vec(),report:b"{}".to_vec(),
    })).unwrap();
    let job = rpc(&db,submit()).unwrap().0;
    let h = job["receiptSha256"].as_str().unwrap();
    let get = |role: &str| Op::Get("legacy".into(),h.into(),role.into());
    let receipt = rpc(&db,get("receipt")).unwrap().1;
    drop(db);
    // Strip the two additions to the imported v1 schema and on-disk layout.
    hiram_runtime::sqlite::Db::open(&data.join("journal.sqlite3").canonicalize().unwrap()).unwrap()
        .run("DROP TABLE job_inputs", &[]).unwrap();
    fs::remove_file(data.join("authority")).unwrap();
    let original = fs::read(data.join("journal.sqlite3")).unwrap();
    migrate(&old,&new,"--dry-run",true);
    assert!(!new.exists());
    start_blocked(&new);
    assert!(!target.join("data/journal.sqlite3").exists());
    migrate(&old,&new,"--apply",true);
    assert!(old.is_file());
    assert!(!target.join("bin/orca-worker").exists());
    assert_eq!(fs::read(state.join("backup/bin/orca-worker")).unwrap(),b"original");
    assert_eq!(fs::read(state.join("backup/data/journal.sqlite3")).unwrap(),original);

    // Simulate interruption after retiring the old path but before publication.
    fs::remove_file(state.join("ready")).unwrap();
    fs::rename(&target, state.join("abandoned")).unwrap();
    start_blocked(&new);
    migrate(&old,&new,"--apply",true);
    // Resume after publication and repeat a completed migration.
    fs::remove_file(state.join("ready")).unwrap();
    migrate(&old,&new,"--apply",true);
    migrate(&old,&new,"--apply",true);
    assert!(new.join("bin/hiram-orca").is_file());
    let db = Journal::open(&target.join("data"), 1).unwrap();
    assert_eq!(rpc(&db,Op::Lookup("legacy".into())).unwrap().0,job);
    assert_eq!(rpc(&db,get("receipt")).unwrap().1,receipt);
    assert_eq!(rpc(&db,get("sliced_package")).unwrap().1,b"package");
    assert!(db.claim(&pins()).unwrap().is_none());
    migrate(&old,&new,"--rollback",false); // new writer
    drop(db);
    migrate(&old,&new,"--rollback",true);
    assert_eq!(fs::read(data.join("journal.sqlite3")).unwrap(),original);
    start_blocked(&new);
    migrate(&old,&new,"--apply",true);
    let db = Journal::open(&target.join("data"), 1).unwrap();
    let ack = || Op::Ack("legacy".into(),h.into());
    let first = rpc(&db,ack()).unwrap().0;
    drop(db);
    let db = Journal::open(&target.join("data"), 1).unwrap();
    assert_eq!(rpc(&db,ack()).unwrap().0,first);
    drop(db);
    migrate(&old,&new,"--rollback",false); // a new disposition cannot disappear
    assert!(old.is_file());
}

#[test]
fn migration_rejects_pending_jobs_and_changed_or_occupied_homes() {
    use std::fs;
    let temp = Temp::new();
    let old = temp.0.join("legacy");
    let new = temp.0.join("new");
    private_dir(&old).unwrap();
    let db = Journal::open(&old.join("data"), 1).unwrap();
    let hash = stage(&db);
    rpc(&db,Op::Submit("queued".into(),hash.clone(),Labels::default())).unwrap();
    drop(db);
    migrate(&old,&new,"--apply",false);
    let db = Journal::open(&old.join("data"), 1).unwrap();
    rpc(&db,Op::Cancel("queued".into(),hash)).unwrap();
    drop(db);
    migrate(&old,&new,"--apply",true);
    fs::write(new.join(".orca-migration/backup/unrelated"),b"drift").unwrap();
    migrate(&old,&new,"--apply",false);
    migrate(&old,&new,"--rollback",false);
    fs::rename(new.join("orca/data/journal.sqlite3"),new.join("detached")).unwrap();
    start_blocked(&new);
    assert!(!new.join("orca/data/journal.sqlite3").exists());
    let other = temp.0.join("occupied");
    private_dir(&other.join("orca")).unwrap();
    migrate(&new.join(".orca-migration/backup"),&other,"--apply",false);
}

#[test]
fn lost_journal_or_identity_does_not_create_a_new_authority() {
    let dir = Temp::new();
    let original = dir.open().authority;
    let path = dir.0.join("journal.sqlite3");
    std::fs::rename(&path,dir.0.join("moved")).unwrap();
    assert!(matches!(Journal::open(&dir.0,1),Err("journal_missing")));
    assert!(!path.exists());
    std::fs::rename(dir.0.join("moved"),&path).unwrap();
    hiram_runtime::sqlite::Db::open(&path.canonicalize().unwrap()).unwrap().run("DELETE FROM identity", &[]).unwrap();
    assert!(Journal::open(&dir.0,1).is_err());
    assert_eq!(std::fs::read_to_string(dir.0.join("authority")).unwrap(), original);
}

#[test]
fn cleanup_keeps_live_inputs_across_v1_upgrade_and_expires_only_acknowledged_outputs() {
    use hiram_runtime::sqlite::Db;
    let dir = Temp::new();
    let db = dir.open();
    let authority = db.authority.clone();
    let hash = stage(&db);
    rpc(&db, Op::Submit("keep".into(), hash.clone(), Default::default())).unwrap();
    drop(db);
    let path = dir.0.canonicalize().unwrap().join("journal.sqlite3");
    // Recreate a pre-index v1 journal with inputs old enough for cleanup.
    {
        let sql = Db::open(&path).unwrap();
        sql.run("DROP INDEX pending_jobs", &[]).unwrap();
        sql.run("UPDATE uploads SET staged=0", &[]).unwrap();
        sql.run("INSERT INTO uploads(kind,hash,data,staged) VALUES('manifest','orphan',x'00',0)", &[]).unwrap();
    }
    let db = dir.open();
    assert_eq!(db.authority, authority);
    db.collect().unwrap();
    let claim = db.claim(&pins()).unwrap().unwrap();
    assert_eq!(claim.inputs[0], PROJECT);
    db.collect().unwrap();
    db.finish("keep", &claim.token, Ok(Outputs { package: vec![1], report: b"{}".to_vec() })).unwrap();
    db.collect().unwrap();
    let status = rpc(&db, Op::Lookup("keep".into())).unwrap().0;
    let receipt = status["receiptSha256"].as_str().unwrap();
    let get = |role: &str| Op::Get("keep".into(), receipt.into(), role.into());
    assert_eq!(rpc(&db, get("report")).unwrap().1, b"{}");
    let bytes = rpc(&db, get("receipt")).unwrap().1;
    rpc(&db, Op::Ack("keep".into(), receipt.into())).unwrap();
    drop(db);
    {
        let sql = Db::open(&path).unwrap();
        sql.one("SELECT 1 FROM sqlite_schema WHERE name='pending_jobs'", &[]).unwrap();
        assert!(sql.run("SELECT 1 FROM uploads", &[]).unwrap().is_empty());
        sql.run("UPDATE jobs SET expires=0 WHERE key='keep'", &[]).unwrap();
    }
    let db = dir.open();
    db.collect().unwrap();
    assert_eq!(rpc(&db, get("report")).unwrap_err(), "artifact_expired");
    assert_eq!(rpc(&db, get("receipt")).unwrap().1, bytes);
    assert_eq!(rpc(&db, Op::Submit("keep".into(), hash, Default::default())).unwrap().0["execution"], 1);
}
