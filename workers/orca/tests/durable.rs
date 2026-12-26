use orca_worker::{journal::*, protocol::*, sha256};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROJECT: &[u8] = orca_worker::orca::BASELINE;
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
    fn open(&self) -> Journal { Journal::open(&self.0, 1).unwrap() }
}
impl Drop for Temp {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}
fn pins() -> Pins {
    Pins { worker_sha256:"1".repeat(64), pack_sha256:"2".repeat(64), profiles_sha256:"3".repeat(64) }
}

fn rpc(db: &Journal, op: Op) -> orca_worker::Result<Reply> {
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
    let start = || Command::new(env!("CARGO_BIN_EXE_orca-worker"))
        .args(["serve", "--stdio"]).env("ORCA_WORKER_HOME",&temp.0)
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
    assert_eq!(job.project, PROJECT);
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
    if let Ok(spool) = std::env::var("ORCA_TEST_CRASH_SPOOL") {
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
        .env("ORCA_TEST_CRASH_SPOOL", &dir.0)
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
