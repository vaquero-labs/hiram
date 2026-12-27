use super::*;

fn upload(kind: &str, data: &[u8]) -> Op {
    let put = Put { kind: kind.into(), bytes: data.len(), sha256: sha256(data) };
    Op::Put(put, data.to_vec())
}

fn temp() -> Scratch {
    Scratch::new(&env::temp_dir()).unwrap()
}

fn sample_analysis_outputs() -> Files {
    vec![
        ("metrics", br#"{"ok":1}"#.to_vec()),
        ("features", br#"{"ok":2}"#.to_vec()),
        ("glb", b"glb".to_vec()),
        ("face_map", br#"{"ok":3}"#.to_vec()),
    ]
}

#[test]
fn approved_step_bytes_and_capability_limits() {
    let dir = temp();
    let db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
    assert_eq!(FIXTURES.lines().count(), 4);
    for line in FIXTURES.lines() {
        let (hash, file) = line.split_once("  ").unwrap();
        let bytes =
            fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/fixtures").join(file)).unwrap();
        assert_eq!(sha256(&bytes), hash);
        db.handle(upload("step", &bytes), None, &Value::Null).unwrap();
    }
    for kind in ["step", "drawing", "project"] {
        assert_eq!(
            db.handle(upload(kind, b"unapproved"), None, &Value::Null).err(),
            Some("unapproved_input")
        );
    }
    for vector in [
        include_bytes!("../spec/v1/cam/manifest.json").as_slice(),
        include_bytes!("../spec/v1/analyze/manifest.json").as_slice(),
    ] {
        assert_eq!(Analysis::parse(vector).err(), Some("unsupported_capability"));
    }
}

#[test]
fn reserve_before_execution_and_recover_with_matching_pins() {
    let dir = temp();
    let mut db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
    let authority = db.authority.clone();
    let pins = AnalysisPins { worker_sha256: "1".repeat(64), brep_pack_sha256: "2".repeat(64) };
    let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let raw = serde_json::to_vec(&json!({"kind":"analyze.v1", "pins":pins,
        "step":{"bytes": step.len(), "sha256":sha256(step)}}))
    .unwrap();
    for op in [upload("step", step), upload("manifest", &raw)] {
        db.handle(op, None, &Value::Null).unwrap();
    }
    let submit = |key: &str| Op::Submit(key.into(), sha256(&raw), Labels::default());
    let drift = AnalysisPins { brep_pack_sha256: "3".repeat(64), ..pins.clone() };
    assert_eq!(db.handle(submit("a"), Some(&drift), &Value::Null).err(), Some("pin_mismatch"));
    db.handle(submit("a"), Some(&pins), &Value::Null).unwrap();
    let stale = db.claim(&pins).unwrap().unwrap();
    for k in ["b", "c"] {
        db.handle(submit(k), Some(&pins), &Value::Null).unwrap();
    }
    assert_eq!(db.handle(submit("d"), Some(&pins), &Value::Null).err(), Some("busy"));
    db.adapter.quota.evidence_budget = EVIDENCE - 1;
    assert_eq!(db.handle(submit("d"), Some(&pins), &Value::Null).err(), Some("storage_pressure"));
    db.adapter.quota.evidence_budget = EVIDENCE;
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());

    drop(db);
    let db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
    assert_eq!(authority, db.authority);
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
    assert_eq!(db.claim(&drift).err(), Some("pin_mismatch"));
    let current = db.claim(&pins).unwrap().unwrap();
    assert_eq!(current.key, "a");
    assert_eq!(current.inputs[0], step);
    assert_eq!(db.finish("a", &stale.token, Err("failure")), Err("stale_execution"));
    db.handle(Op::Cancel("a".into(), sha256(&raw)), None, &Value::Null).unwrap();
    db.finish("a", &current.token, Err("failure")).unwrap();
    let job = db.handle(Op::Lookup("a".into()), None, &Value::Null).unwrap().0;
    assert_eq!(job["state"], "cancelled");
    assert_eq!(job["execution"], 2);
    assert_eq!(db.handle(submit("d"), Some(&pins), &Value::Null).err(), Some("busy"));
    db.handle(Op::Cancel("b".into(), sha256(&raw)), None, &Value::Null).unwrap();
    db.handle(submit("d"), Some(&pins), &Value::Null).unwrap();
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
}

#[test]
fn history_6144_terminal_keys_admits_fresh_job_and_preserves_accounting() {
    let dir = temp();
    let pins = AnalysisPins { worker_sha256: "1".repeat(64), brep_pack_sha256: "2".repeat(64) };
    let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let raw = serde_json::to_vec(&json!({
        "kind": "analyze.v1",
        "pins": pins,
        "step": {"bytes": step.len(), "sha256": sha256(step)}
    }))
    .unwrap();
    let mh = sha256(&raw);
    let unused_mh = sha256(b"unused");

    let (probe_receipt, probe_snapshot) = {
        let db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
        for i in 0..6143 {
            let job = db
                .handle(Op::Cancel(format!("unused{i}"), unused_mh.clone()), None, &Value::Null)
                .unwrap()
                .0;
            assert_eq!(job["state"], "cancelled");
            assert_eq!(job["execution"], 0);
        }
        db.handle(upload("step", step), None, &Value::Null).unwrap();
        db.handle(upload("manifest", &raw), None, &Value::Null).unwrap();
        db.handle(Op::Submit("probe".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null)
            .unwrap();
        let claim = db.claim(&pins).unwrap().unwrap();
        db.finish("probe", &claim.token, Ok(sample_analysis_outputs())).unwrap();
        let done = db.handle(Op::Lookup("probe".into()), None, &Value::Null).unwrap().0;
        let rhash = done["receiptSha256"].as_str().unwrap().to_owned();
        let ack = db.handle(Op::Ack("probe".into(), rhash.clone()), None, &Value::Null).unwrap().0;
        assert_eq!(ack["availability"], "acknowledged");
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
        (rhash, ack)
    };

    {
        let canonical = dir.path().canonicalize().unwrap();
        let raw_db = Db::open(&canonical.join("journal.sqlite3")).unwrap();
        raw_db.run("UPDATE jobs SET expires = unixepoch() - 1 WHERE key = 'probe'", &[]).unwrap();
    }

    let db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
    db.collect().unwrap();
    let lookup = db.handle(Op::Lookup("probe".into()), None, &Value::Null).unwrap().0;
    assert_eq!(lookup["availability"], "expired");
    assert_eq!(lookup["receiptSha256"], probe_snapshot["receiptSha256"]);
    let receipt_bytes = db
        .handle(Op::Get("probe".into(), probe_receipt.clone(), "receipt".into()), None, &Value::Null)
        .unwrap()
        .1;
    assert_eq!(sha256(&receipt_bytes), probe_receipt);
    assert_eq!(
        db.handle(Op::Get("probe".into(), probe_receipt, "metrics".into()), None, &Value::Null).err(),
        Some("artifact_expired")
    );
    let acc = db.accounting().unwrap();
    assert_eq!(acc.retained_bytes, 0);
    assert_eq!(acc.unfinished_jobs, 0);
    assert_eq!(acc, db.recount().unwrap());

    db.handle(upload("step", step), None, &Value::Null).unwrap();
    db.handle(upload("manifest", &raw), None, &Value::Null).unwrap();
    let fresh = db
        .handle(Op::Submit("fresh-after-6144".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null)
        .unwrap()
        .0;
    assert_eq!(fresh["state"], "queued");
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());

    let drift = AnalysisPins { brep_pack_sha256: "f".repeat(64), ..pins.clone() };
    assert_eq!(
        db.handle(Op::Submit("rolled-back".into(), mh, Labels::default()), Some(&drift), &Value::Null).err(),
        Some("pin_mismatch")
    );
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
}

#[test]
fn quota_distinguishes_disk_pressure_from_history_exhaustion() {
    let dir = temp();
    let mut db = Journal::<Analysis>::open(dir.path(), QUEUE).unwrap();
    let pins = AnalysisPins { worker_sha256: "1".repeat(64), brep_pack_sha256: "2".repeat(64) };
    let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let raw = serde_json::to_vec(&json!({
        "kind": "analyze.v1",
        "pins": pins,
        "step": {"bytes": step.len(), "sha256": sha256(step)}
    }))
    .unwrap();
    let mh = sha256(&raw);
    db.handle(upload("step", step), None, &Value::Null).unwrap();
    db.handle(upload("manifest", &raw), None, &Value::Null).unwrap();
    db.handle(Op::Submit("active".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null).unwrap();
    let claim = db.claim(&pins).unwrap().unwrap();

    db.adapter.quota.min_free_disk = u64::MAX - (ANALYZE.output as u64);
    assert_eq!(
        db.handle(Op::Submit("disk-blocked".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null)
            .err(),
        Some("storage_pressure")
    );
    db.adapter.quota.min_free_disk = MIN_FREE_DISK;

    db.adapter.quota.history_budget = db.accounting().unwrap().history_bytes + MAX_HEADER;
    let err = db
        .handle(Op::Submit("hist-blocked".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null)
        .unwrap_err();
    assert_eq!(err, "history_exhausted");
    let reply = response("r1", Err(err)).0;
    assert_eq!(reply["error"]["retryable"], false);

    db.finish("active", &claim.token, Ok(sample_analysis_outputs())).unwrap();
    let done = db.handle(Op::Lookup("active".into()), None, &Value::Null).unwrap().0;
    let rhash = done["receiptSha256"].as_str().unwrap();
    db.handle(Op::Ack("active".into(), rhash.into()), None, &Value::Null).unwrap();
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
}

#[test]
fn reject_truncated_or_inconsistent_glb() {
    for bytes in [b"".as_slice(), b"glTF\x02\0\0\0\x14\0\0\0\xff\xff\xff\xffJSON", b"glTF\x02"] {
        assert_eq!(mesh_triangles(bytes), Err("invalid_output"));
    }
}
