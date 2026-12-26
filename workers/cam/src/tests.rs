use super::*;

fn upload(kind: &str, data: &[u8]) -> Op {
    let put = Put { kind: kind.into(), bytes: data.len(), sha256: sha256(data) };
    Op::Put(put, data.to_vec())
}

fn temp() -> Scratch {
    let path = env::temp_dir().join(platform::random_id().unwrap());
    private_dir(&path).unwrap();
    Scratch(path)
}

#[test]
fn approved_step_bytes_and_capability_limits() {
    let dir = temp();
    let db = Journal::<Analysis>::open(&dir.0, QUEUE).unwrap();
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
    let db = Journal::<Analysis>::open(&dir.0, QUEUE).unwrap();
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
    assert_eq!(db.handle(submit("d"), Some(&pins), &Value::Null).err(), Some("storage_pressure"));
    drop(db);
    let db = Journal::<Analysis>::open(&dir.0, QUEUE).unwrap();
    assert_eq!(authority, db.authority);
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
}

#[test]
fn reject_truncated_or_inconsistent_glb() {
    for bytes in [b"".as_slice(), b"glTF\x02\0\0\0\x14\0\0\0\xff\xff\xff\xffJSON", b"glTF\x02"] {
        assert_eq!(mesh_triangles(bytes), Err("invalid_output"));
    }
}
