use super::*;

// A fork briefly inherits every lock until exec. Keep tests that fork from
// racing the immediate lock reacquisition in the recovery test on Darwin.
static PROCESS_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn process_test() -> std::sync::MutexGuard<'static, ()> {
    // This lock only serializes forks. A failed test leaves no shared data to repair.
    PROCESS_TEST.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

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
        include_bytes!("../spec/v1/verify/manifest.json").as_slice(),
    ] {
        assert_eq!(Analysis::parse(vector).err(), Some("unsupported_capability"));
    }
}

#[test]
fn reserve_before_execution_and_recover_with_matching_pins() {
    let _guard = process_test();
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
    // With history accounting split from evidence, 4 * 128 MiB == 512 MiB fits the
    // evidence budget, so the queue ceiling (`busy`) gates the 4th job; lowering
    // evidence budget by 1 byte proves live reservations still enforce storage_pressure.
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

/// Regression test for `HISTORY` + `QUOTA`:
/// 6,143 pre-admission cancellations + 1 completed, acknowledged and expired job
/// (= 6,144 terminal keys) must leave zero artifacts, keep the old receipt readable,
/// maintain exact accounting against a full recount across reopen, and STILL admit
/// a fresh job because history accounting is separated from live evidence reservations.
#[test]
fn history_6144_terminal_keys_admits_fresh_job_and_preserves_accounting() {
    let _guard = process_test();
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
            let job =
                db.handle(Op::Cancel(format!("unused{i}"), unused_mh.clone()), None, &Value::Null).unwrap().0;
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

    // Force expiry of the single acknowledged job in the stopped test journal.
    {
        let canonical = dir.path().canonicalize().unwrap();
        let raw_db = Db::open(&canonical.join("journal.sqlite3")).unwrap();
        raw_db.run("UPDATE jobs SET expires = unixepoch() - 1 WHERE key = 'probe'", &[]).unwrap();
    }

    // Reopen, expire artifacts, verify zero retained artifacts, old receipt still intact,
    // and fresh admission succeeds past the legacy 6,144-key wall.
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

    // Re-stage inputs if expired and admit key #6,145!
    db.handle(upload("step", step), None, &Value::Null).unwrap();
    db.handle(upload("manifest", &raw), None, &Value::Null).unwrap();
    let fresh = db
        .handle(
            Op::Submit("fresh-after-6144".into(), mh.clone(), Labels::default()),
            Some(&pins),
            &Value::Null,
        )
        .unwrap()
        .0;
    assert_eq!(fresh["state"], "queued");
    assert_eq!(db.accounting().unwrap(), db.recount().unwrap());

    // Rollback on invalid submit (bad pins) preserves exact counters.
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

    // Free-disk guard triggers retryable storage_pressure.
    db.adapter.quota.min_free_disk = u64::MAX - (ANALYZE.output as u64);
    assert_eq!(
        db.handle(
            Op::Submit("disk-blocked".into(), mh.clone(), Labels::default()),
            Some(&pins),
            &Value::Null
        )
        .err(),
        Some("storage_pressure")
    );
    db.adapter.quota.min_free_disk = MIN_FREE_DISK;

    // History exhaustion triggers non-retryable history_exhausted while active job can still finish & ACK.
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
fn verify_profile_serves_pass_fail_and_unknown_over_stdio_and_unix_socket() {
    let _guard = process_test();
    let home = temp();
    // Directly exercise VerifyAdapter + VerifyEngine + service::serve on a Unix socket and stdio.
    let engine = VerifyEngine::load(&home.path().join("cam-verify"), false).unwrap();
    let good_nc = include_bytes!("../spec/v1/verify/program_pass.nc");
    let good_ctx = include_bytes!("../tests/fixtures/context.json");
    let bad_nc = std::str::from_utf8(good_nc).unwrap().replace("T1 M6", "T9 M6");

    let run_case = |db: &Journal<VerifyAdapter>, key: &str, prog: &[u8], ctx: &[u8]| -> VerifyFindings {
        let manifest = serde_json::to_vec(&json!({
            "kind": "verify.v1",
            "pins": engine.pins,
            "program": {"sha256": sha256(prog), "bytes": prog.len()},
            "context": {"sha256": sha256(ctx), "bytes": ctx.len()},
        }))
        .unwrap();
        let mh = sha256(&manifest);
        db.handle(upload("program", prog), None, &Value::Null).unwrap();
        db.handle(upload("context", ctx), None, &Value::Null).unwrap();
        db.handle(upload("manifest", &manifest), None, &Value::Null).unwrap();
        db.handle(Op::Submit(key.into(), mh, Labels::default()), Some(&engine.pins), &Value::Null).unwrap();
        let claim = db.claim(&engine.pins).unwrap().unwrap();
        let lock = db.lock.try_clone().unwrap();
        let result = engine.run(claim.inputs, claim.manifest, VERIFY_TIMEOUT, &AtomicBool::new(false), lock);
        db.finish(&claim.key, &claim.token, result).unwrap();
        let snap = db.handle(Op::Lookup(key.into()), None, &Value::Null).unwrap().0;
        assert_eq!(snap["state"], "succeeded");
        let rhash = snap["receiptSha256"].as_str().unwrap();
        let rbytes =
            db.handle(Op::Get(key.into(), rhash.into(), "receipt".into()), None, &Value::Null).unwrap().1;
        Manifest::parse(&manifest).unwrap().verify(&rbytes, &snap).unwrap();
        let fbytes =
            db.handle(Op::Get(key.into(), rhash.into(), "findings".into()), None, &Value::Null).unwrap().1;
        let cbytes =
            db.handle(Op::Get(key.into(), rhash.into(), "coverage".into()), None, &Value::Null).unwrap().1;
        let mbytes =
            db.handle(Op::Get(key.into(), rhash.into(), "motion".into()), None, &Value::Null).unwrap().1;
        let parsed_ctx = VerifyContext::parse(ctx).unwrap();
        VerifyCoverage::parse_and_check(&cbytes, &sha256(prog), &sha256(ctx), &parsed_ctx, &engine.pins)
            .unwrap();
        VerifyMotion::parse_and_check(&mbytes, &sha256(prog), &sha256(ctx), &engine.pins).unwrap();
        VerifyFindings::parse_and_check(&fbytes, &sha256(prog), &sha256(ctx), None, &parsed_ctx, &engine.pins)
            .unwrap()
    };

    // 1. Direct journal & engine checks: pass, blocking negative fail, and crash/failed receipt with 0 artifacts.
    let data = home.path().join("cam-verify/data");
    let db = Journal::<VerifyAdapter>::open(&data, QUEUE).unwrap();
    let f_pass = run_case(&db, "rev-a", good_nc, good_ctx);
    assert_eq!(f_pass.verdict, crate::VerifyVerdict::Pass);

    let f_fail = run_case(&db, "rev-b-bad-tool", bad_nc.as_bytes(), good_ctx);
    assert_eq!(f_fail.verdict, crate::VerifyVerdict::Fail);

    // Crash / engine error returns failed receipt with zero artifacts.
    let manifest = serde_json::to_vec(&json!({
        "kind": "verify.v1",
        "pins": engine.pins,
        "program": {"sha256": sha256(good_nc), "bytes": good_nc.len()},
        "context": {"sha256": sha256(good_ctx), "bytes": good_ctx.len()},
    }))
    .unwrap();
    db.handle(
        Op::Submit("crash-case".into(), sha256(&manifest), Labels::default()),
        Some(&engine.pins),
        &Value::Null,
    )
    .unwrap();
    let claim = db.claim(&engine.pins).unwrap().unwrap();
    db.finish(&claim.key, &claim.token, Err("engine_failed")).unwrap();
    let failed_snap = db.handle(Op::Lookup("crash-case".into()), None, &Value::Null).unwrap().0;
    assert_eq!(failed_snap["state"], "failed");
    let frh = failed_snap["receiptSha256"].as_str().unwrap();
    let frb =
        db.handle(Op::Get("crash-case".into(), frh.into(), "receipt".into()), None, &Value::Null).unwrap().1;
    let fr: Value = serde_json::from_slice(&frb).unwrap();
    assert_eq!(fr["artifacts"], json!([]));
    Manifest::parse(&manifest).unwrap().verify_terminal(&frb, &failed_snap).unwrap();
}

#[test]
fn reject_truncated_or_inconsistent_glb() {
    for bytes in [b"".as_slice(), b"glTF\x02\0\0\0\x14\0\0\0\xff\xff\xff\xffJSON", b"glTF\x02"] {
        assert_eq!(mesh_triangles(bytes), Err("invalid_output"));
    }
}

#[test]
fn child_entry() {
    if let Ok(mode) = env::var("TEST_MODE") {
        child(&mode, &env::var("TEST_PIN").unwrap()).unwrap();
    }
}

// Exercise the real native child in isolated scratch, including two located
// occurrences. Test-only solids must never enter the production allowlist.
#[test]
#[cfg(feature = "native-occt")]
fn native_analysis_matches_oracle_and_preserves_occurrences() {
    let _guard = process_test();
    let expected: Value = serde_json::from_str(include_str!("../tests/fixtures/oracle.json")).unwrap();
    let mut cases = expected
        .as_object()
        .unwrap()
        .keys()
        .map(|name| {
            (
                name.as_str(),
                fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/fixtures").join(name)).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    cases.push(("pair", include_bytes!("../tests/fixtures/pair.step").to_vec()));
    cases.push(("box", include_bytes!("../tests/fixtures/box.step").to_vec()));
    let worker = worker_hash().unwrap();
    for (name, bytes) in cases {
        let hash = sha256(&bytes);
        let analyze = || {
            let dir = temp();
            fs::write(dir.path().join("input.step"), &bytes).unwrap();
            let lock = File::open(dir.path()).unwrap();
            supervise(dir.path(), "__step", &worker, 60, &AtomicBool::new(false), lock).unwrap();
            verified(dir.path(), &hash).unwrap()
        };
        let files = analyze();
        let json_role = |role: &str| {
            serde_json::from_slice::<Value>(&files.iter().find(|(r, _)| *r == role).unwrap().1).unwrap()
        };
        let actual = json_role("metrics");
        let features = json_role("features");
        let mapping = json_role("face_map");
        if name == "pair" || name == "box" {
            let (vol, area, bounds, n) = if name == "box" {
                (144000., 22480., [0., 0., -20., 100., 80., -2.], 1)
            } else {
                (12000., 4400., [0., 0., 0., 50., 20., 30.], 2)
            };
            assert_eq!(actual["solidOccurrences"], n);
            assert_eq!(actual["faces"], 6 * n);
            assert_eq!(actual["triangles"], 12 * n);
            assert!((actual["volumeMm3"].as_f64().unwrap() - vol).abs() < 1e-5);
            assert!((actual["areaMm2"].as_f64().unwrap() - area).abs() < 1e-5);
            for (i, val) in bounds.iter().enumerate() {
                assert!((actual["boundsMm"][i].as_f64().unwrap() - val).abs() < 1e-5);
            }
        } else {
            let oracle = &expected[name];
            // OCCT may tessellate curved faces differently across targets. The
            // frozen mesh counts come from the Apple silicon release. Require
            // byte-identical roles from a second child of the same build everywhere.
            if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                assert_eq!(actual["triangles"], oracle["triangles"], "{name} triangles");
            }
            for ((role, first), (_, second)) in files.iter().zip(analyze()) {
                assert_eq!(sha256(first), sha256(&second), "{name} {role} changed on replay");
            }
            for k in ["solidOccurrences", "faces", "stepSha256", "units", "sourceUnit"] {
                assert_eq!(actual[k], oracle[k], "{name} {k}");
            }
            for k in ["volumeMm3", "areaMm2"] {
                assert!(
                    (actual[k].as_f64().unwrap() / oracle[k].as_f64().unwrap() - 1.).abs() < 1e-8,
                    "{name} {k}"
                );
            }
            for i in 0..6 {
                assert!(
                    (actual["boundsMm"][i].as_f64().unwrap() - oracle["boundsMm"][i].as_f64().unwrap()).abs()
                        < 1e-5
                );
            }
        }
        let surfaces = features["surfaces"].as_array().unwrap();
        for (i, face) in surfaces.iter().enumerate() {
            let neighbors = face["neighbors"].as_array().unwrap();
            if name == "pair" || name == "box" {
                assert_eq!(neighbors.len(), 4);
            }
            for n in neighbors {
                let j = n.as_u64().unwrap() as usize;
                assert_ne!(i, j);
                assert_eq!(mapping["faces"][i]["solid"], mapping["faces"][j]["solid"]);
                assert!(surfaces[j]["neighbors"].as_array().unwrap().contains(&json!(i)));
            }
        }
    }
}

#[test]
fn child_deadline_and_cancellation_leave_no_published_roles() {
    let _guard = process_test();
    for (cancel, code) in [(true, "cancelled"), (false, "deadline")] {
        let dir = temp();
        let lock = File::open(dir.path()).unwrap();
        assert_eq!(
            supervise(dir.path(), "__verify", &worker_hash().unwrap(), 0, &AtomicBool::new(cancel), lock),
            Err(code)
        );
        assert!(!dir.path().join("findings").exists());
    }
}

#[test]
fn reject_machine_and_tool_substitutions_before_verification() {
    let home = temp();
    let mut engine = VerifyEngine::load(home.path(), false).unwrap();
    let program = include_bytes!("../spec/v1/verify/program_pass.nc");
    let context = include_bytes!("../tests/fixtures/context.json");
    let run = |engine: &VerifyEngine| {
        let manifest = Manifest::Verify {
            pins: engine.pins.clone(),
            reference: None,
            program: crate::Blob { sha256: sha256(program), bytes: program.len() },
            context: crate::Blob { sha256: sha256(context), bytes: context.len() },
        };
        let lock = File::open(home.path()).unwrap();
        engine.run(
            vec![program.to_vec(), context.to_vec()],
            manifest,
            VERIFY_TIMEOUT,
            &AtomicBool::new(false),
            lock,
        )
    };
    engine.machine.max_feed_mm_min = Some(250.);
    assert_eq!(run(&engine).unwrap_err(), "pin_mismatch");
    engine.machine = serde_json::from_str(DEFAULT_MACHINE_PROFILE).unwrap();
    engine.tools.retain(|t| t.number != 1);
    assert_eq!(run(&engine).unwrap_err(), "pin_mismatch");
}
