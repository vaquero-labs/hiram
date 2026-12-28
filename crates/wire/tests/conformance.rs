//! Pure `hiram-wire` conformance suite against ALL frozen v1 vectors and all 100 edit cases.
use hiram_wire::{
    CATALOG, CamManifest, Op, SLICE, SliceManifest, VERIFY, VerifyContext, VerifyCoverage,
    VerifyFindings, VerifyMotion, base64_decode, base64_encode, sha256_hex,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::{fs, path::Path};

fn read(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).unwrap()
}

fn valid_v1(path: &str, data: &[u8]) -> bool {
    let (dir, file) = path.rsplit_once('/').unwrap();
    let is_slice = dir.contains("/orca/");
    let raw = read(&format!("{dir}/manifest.json"));
    let manifest = if file == "manifest.json" { data } else { &raw };
    let wire = if is_slice {
        if SliceManifest::parse(manifest).is_err() {
            return false;
        }
        SLICE
    } else {
        let Ok(m) = CamManifest::parse(manifest) else {
            return false;
        };
        m.wire()
    };
    match file {
        "manifest.json" => true,
        "submit.json" => {
            let bytes = [&(data.len() as u32).to_be_bytes()[..], data].concat();
            matches!(
                wire.read_request(&mut bytes.as_slice(), "shop-01", &mut String::new()),
                Ok(Op::Submit(_, h, _)) if h == sha256_hex(manifest)
            )
        }
        "receipt.json" => {
            let reply: Value = serde_json::from_slice(&read(&format!("{dir}/succeeded.json"))).unwrap();
            let job = &reply["body"];
            assert_eq!(job["manifestSha256"], sha256_hex(manifest));
            if is_slice {
                SliceManifest::parse(manifest).unwrap().verify(data, job).is_ok()
            } else {
                CamManifest::parse(manifest).unwrap().verify(data, job).is_ok()
            }
        }
        _ => panic!("unexpected case file: {file}"),
    }
}

fn valid_verify(path: &str, data: &[u8]) -> bool {
    let dir = "workers/cam/spec/v1/verify";
    let (_, file) = path.rsplit_once('/').unwrap();
    let raw_manifest = read(&format!("{dir}/manifest.json"));
    let manifest_bytes = if file == "manifest.json" || file == "manifest_with_reference.json" {
        data
    } else {
        &raw_manifest
    };
    let Ok(m) = CamManifest::parse(manifest_bytes) else {
        return false;
    };
    let CamManifest::Verify { pins, program, context, reference } = &m else {
        return false;
    };
    match file {
        "manifest.json" | "manifest_with_reference.json" => true,
        "submit.json" => {
            let bytes = [&(data.len() as u32).to_be_bytes()[..], data].concat();
            matches!(
                VERIFY.read_request(&mut bytes.as_slice(), "shop-01", &mut String::new()),
                Ok(Op::Submit(_, h, _)) if h == sha256_hex(manifest_bytes)
            )
        }
        "receipt.json" => {
            let reply: Value = serde_json::from_slice(&read(&format!("{dir}/succeeded.json"))).unwrap();
            m.verify(data, &reply["body"]).is_ok()
        }
        "failed_receipt.json" => {
            let reply: Value = serde_json::from_slice(&read(&format!("{dir}/failed.json"))).unwrap();
            m.verify_terminal(data, &reply["body"]).is_ok()
        }
        "cancelled_pre_receipt.json" => {
            let reply: Value =
                serde_json::from_slice(&read(&format!("{dir}/cancelled_pre.json"))).unwrap();
            m.verify_terminal(data, &reply["body"]).is_ok()
        }
        "context.json" => VerifyContext::parse(data).is_ok(),
        "findings_pass.json" | "findings_fail.json" | "findings_unknown.json" => {
            let ctx = VerifyContext::parse(&read(&format!("{dir}/context.json"))).unwrap();
            VerifyFindings::parse_and_check(
                data,
                &program.sha256,
                &context.sha256,
                reference.as_ref().map(|r| r.sha256.as_str()),
                &ctx,
                pins,
            )
            .is_ok()
        }
        "coverage.json" => {
            let ctx = VerifyContext::parse(&read(&format!("{dir}/context.json"))).unwrap();
            VerifyCoverage::parse_and_check(data, &program.sha256, &context.sha256, &ctx, pins)
                .is_ok()
        }
        "motion.json" => {
            VerifyMotion::parse_and_check(data, &program.sha256, &context.sha256, pins).is_ok()
        }
        _ => panic!("unexpected verify case file: {file}"),
    }
}

#[test]
fn pure_sha256_matches_nist_and_all_frozen_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for line in include_str!("../../../spec/v1/SHA256SUMS").lines() {
        let (digest, path) = line.split_once("  ").unwrap();
        let data = read(path);
        assert_eq!(sha256_hex(&data), digest, "{path}");
        if ["manifest.json", "submit.json", "receipt.json"].iter().any(|s| path.ends_with(s)) {
            assert!(valid_v1(path, &data), "{path}");
        }
    }
}

#[test]
fn wire_matches_all_100_frozen_edit_cases() {
    let cases_v1: Vec<Value> = serde_json::from_slice(&read("spec/v1/cases.json")).unwrap();
    let cases_verify: Vec<Value> =
        serde_json::from_slice(&read("workers/cam/spec/v1/verify/cases.json")).unwrap();
    assert_eq!(cases_v1.len() + cases_verify.len(), 100);

    for case in cases_v1 {
        let path = case["path"].as_str().unwrap();
        let original = String::from_utf8(read(path)).unwrap();
        let edit = original.replacen(case["old"].as_str().unwrap(), case["new"].as_str().unwrap(), 1);
        assert_ne!(original, edit, "{}", case["name"]);
        assert_eq!(valid_v1(path, edit.as_bytes()), case["valid"], "{}", case["name"]);
    }

    for line in include_str!("../../../workers/cam/spec/v1/verify/SHA256SUMS").lines() {
        let (digest, path) = line.split_once("  ").unwrap();
        let data = read(path);
        assert_eq!(sha256_hex(&data), digest, "{path}");
        let file = path.rsplit_once('/').unwrap().1;
        if matches!(
            file,
            "manifest.json"
                | "manifest_with_reference.json"
                | "submit.json"
                | "receipt.json"
                | "failed_receipt.json"
                | "cancelled_pre_receipt.json"
                | "context.json"
                | "findings_pass.json"
                | "findings_fail.json"
                | "findings_unknown.json"
                | "coverage.json"
                | "motion.json"
        ) {
            assert!(valid_verify(path, &data), "{path}");
        }
    }

    for case in cases_verify {
        let path = case["path"].as_str().unwrap();
        let original = String::from_utf8(read(path)).unwrap();
        let edit = original.replacen(case["old"].as_str().unwrap(), case["new"].as_str().unwrap(), 1);
        assert_ne!(original, edit, "{}", case["name"]);
        assert_eq!(valid_verify(path, edit.as_bytes()), case["valid"], "{}", case["name"]);
    }
}

#[test]
fn catalog_operation_ids_and_routes_are_unique() {
    let mut ids = BTreeSet::new();
    let mut routes = BTreeSet::new();
    for op in CATALOG {
        assert!(ids.insert(op.id), "duplicate op id: {}", op.id);
        assert!(routes.insert((op.method, op.path)), "duplicate route: {} {}", op.method, op.path);
    }
    assert!(ids.contains("file.analyze"));
    assert!(ids.contains("file.volume"));
    assert!(ids.contains("file.surface_area"));
    assert!(ids.contains("file.convert"));
    assert!(ids.contains("cam.verify"));
    assert!(ids.contains("fdm.slice"));
    assert!(ids.contains("operations.events"));
}

#[test]
fn base64_roundtrip_and_strict_rejections() {
    for sample in [b"a".as_slice(), b"ab", b"abc", b"hello world\x00\xff"] {
        let encoded = base64_encode(sample);
        assert_eq!(base64_decode(&encoded, 1024).unwrap(), sample);
    }
    assert_eq!(base64_decode("", 1024), Err("bad_base64"));
    assert_eq!(base64_decode("abc", 1024), Err("bad_base64"));
    assert_eq!(base64_decode("!!!!", 1024), Err("bad_base64"));
    // Non-canonical padding bit set ('AB==' has low 4 bits of 'B' non-zero)
    assert_eq!(base64_decode("AB==", 1024), Err("bad_base64"));
    // Size ceiling enforcement before allocation
    assert_eq!(base64_decode(&base64_encode(&[0u8; 16]), 15), Err("size_overflow"));
}

#[test]
fn slice_manifest_verify_terminal_enforces_failed_and_cancelled_contracts() {
    let manifest_bytes = read("workers/orca/spec/v1/manifest.json");
    let manifest = SliceManifest::parse(&manifest_bytes).unwrap();
    let msha = sha256_hex(&manifest_bytes);

    // Valid failed receipt: zero artifacts, execution >= 1, matching pins.
    let failed_job = serde_json::json!({
        "authority": "shop-01",
        "key": "slice-fail",
        "jobId": "j-fail",
        "manifestSha256": msha,
        "state": "failed",
        "execution": 1,
        "code": "engine_failed",
        "revision": 3
    });
    let failed_receipt = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "authority": "shop-01",
        "key": "slice-fail",
        "jobId": "j-fail",
        "manifestSha256": msha,
        "state": "failed",
        "execution": 1,
        "code": "engine_failed",
        "workerSha256": manifest.worker_sha256,
        "packSha256": manifest.pack_sha256,
        "profilesSha256": manifest.profiles_sha256,
        "finishedAt": "2026-12-27T12:00:00Z",
        "artifacts": []
    }))
    .unwrap();
    assert!(manifest.verify_terminal(&failed_receipt, &failed_job).is_ok());

    // Failed receipt claiming artifacts must be rejected.
    let failed_with_artifact = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "authority": "shop-01",
        "key": "slice-fail",
        "jobId": "j-fail",
        "manifestSha256": msha,
        "state": "failed",
        "execution": 1,
        "code": "engine_failed",
        "workerSha256": manifest.worker_sha256,
        "packSha256": manifest.pack_sha256,
        "profilesSha256": manifest.profiles_sha256,
        "finishedAt": "2026-12-27T12:00:00Z",
        "artifacts": [{"role": "report", "sha256": "a".repeat(64), "bytes": 10}]
    }))
    .unwrap();
    assert!(manifest.verify_terminal(&failed_with_artifact, &failed_job).is_err());

    // Valid pre-admission cancelled receipt (execution=0, revision=1, null pins, empty artifacts).
    let cancelled_job = serde_json::json!({
        "authority": "shop-01",
        "key": "slice-cancel",
        "jobId": "j-cancel",
        "manifestSha256": msha,
        "state": "cancelled",
        "execution": 0,
        "code": "cancelled",
        "revision": 1
    });
    let cancelled_receipt = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "authority": "shop-01",
        "key": "slice-cancel",
        "jobId": "j-cancel",
        "manifestSha256": msha,
        "state": "cancelled",
        "execution": 0,
        "code": "cancelled",
        "workerSha256": serde_json::Value::Null,
        "packSha256": serde_json::Value::Null,
        "profilesSha256": serde_json::Value::Null,
        "finishedAt": "2026-12-27T12:00:00Z",
        "artifacts": []
    }))
    .unwrap();
    assert!(manifest.verify_terminal(&cancelled_receipt, &cancelled_job).is_ok());

    // Pre-admission cancelled receipt with non-null pins must be rejected.
    let cancelled_bad_pins = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "authority": "shop-01",
        "key": "slice-cancel",
        "jobId": "j-cancel",
        "manifestSha256": msha,
        "state": "cancelled",
        "execution": 0,
        "code": "cancelled",
        "workerSha256": manifest.worker_sha256,
        "packSha256": manifest.pack_sha256,
        "profilesSha256": manifest.profiles_sha256,
        "finishedAt": "2026-12-27T12:00:00Z",
        "artifacts": []
    }))
    .unwrap();
    assert!(manifest.verify_terminal(&cancelled_bad_pins, &cancelled_job).is_err());
}
