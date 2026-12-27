//! Both language suites consume the same literal bytes and rejection edits.
use hiram_cam_contract as cam;
use hiram_orca::{
    protocol::{Manifest, SLICE},
    sha256,
};
use hiram_runtime::protocol::{Artifact, Op, Wire};
use serde_json::Value;
use std::{fs, path::Path};

fn read(path: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)).unwrap()
}

fn valid(path: &str, data: &[u8]) -> bool {
    let (dir, file) = path.rsplit_once('/').unwrap();
    let slice = dir.contains("/orca/");
    let raw = read(&format!("{dir}/manifest.json"));
    let manifest = if file == "manifest.json" { data } else { &raw };
    let wire: Wire = if slice {
        if Manifest::parse(manifest).is_err() {
            return false;
        }
        SLICE
    } else {
        let Ok(m) = cam::Manifest::parse(manifest) else {
            return false;
        };
        m.wire()
    };
    match file {
        "manifest.json" => true,
        "submit.json" => {
            let bytes = [&(data.len() as u32).to_be_bytes()[..], data].concat();
            matches!(wire.read_request(&mut bytes.as_slice(), "shop-01", &mut String::new()),
                Ok(Op::Submit(_, h, _)) if h == sha256(manifest))
        }
        "receipt.json" => {
            let reply: Value = serde_json::from_slice(&read(&format!("{dir}/succeeded.json"))).unwrap();
            let job = &reply["body"];
            assert_eq!(job["manifestSha256"], sha256(manifest));
            if !slice {
                return cam::Manifest::parse(manifest).unwrap().verify(data, job).is_ok();
            }
            let Ok(r) = serde_json::from_slice::<Value>(data) else {
                return false;
            };
            let m: Value = serde_json::from_slice(manifest).unwrap();
            ["key", "authority", "jobId", "manifestSha256", "code", "state", "execution"]
                .iter()
                .all(|k| r[k] == job[k])
                && ["workerSha256", "packSha256", "profilesSha256"].iter().all(|k| r[k] == m[k])
                && serde_json::from_value::<Vec<Artifact>>(r["artifacts"].clone())
                    .is_ok_and(|items| wire.artifacts(&items).is_ok())
        }
        _ => panic!("unexpected case file"),
    }
}

#[test]
fn frozen_vectors() {
    for line in include_str!("../v1/SHA256SUMS").lines() {
        let (digest, path) = line.split_once("  ").unwrap();
        let data = read(path);
        assert_eq!(sha256(&data), digest, "{path}");
        if ["manifest.json", "submit.json", "receipt.json"].iter().any(|s| path.ends_with(s)) {
            assert!(valid(path, &data), "{path}");
        }
        if let Some(dir) = path.strip_suffix("succeeded.json") {
            let reply: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(reply["body"]["receiptSha256"], sha256(&read(&format!("{dir}receipt.json"))));
        }
    }
}

#[test]
fn shared_rejections_and_boundaries() {
    let cases: Vec<Value> = serde_json::from_slice(&read("spec/v1/cases.json")).unwrap();
    for case in cases {
        let path = case["path"].as_str().unwrap();
        let original = String::from_utf8(read(path)).unwrap();
        let edit = original.replacen(case["old"].as_str().unwrap(), case["new"].as_str().unwrap(), 1);
        assert_ne!(original, edit);
        assert_eq!(valid(path, edit.as_bytes()), case["valid"], "{}", case["name"]);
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
    let Ok(m) = cam::Manifest::parse(manifest_bytes) else {
        return false;
    };
    let cam::Manifest::Verify { pins, program, context, reference } = &m else {
        return false;
    };
    match file {
        "manifest.json" | "manifest_with_reference.json" => true,
        "submit.json" => {
            let bytes = [&(data.len() as u32).to_be_bytes()[..], data].concat();
            matches!(
                cam::VERIFY.read_request(&mut bytes.as_slice(), "shop-01", &mut String::new()),
                Ok(Op::Submit(_, h, _)) if h == sha256(manifest_bytes)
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
            let reply: Value = serde_json::from_slice(&read(&format!("{dir}/cancelled_pre.json"))).unwrap();
            m.verify_terminal(data, &reply["body"]).is_ok()
        }
        "context.json" => cam::VerifyContext::parse(data).is_ok(),
        "findings_pass.json" | "findings_fail.json" | "findings_unknown.json" => {
            let ctx = cam::VerifyContext::parse(&read(&format!("{dir}/context.json"))).unwrap();
            cam::VerifyFindings::parse_and_check(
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
            let ctx = cam::VerifyContext::parse(&read(&format!("{dir}/context.json"))).unwrap();
            cam::VerifyCoverage::parse_and_check(data, &program.sha256, &context.sha256, &ctx, pins).is_ok()
        }
        "motion.json" => {
            cam::VerifyMotion::parse_and_check(data, &program.sha256, &context.sha256, pins).is_ok()
        }
        _ => panic!("unexpected verify case file: {file}"),
    }
}

#[test]
fn verify_v1_vectors_and_cases() {
    for line in include_str!("../../workers/cam/spec/v1/verify/SHA256SUMS").lines() {
        let (digest, path) = line.split_once("  ").unwrap();
        let data = read(path);
        assert_eq!(sha256(&data), digest, "{path}");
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
        if file == "succeeded.json" {
            let reply: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(
                reply["body"]["receiptSha256"],
                sha256(&read("workers/cam/spec/v1/verify/receipt.json"))
            );
        }
    }
    let cases: Vec<Value> = serde_json::from_slice(&read("workers/cam/spec/v1/verify/cases.json")).unwrap();
    assert!(cases.len() >= 45);
    for case in cases {
        let path = case["path"].as_str().unwrap();
        let original = String::from_utf8(read(path)).unwrap();
        let edit = original.replacen(case["old"].as_str().unwrap(), case["new"].as_str().unwrap(), 1);
        assert_ne!(original, edit, "case edit did nothing: {}", case["name"]);
        assert_eq!(valid_verify(path, edit.as_bytes()), case["valid"], "{}", case["name"]);
    }
}
