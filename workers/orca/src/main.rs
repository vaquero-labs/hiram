use hiram_orca::{Result, client::call, orca::{Config, Engine}, protocol::*, service, sha256, tools};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

const HELP: &str = "Hiram Orca • headless slicing for manufacturing automation

  demo [--out NEW_DIR]       Slice the bundled test part into result/ or NEW_DIR
  slice --project FILE --out NEW_DIR
  doctor | serve [--stdio] | capabilities
  manifest --project FILE
  run --project FILE --out NEW_DIR < MANIFEST
  submit --key KEY --project FILE [--labels FILE] < MANIFEST
  lookup --key KEY
  cancel --key KEY --manifest-sha256 HASH
  fetch --key KEY --receipt HASH --role ROLE --out NEW_FILE
  ack --key KEY --receipt HASH
Use serve for durable jobs. The demo, slice, and run commands are one-shot.
Set an absolute HIRAM_HOME to override ~/.hiram. Set HIRAM_ORCA_AUTHORITY for socket calls.";

fn read(mut input: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input.by_ref().take(max as u64 + 1).read_to_end(&mut data).map_err(|_| "read_failed")?;
    if data.is_empty() || data.len() > max { return Err("bad_size"); }
    Ok(data)
}

fn save(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = File::options().write(true).create_new(true).mode(0o600)
        .open(path).map_err(|_| "output_unavailable")?;
    if file.write_all(data).and_then(|_| file.sync_all()).is_err() {
        let _ = fs::remove_file(path);
        return Err("storage_pressure");
    }
    Ok(())
}

fn home_dir() -> Result<PathBuf> {
    use std::env;
    let absolute = |path| {
        let p = PathBuf::from(path);
        if !p.is_absolute() { return Err("bad_config"); }
        Ok(p)
    };
    let root = if let Some(home) = env::var_os("HIRAM_HOME") {
        absolute(home)?
    } else if let Some(source) = env::var_os("HIRAM_ORCA_SOURCE_ROOT") {
        absolute(source)?.join(".hiram")
    } else {
        let exe = env::current_exe().and_then(|p| p.canonicalize()).map_err(|_| "bad_config")?;
        let bin = exe.parent().ok_or("bad_config")?;
        if bin.ends_with("bin") && bin.join("hiram").is_file() && bin.join("hiram-orca").is_file() {
            bin.parent().unwrap().to_owned()
        } else {
            env::home_dir().filter(|p| p.is_absolute()).ok_or("bad_config")?.join(".hiram")
        }
    };
    Ok(root.join("orca"))
}

fn one_shot(home: &Path, input: &[u8], output: &Path, timeout: u64, supplied: bool) -> Result<Value> {
    if output.try_exists().map_err(|_| "output_unavailable")? {
        return Err("output_unavailable");
    }
    let engine = Engine::load(home)?;
    let raw = if supplied {
        read(io::stdin(), MAX_HEADER)?
    } else {
        format!("{}\n", engine.manifest(input)?).into_bytes()
    };
    let result = engine.slice(input, &Manifest::parse(&raw)?, timeout, &AtomicBool::new(false), None)?;
    fs::DirBuilder::new().mode(0o700).create(output).map_err(|_| "output_unavailable")?;
    save(&output.join("candidate.gcode.3mf"), &result.package)?;
    save(&output.join("report.json"), &result.report)?;
    if !supplied { save(&output.join("manifest.json"), &raw)?; }
    Ok(json!({"ok":true, "manifestSha256":sha256(&raw),
              "packageSha256":sha256(&result.package), "reportSha256":sha256(&result.report)}))
}

fn run(home: &Path, args: &[String]) -> Result<Value> {
    let cmd = args[0].as_str();
    let config = Config::read(home)?;
    if args == ["serve", "--stdio"] {
        return service::serve(home, config, true).map(|_| Value::Null);
    }
    let param = |flag: &str| args[1..].chunks_exact(2).find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str()).ok_or("bad_arguments");
    let authority = std::env::var("HIRAM_ORCA_AUTHORITY").ok();
    let rpc = |op: &str, body: Value, bytes| call(home, authority.as_deref(), op, body, bytes);
    let key = || param("--key");
    let project = || read(File::open(param("--project")?).map_err(|_| "read_failed")?, MAX_PROJECT);
    let required: &[&str] = match cmd {
        "doctor" | "serve" | "capabilities" => &[],
        "manifest" => &["--project"],
        "demo" if args.len() == 1 => &[],
        "demo" => &["--out"],
        "run" | "slice" => &["--project", "--out"],
        "submit" if param("--labels").is_ok() => &["--project", "--key", "--labels"],
        "submit" => &["--project", "--key"],
        "lookup" => &["--key"],
        "cancel" => &["--key", "--manifest-sha256"],
        "fetch" => &["--key", "--role", "--receipt", "--out"],
        "ack" => &["--key", "--receipt"],
        _ => return Err("bad_arguments"),
    };
    if args.len() != 1 + required.len() * 2 || required.iter().any(|f| param(f).is_err()) {
        return Err("bad_arguments");
    }
    match cmd {
        "doctor" => Ok(json!({"pins":Engine::load(home)?.pins,"config":config})),
        "serve" => service::serve(home, config, false).map(|_| Value::Null),
        "manifest" => Engine::load(home)?.manifest(&project()?),
        "demo" | "slice" | "run" => {
            let output = Path::new(param("--out").unwrap_or("result"));
            let file;
            let input: &[u8] = if cmd == "demo" {
                hiram_orca::orca::BASELINE
            } else {
                file = project()?;
                &file
            };
            one_shot(home, input, output, config.timeout_seconds, cmd == "run")
        }
        "capabilities" => Ok(rpc(cmd, json!({}), vec![])?.0),
        "submit" => {
            let raw = read(io::stdin(), MAX_HEADER)?;
            let hash = sha256(&raw);
            let mut body = json!({"key":key()?,"manifestSha256":hash});
            if let Ok(path) = param("--labels") {
                let bytes = read(File::open(path).map_err(|_| "read_failed")?, MAX_HEADER)?;
                let labels = Labels::parse(&bytes)?;
                body["tags"] = json!(labels.tags);
                body["metadata"] = json!(labels.metadata);
            }
            let found = rpc("lookup", json!({"key":key()?}), vec![])?.0;
            if found["error"]["code"] == "unknown_key" {
                let m = Manifest::parse(&raw)?;
                let input = project()?;
                if sha256(&input) != m.project.sha256 || input.len() != m.project.bytes {
                    return Err("bad_project");
                }
                for (kind, digest, bytes) in [("project", m.project.sha256, input), ("manifest", hash, raw)] {
                    let desc = json!({"kind":kind,"sha256":digest,"bytes":bytes.len()});
                    let reply = rpc("put", desc, bytes)?.0;
                    if reply["ok"] != true { return Ok(reply); }
                }
            } else if found["ok"] != true { return Ok(found); }
            Ok(rpc(cmd, body, vec![])?.0)
        }
        "lookup" => Ok(rpc(cmd, json!({"key":key()?}), vec![])?.0),
        "cancel" => Ok(rpc(cmd, json!({"key":key()?,"manifestSha256":param("--manifest-sha256")?}), vec![])?.0),
        "ack" => Ok(rpc(cmd, json!({"key":key()?,"receiptSha256":param("--receipt")?}), vec![])?.0),
        "fetch" => {
            let body = json!({"key":key()?,"receiptSha256":param("--receipt")?,"role":param("--role")?});
            let Reply(frame, bytes) = rpc("get", body, vec![])?;
            if frame["ok"] == true { save(Path::new(param("--out")?), &bytes)?; }
            Ok(frame)
        }
        _ => unreachable!(),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] || args == ["-V"] {
        println!("hiram-orca {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        println!("{HELP}\n\nLocal tools\n{}", tools::HELP);
        return ExitCode::SUCCESS;
    }
    let result = match home_dir() {
        Ok(home) => {
            if let Some(result) = tools::command(&home, &args) {
                return match result {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("hiram-orca {} failed ({error})", args[0]);
                        ExitCode::FAILURE
                    }
                };
            }
            run(&home, &args)
        }
        Err(code) => Err(code),
    }.unwrap_or_else(|code| response("local", Err(code)).0);
    if args == ["serve", "--stdio"] {
        if !result.is_null() { eprintln!("{result}"); }
    } else {
        println!("{result}");
    }
    let code = match result["error"]["code"].as_str() {
        None => 0,
        Some("key_conflict" | "receipt_mismatch") => 3,
        Some("engine_failed" | "deadline" | "invalid_output" | "profile_mismatch" |
             "modifier_mismatch" | "placement_mismatch" | "resource_limit") => 5,
        Some("bad_project" | "bad_manifest" | "bad_arguments" | "bad_request" |
             "bad_frame" | "bad_size" | "bad_config" | "digest_mismatch" |
             "authority_required" | "unknown_key") => 2,
        _ => 4,
    };
    ExitCode::from(code)
}
