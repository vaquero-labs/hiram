//! CLI entry points for `hiram serve`, `hiram api`, `hiram file`, `hiram fdm`,
//! `hiram cam verify --program ...`, `hiram mcp serve`, and `hiram schema emit`.
use crate::client::GatewayClient;
use crate::codegen;
use crate::http::{HttpServerOptions, start_server};
use crate::mcp::McpServer;
use crate::router::RouteStore;
use crate::service::{ALL_PROFILES, GatewayConfig, GatewayService, PrincipalPolicy};
use crate::worker::UnixWorkerTransport;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

fn default_hiram_home() -> Result<PathBuf, String> {
    if let Some(p) = env::var_os("HIRAM_HOME") {
        let pb = PathBuf::from(p);
        if !pb.is_absolute() {
            return Err("HIRAM_HOME must be an absolute path".into());
        }
        return Ok(pb);
    }
    env::home_dir()
        .filter(|p| p.is_absolute())
        .map(|p| p.join(".hiram"))
        .ok_or_else(|| "cannot resolve HOME directory".into())
}

fn parse_principal_spec(spec: &str) -> Result<PrincipalPolicy, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err("principal format must be NAME:TOKEN or NAME:TOKEN:cam,cam-verify,orca".into());
    }
    let name = parts[0].trim();
    let token = parts[1].trim();
    if name.is_empty() || token.len() < 16 {
        return Err("principal name must be non-empty and token >= 16 characters".into());
    }
    let allowed_profiles: BTreeSet<String> = if parts.len() == 3 && !parts[2].is_empty() {
        parts[2]
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        ALL_PROFILES.iter().map(|s| (*s).to_string()).collect()
    };
    Ok(PrincipalPolicy {
        name: name.to_string(),
        token: token.to_string(),
        allowed_profiles,
    })
}

pub fn serve_entry(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram unified authenticated API server\n\n\
             Usage: hiram serve [OPTIONS]\n\
               --listen ADDR              Loopback bind address (default 127.0.0.1:8080)\n\
               --state-dir DIR            Durable router SQLite directory (default $HIRAM_HOME/gateway)\n\
               --token TOKEN              Single default principal Bearer token (or HIRAM_API_TOKEN)\n\
               --principal NAME:TOK[:P]   Add principal with optional comma-separated profile scopes\n\
               --cam-socket PATH          CAM analyze.v1 Unix socket path\n\
               --cam-v2-socket PATH       CAM analyze.v2 Unix socket path\n\
               --cam-verify-socket PATH   CAM verify.v1 Unix socket path\n\
               --cam-verify-v2-socket P   CAM verify.v2 Unix socket path\n\
               --orca-socket PATH         Orca slice.v1 Unix socket path\n\
               --orca-verify-socket PATH  Orca verify-fdm.v1 Unix socket path\n\
               --orca-verify-v2-socket P  Orca verify-fdm.v2 Unix socket path\n\
               --recovery-socket AUTH=P   Explicit recovery-only worker socket for a retired authority\n\
               --allow-non-loopback       Permit binding a non-loopback address"
        );
        return ExitCode::SUCCESS;
    }

    match run_serve(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("hiram serve: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run_serve(args: &[String]) -> Result<(), String> {
    let home = default_hiram_home()?;
    let mut listen: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut allow_non_loopback = false;
    let mut state_dir = home.join("gateway");
    let mut principals: Vec<PrincipalPolicy> = Vec::new();
    let mut profile_endpoints = BTreeMap::new();
    let mut recovery_endpoints = BTreeMap::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg {
            "--listen" => {
                let raw = next(&mut i, "--listen")?;
                listen = raw.parse().map_err(|e| format!("invalid --listen `{raw}`: {e}"))?;
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            "--state-dir" => state_dir = PathBuf::from(next(&mut i, "--state-dir")?),
            "--token" => {
                let tok = next(&mut i, "--token")?;
                principals.push(parse_principal_spec(&format!("default:{tok}"))?);
            }
            "--principal" => {
                let spec = next(&mut i, "--principal")?;
                principals.push(parse_principal_spec(&spec)?);
            }
            "--cam-socket" => {
                profile_endpoints.insert("cam".into(), next(&mut i, "--cam-socket")?);
            }
            "--cam-v2-socket" => {
                profile_endpoints.insert("cam-v2".into(), next(&mut i, "--cam-v2-socket")?);
            }
            "--cam-verify-socket" => {
                profile_endpoints.insert("cam-verify".into(), next(&mut i, "--cam-verify-socket")?);
            }
            "--cam-verify-v2-socket" => {
                profile_endpoints.insert(
                    "cam-verify-v2".into(),
                    next(&mut i, "--cam-verify-v2-socket")?,
                );
            }
            "--orca-socket" => {
                profile_endpoints.insert("orca".into(), next(&mut i, "--orca-socket")?);
            }
            "--orca-verify-socket" => {
                profile_endpoints.insert(
                    "orca-verify".into(),
                    next(&mut i, "--orca-verify-socket")?,
                );
            }
            "--orca-verify-v2-socket" => {
                profile_endpoints.insert(
                    "orca-verify-v2".into(),
                    next(&mut i, "--orca-verify-v2-socket")?,
                );
            }
            "--recovery-socket" => {
                let spec = next(&mut i, "--recovery-socket")?;
                let (auth, path) = spec
                    .split_once('=')
                    .ok_or("expected --recovery-socket AUTHORITY=SOCKET_PATH")?;
                recovery_endpoints.insert(auth.to_string(), path.to_string());
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }

    if principals.is_empty() {
        if let Ok(specs) = env::var("HIRAM_API_PRINCIPALS") {
            for spec in specs.split(';').filter(|s| !s.trim().is_empty()) {
                principals.push(parse_principal_spec(spec)?);
            }
        }
        if let Ok(tok) = env::var("HIRAM_API_TOKEN") {
            principals.push(parse_principal_spec(&format!("default:{tok}"))?);
        }
    }
    if principals.is_empty() {
        return Err("set --token, --principal, HIRAM_API_TOKEN, or HIRAM_API_PRINCIPALS".into());
    }

    // Default worker socket discovery when not explicitly overridden.
    for (profile, rel) in [
        ("cam", "cam/run/worker.sock"),
        ("cam-v2", "cam-v2/run/worker.sock"),
        ("cam-verify", "cam-verify/run/worker.sock"),
        ("cam-verify-v2", "cam-verify-v2/run/worker.sock"),
        ("orca", "orca/run/worker.sock"),
        ("orca-verify", "orca-verify/run/worker.sock"),
        ("orca-verify-v2", "orca-verify-v2/run/worker.sock"),
    ] {
        profile_endpoints
            .entry(profile.to_string())
            .or_insert_with(|| home.join(rel).to_string_lossy().into_owned());
    }

    let store = RouteStore::open(&state_dir.join("router.db"))
        .map_err(|e| format!("open router store failed: {e:?}"))?;
    let cfg = GatewayConfig { principals, profile_endpoints, recovery_endpoints };
    let service = Arc::new(GatewayService::new(
        store,
        Arc::new(UnixWorkerTransport::default()),
        cfg,
    ));
    let handle = start_server(
        service,
        HttpServerOptions {
            listen_addr: listen,
            allow_non_loopback,
            ..Default::default()
        },
    )
    .map_err(|e| format!("bind failed: {e}"))?;

    eprintln!(
        "{}",
        json!({
            "service": "hiram-gateway",
            "listen": handle.addr().to_string(),
            "stateDir": state_dir.to_string_lossy(),
            "openApi31": "/openapi.json",
            "openApi32": "/openapi-3.2.json"
        })
    );

    // Block until process receives signal / termination.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn default_client_from_args(args: &[String]) -> Result<(GatewayClient, Vec<String>), String> {
    let mut url = env::var("HIRAM_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let mut token = env::var("HIRAM_API_TOKEN").unwrap_or_default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" => {
                i += 1;
                url = args.get(i).cloned().ok_or("missing --url value")?;
            }
            "--token" => {
                i += 1;
                token = args.get(i).cloned().ok_or("missing --token value")?;
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    let client = GatewayClient::new(url, token)?;
    Ok((client, rest))
}

pub fn api_entry(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram API raw client\n\n\
             Usage: hiram api <METHOD> <PATH> [--url URL] [--token TOKEN] [--key KEY]\n\
                    [--data JSON | --data-file FILE] [--content-type CT] [--out FILE]"
        );
        return ExitCode::SUCCESS;
    }
    match run_api(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram api: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_api(args: &[String]) -> Result<(), String> {
    let (client, rest) = default_client_from_args(args)?;
    if rest.len() < 2 {
        return Err("expected <METHOD> <PATH>".into());
    }
    let method = rest[0].to_ascii_uppercase();
    let path = rest[1].clone();
    let mut key: Option<String> = None;
    let mut data: Vec<u8> = Vec::new();
    let mut content_type: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut custom_headers: Vec<(String, String)> = Vec::new();

    let mut i = 2;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            rest.get(*idx).cloned().ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--key" => key = Some(next(&mut i)?),
            "--data" => {
                data = next(&mut i)?.into_bytes();
                if content_type.is_none() {
                    content_type = Some("application/json".into());
                }
            }
            "--data-file" => {
                let p = next(&mut i)?;
                data = fs::read(&p).map_err(|e| format!("read {p}: {e}"))?;
                if content_type.is_none() {
                    content_type = Some("application/octet-stream".into());
                }
            }
            "--content-type" => content_type = Some(next(&mut i)?),
            "--header" => {
                let raw = next(&mut i)?;
                let (k, v) = raw.split_once(':').ok_or("expected --header KEY:VALUE")?;
                custom_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            "--out" => out_path = Some(PathBuf::from(next(&mut i)?)),
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }

    let mut hdr_refs: Vec<(&str, &str)> = custom_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if let Some(ref k) = key {
        hdr_refs.push(("Idempotency-Key", k.as_str()));
    }
    let resp = client.request(&method, &path, &hdr_refs, content_type.as_deref(), &data)?;
    if let Some(out) = out_path {
        GatewayClient::write_verified_output(&out, &resp.body)?;
        println!(
            "{}",
            json!({
                "status": resp.status,
                "out": out.to_string_lossy(),
                "bytes": resp.body.len(),
                "sha256": hiram_wire::sha256_hex(&resp.body)
            })
        );
    } else if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        println!("{}", String::from_utf8_lossy(&resp.body));
    }
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status))
    }
}

pub fn file_entry(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram geometry & CAD file operations\n\n\
             Usage:\n\
               hiram file analyze|volume|surface-area <STEP> [--key KEY] [--wait]\n\
               hiram file mass|center-of-mass <STEP> (--density G_MM3 --density-source SRC | --density-json FILE) [--key KEY] [--wait]\n\
               hiram file convert [<STEP>] --to glb|stl [--out FILE] [--policy POLICY] [--key KEY] [--from-analysis KEY]\n\
               Without gateway settings, start a private STEP worker and wait. Use --key to retry.\n\
               Without --key, convert writes a new file beside the input unless --out is given.\n\
               hiram file lookup --key <KEY>\n\
               hiram file receipt --key <KEY> [--out <LOCAL_FILE>]\n\
               hiram file artifact --key <KEY> --role <ROLE> --out <LOCAL_FILE>\n\
               hiram file cancel --key <KEY>\n\
               hiram file ack --key <KEY> --receipt <SHA256>"
        );
        return ExitCode::SUCCESS;
    }
    match run_file(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram file: {e}");
            ExitCode::from(2)
        }
    }
}

fn read_step(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // Inspect the opened descriptor without waiting for a named pipe writer.
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("read {path}: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let limit = hiram_wire::CAM_MAX_INPUT;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit as u64 {
        return Err(format!("{path}: expected a nonempty STEP file up to 64 MiB"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(format!("{path}: invalid STEP file length"));
    }
    Ok(bytes)
}

fn run_file(args: &[String]) -> Result<(), String> {
    // Never silently switch a configured client to another journal on failure.
    let remote = ["HIRAM_API_URL", "HIRAM_API_TOKEN", "HIRAM_API_PRINCIPALS"]
        .iter().any(|name| env::var_os(name).is_some())
        || args.iter().any(|a| matches!(a.as_str(), "--url" | "--token"));
    let configured = if remote { Some(default_client_from_args(args)?) } else { None };
    let rest = configured.as_ref().map_or(args, |(_, rest)| rest.as_slice());
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err("missing subcommand".into());
    };
    let tail = &rest[1..];
    let mut flags = BTreeMap::new();
    let mut input = None;
    let mut it = tail.iter().map(String::as_str);
    while let Some(arg) = it.next() {
        if !arg.starts_with("--") {
            if input.replace(arg).is_some() { return Err("expected one input path".into()); }
            continue;
        }
        let value = match arg {
            "--wait" => "",
            "--density" | "--density-source" | "--density-json" | "--key" | "--to" | "--policy"
            | "--out" | "--from-analysis" | "--role" | "--receipt" => {
                it.next().filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| format!("missing value for {arg}"))?
            }
            _ => return Err(format!("unknown flag {arg}")),
        };
        if flags.insert(arg, value).is_some() { return Err(format!("duplicate {arg}")); }
    }
    let submit = matches!(sub, "analyze" | "volume" | "surface-area" | "mass" | "center-of-mass" | "convert");
    let auto_key = !flags.contains_key("--key") && submit;
    let generated;
    if auto_key {
        generated = crate::local::nonce()?;
        flags.insert("--key", &generated);
    }
    let get_flag = |flag: &str| flags.get(flag).map(|s| s.to_string());
    let positional = || input;
    let wait = !remote || auto_key || flags.contains_key("--wait");
    let local;
    let client = match &configured {
        Some((client, _)) => client,
        None => {
            local = crate::local::Session::open(&default_hiram_home()?)?;
            &local.client
        }
    };
    let finish = |key: &str, mut op: hiram_wire::AsyncOperationResponse| -> Result<(), String> {
        if wait && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled" | "integrity_hold") {
            op = client.wait_terminal(key, Duration::from_secs(90))?;
        }
        println!("{}", serde_json::to_string_pretty(&op).unwrap());
        if wait && op.status != "succeeded" {
            return Err(format!("{key}: {} ({})", op.status, op.code.as_deref().unwrap_or("no result")));
        }
        Ok(())
    };

    match sub {
        "analyze" | "volume" | "surface-area" => {
            let file = positional().ok_or("missing STEP input file path")?;
            let key = get_flag("--key").ok_or("missing --key")?;
            let bytes = read_step(file)?;
            let op = match sub {
                "analyze" => client.file_analyze(&key, &bytes)?,
                "volume" => client.file_volume(&key, &bytes)?,
                _ => client.file_surface_area(&key, &bytes)?,
            };
            finish(&key, op)
        }
        "mass" | "center-of-mass" => {
            let file = positional().ok_or("missing STEP input file path")?;
            let key = get_flag("--key").ok_or("missing --key")?;
            let density_spec: serde_json::Value = if let Some(json_path) = get_flag("--density-json")
            {
                let raw = fs::read_to_string(&json_path)
                    .map_err(|e| format!("read {json_path}: {e}"))?;
                serde_json::from_str(&raw).map_err(|e| format!("parse density JSON: {e}"))?
            } else {
                let raw_rho = get_flag("--density")
                    .ok_or("missing --density <G_PER_MM3> (or --density-json <FILE>)")?;
                let rho: f64 = raw_rho
                    .parse()
                    .map_err(|_| format!("invalid --density `{raw_rho}`"))?;
                let source = get_flag("--density-source")
                    .ok_or("missing --density-source <LABEL>")?;
                json!({
                    "mode": "uniform",
                    "densityGPerMm3": rho,
                    "source": source
                })
            };
            let bytes = read_step(file)?;
            let op = if sub == "mass" {
                client.file_mass(&key, &bytes, &density_spec)?
            } else {
                client.file_center_of_mass(&key, &bytes, &density_spec)?
            };
            finish(&key, op)
        }
        "convert" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let to = get_flag("--to").unwrap_or_else(|| "glb".into());
            let default_policy = if to == "stl" { "certified-mesh-v1" } else { "preview-v1" };
            let policy = get_flag("--policy").unwrap_or_else(|| default_policy.to_string());
            if !matches!(to.as_str(), "glb" | "stl") { return Err("expected --to glb or stl".into()); }
            let out_path = get_flag("--out").map(PathBuf::from).or_else(|| {
                if auto_key { input.map(|p| Path::new(p).with_extension(&to)) } else { None }
            });
            if let Some(out) = &out_path && out.try_exists().map_err(|e| e.to_string())? {
                return Err(format!("{} exists, choose a new --out path", out.display()));
            }
            let from_analysis = get_flag("--from-analysis");
            let step_bytes = match positional() {
                Some(p) => Some(read_step(p)?),
                None => None,
            };
            let mut op = client.file_convert_with_policy(
                &key,
                &to,
                &policy,
                step_bytes.as_deref(),
                from_analysis.as_deref(),
            )?;
            if !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled") {
                op = client.wait_terminal(&key, Duration::from_secs(60))?;
            }
            if let Some(out) = out_path {
                if op.status != "succeeded" {
                    return Err(format!("convert operation `{key}` ended in state `{}` ({})", op.status, op.code.as_deref().unwrap_or("no output")));
                }
                let role = if to == "stl" { "stl" } else { "glb" };
                // `--out` is resolved strictly on the client after receipt + SHA-256 verification.
                let (out_bytes, out_sha) = client.get_artifact(&key, role)?;
                GatewayClient::write_new_output(&out, &out_bytes)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "operation": op,
                        "writtenOut": out.to_string_lossy(),
                        "role": role,
                        "bytes": out_bytes.len(),
                        "sha256": out_sha
                    }))
                    .unwrap()
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&op).unwrap());
            }
            Ok(())
        }
        "lookup" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let op = client.lookup(&key)?;
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        "cancel" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let op = client.cancel(&key)?;
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        "receipt" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let bytes = client.get_receipt(&key, None)?;
            if let Some(out) = get_flag("--out") {
                GatewayClient::write_verified_output(Path::new(&out), &bytes)?;
            } else {
                println!("{}", String::from_utf8_lossy(&bytes));
            }
            Ok(())
        }
        "artifact" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let role = get_flag("--role").ok_or("missing --role")?;
            let out = get_flag("--out").ok_or("missing --out")?;
            let (bytes, sha) = client.get_artifact(&key, &role)?;
            GatewayClient::write_verified_output(Path::new(&out), &bytes)?;
            println!("{}", json!({"role": role, "out": out, "bytes": bytes.len(), "sha256": sha}));
            Ok(())
        }
        "ack" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let receipt = get_flag("--receipt").ok_or("missing --receipt")?;
            let op = client.ack(&key, &receipt)?;
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        other => Err(format!("unknown `hiram file` subcommand `{other}`")),
    }
}

pub fn fdm_entry(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram FDM API client\n\n\
             Usage:\n\
               hiram fdm slice <PROJECT.3mf> --key <KEY> --plan-sha256 <HASH> [--plate 1] [--wait]\n\
               hiram fdm verify (<GCODE> | --package <FILE.gcode.3mf>) --key <KEY> [--policy <JSON>] [--dialect marlin|klipper] [--reference <GCODE>] [--slice-receipt <SHA256>] [--expected-gcode-sha256 <SHA256>] [--expected-settings-sha256 <SHA256>] [--wait]\n\
               hiram fdm verify-v2 (<GCODE> | --package <FILE.gcode.3mf> | --bgcode <FILE.bgcode>) --key <KEY> [--policy <JSON>] [--cad-spec <JSON>] [--dialect marlin|klipper] [--machine-profile <PRESET>] [--reference <GCODE>] [--wait]"
        );
        return ExitCode::SUCCESS;
    }
    match run_fdm(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram fdm: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_fdm(args: &[String]) -> Result<(), String> {
    let (client, rest) = default_client_from_args(args)?;
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err("expected `hiram fdm slice ...` or `hiram fdm verify ...`".into());
    };
    let tail = &rest[1..];
    let get_flag = |flag: &str| -> Option<String> {
        tail.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
    };
    let positional = || -> Option<&str> {
        let mut i = 0;
        while i < tail.len() {
            if tail[i].starts_with("--") {
                i += if matches!(tail[i].as_str(), "--wait") { 1 } else { 2 };
            } else {
                return Some(tail[i].as_str());
            }
        }
        None
    };
    match sub {
        "slice" => {
            let file = positional().ok_or("missing 3MF project file path")?;
            let key = get_flag("--key").ok_or("missing --key")?;
            let plan = get_flag("--plan-sha256").ok_or("missing --plan-sha256")?;
            let plate: u8 = get_flag("--plate").and_then(|v| v.parse().ok()).unwrap_or(1);
            let bytes = fs::read(file).map_err(|e| format!("read {file}: {e}"))?;
            let mut op = client.fdm_slice(&key, &bytes, plate, &plan)?;
            if tail.iter().any(|a| a == "--wait")
                && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
            {
                op = client.wait_terminal(&key, Duration::from_secs(120))?;
            }
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        "verify" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let pkg_path = get_flag("--package");
            let gcode_path = positional().map(ToOwned::to_owned);
            let gcode_bytes = match gcode_path {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let pkg_bytes = match pkg_path {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let ref_bytes = match get_flag("--reference") {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let policy: Option<serde_json::Value> = match get_flag("--policy") {
                Some(p) => {
                    let raw = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
                    Some(serde_json::from_str(&raw).map_err(|e| format!("parse policy: {e}"))?)
                }
                None => None,
            };
            let dialect = get_flag("--dialect");
            let slice_rcpt = get_flag("--slice-receipt");
            let exp_gcode = get_flag("--expected-gcode-sha256");
            let exp_settings = get_flag("--expected-settings-sha256");
            let mut op = client.fdm_verify(
                &key,
                gcode_bytes.as_deref(),
                pkg_bytes.as_deref(),
                ref_bytes.as_deref(),
                policy.as_ref(),
                dialect.as_deref(),
                slice_rcpt.as_deref(),
                exp_gcode.as_deref(),
                exp_settings.as_deref(),
            )?;
            if tail.iter().any(|a| a == "--wait")
                && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
            {
                op = client.wait_terminal(&key, Duration::from_secs(60))?;
            }
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        "verify-v2" => {
            let key = get_flag("--key").ok_or("missing --key")?;
            let pkg_path = get_flag("--package");
            let bgcode_path = get_flag("--bgcode");
            let gcode_path = positional().map(ToOwned::to_owned);
            let gcode_bytes = match gcode_path {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let pkg_bytes = match pkg_path {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let bgcode_bytes = match bgcode_path {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let cad_spec: Option<serde_json::Value> = match get_flag("--cad-spec") {
                Some(p) => {
                    let raw = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
                    Some(serde_json::from_str(&raw).map_err(|e| format!("parse cad-spec: {e}"))?)
                }
                None => None,
            };
            let ref_bytes = match get_flag("--reference") {
                Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let policy: Option<serde_json::Value> = match get_flag("--policy") {
                Some(p) => {
                    let raw = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
                    Some(serde_json::from_str(&raw).map_err(|e| format!("parse policy: {e}"))?)
                }
                None => None,
            };
            let dialect = get_flag("--dialect");
            let machine_profile = get_flag("--machine-profile");
            let slice_rcpt = get_flag("--slice-receipt");
            let exp_gcode = get_flag("--expected-gcode-sha256");
            let exp_settings = get_flag("--expected-settings-sha256");
            let mut op = client.fdm_verify_v2(
                &key,
                gcode_bytes.as_deref(),
                pkg_bytes.as_deref(),
                bgcode_bytes.as_deref(),
                cad_spec.as_ref(),
                ref_bytes.as_deref(),
                policy.as_ref(),
                dialect.as_deref(),
                machine_profile.as_deref(),
                None,
                None,
                slice_rcpt.as_deref(),
                exp_gcode.as_deref(),
                exp_settings.as_deref(),
            )?;
            if tail.iter().any(|a| a == "--wait")
                && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
            {
                op = client.wait_terminal(&key, Duration::from_secs(60))?;
            }
            println!("{}", serde_json::to_string_pretty(&op).unwrap());
            Ok(())
        }
        other => Err(format!("unknown `hiram fdm` subcommand `{other}` (expected `slice`, `verify`, or `verify-v2`)")),
    }
}

pub fn cam_verify_v2_api_entry(args: &[String]) -> ExitCode {
    match run_cam_verify_v2_api(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram cam verify-v2: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_cam_verify_v2_api(args: &[String]) -> Result<(), String> {
    let (client, rest) = default_client_from_args(args)?;
    let get_flag = |flag: &str| -> Option<String> {
        rest.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
    };
    let prog_path = get_flag("--program").ok_or("missing --program")?;
    let ctx_path = get_flag("--context").ok_or("missing --context")?;
    let key = get_flag("--key").ok_or("missing --key")?;
    let prog = fs::read(&prog_path).map_err(|e| format!("read {prog_path}: {e}"))?;
    let ctx = fs::read(&ctx_path).map_err(|e| format!("read {ctx_path}: {e}"))?;
    let mesh = match get_flag("--mesh") {
        Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
        None => None,
    };
    let face_map = match get_flag("--face-map") {
        Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
        None => None,
    };
    let ref_b = match get_flag("--reference") {
        Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
        None => None,
    };
    let dialect = get_flag("--dialect");
    let controller_policy: Option<serde_json::Value> = match get_flag("--controller-policy") {
        Some(p) => {
            let raw = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
            Some(serde_json::from_str(&raw).map_err(|e| format!("parse controller policy: {e}"))?)
        }
        None => None,
    };
    let model_reference: Option<serde_json::Value> = match get_flag("--model-reference") {
        Some(p) => {
            let raw = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
            Some(serde_json::from_str(&raw).map_err(|e| format!("parse model reference: {e}"))?)
        }
        None => None,
    };
    let dexel_pitch_mm = match get_flag("--dexel-pitch-mm") {
        Some(v) => Some(v.parse::<f64>().map_err(|_| format!("invalid --dexel-pitch-mm `{v}`"))?),
        None => None,
    };
    let mut op = client.cam_verify_v2(
        &key,
        &prog,
        &ctx,
        dialect.as_deref(),
        controller_policy.as_ref(),
        mesh.as_deref(),
        face_map.as_deref(),
        model_reference.as_ref(),
        dexel_pitch_mm,
        ref_b.as_deref(),
    )?;
    if rest.iter().any(|a| a == "--wait")
        && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
    {
        op = client.wait_terminal(&key, Duration::from_secs(60))?;
    }
    println!("{}", serde_json::to_string_pretty(&op).unwrap());
    Ok(())
}

pub fn cam_verify_api_entry(args: &[String]) -> ExitCode {
    match run_cam_verify_api(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram cam verify: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_cam_verify_api(args: &[String]) -> Result<(), String> {
    let (client, rest) = default_client_from_args(args)?;
    let get_flag = |flag: &str| -> Option<String> {
        rest.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
    };
    let prog_path = get_flag("--program").ok_or("missing --program")?;
    let ctx_path = get_flag("--context").ok_or("missing --context")?;
    let key = get_flag("--key").ok_or("missing --key")?;
    let prog = fs::read(&prog_path).map_err(|e| format!("read {prog_path}: {e}"))?;
    let ctx = fs::read(&ctx_path).map_err(|e| format!("read {ctx_path}: {e}"))?;
    let ref_b = match get_flag("--reference") {
        Some(p) => Some(fs::read(&p).map_err(|e| format!("read {p}: {e}"))?),
        None => None,
    };
    let mut op = client.cam_verify(&key, &prog, &ctx, ref_b.as_deref())?;
    if rest.iter().any(|a| a == "--wait")
        && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
    {
        op = client.wait_terminal(&key, Duration::from_secs(60))?;
    }
    println!("{}", serde_json::to_string_pretty(&op).unwrap());
    Ok(())
}

pub fn mcp_entry(args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram MCP stdio adapter\n\n\
             Usage: hiram mcp serve [--url URL] [--token TOKEN] [--allow-root DIR]"
        );
        return ExitCode::SUCCESS;
    }
    match run_mcp(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hiram mcp: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_mcp(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("serve") {
        return Err("expected `hiram mcp serve`".into());
    }
    let (client, rest) = default_client_from_args(&args[1..])?;
    let mut allow_root = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--allow-root" => {
                i += 1;
                allow_root = Some(PathBuf::from(
                    rest.get(i).ok_or("missing --allow-root value")?,
                ));
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }
    let server = McpServer::new(client, allow_root)?;
    server
        .serve_stdio(io::stdin().lock(), io::stdout().lock())
        .map_err(|e| format!("stdio error: {e}"))
}

pub fn codegen_entry(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Hiram deterministic OpenAPI & SDK generator\n\n\
             Usage: hiram codegen [--out DIR]"
        );
        return ExitCode::SUCCESS;
    }
    let out = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(|| PathBuf::from("."));
    match codegen::generate_all(&out) {
        Ok(manifest) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "outDir": out.to_string_lossy(),
                    "openApi31Sha256": manifest.openapi_31_sha256,
                    "openApi32Sha256": manifest.openapi_32_sha256,
                    "catalogSha256": manifest.catalog_sha256,
                    "filesGenerated": manifest.files.len()
                }))
                .unwrap()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("hiram codegen: {e}");
            ExitCode::from(2)
        }
    }
}
