//! One executable, with unified API server/clients, isolated worker processes,
//! and legacy argv[0] aliases.
use std::{
    env,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "Hiram · local manufacturing toolchain

  hiram serve [options]       Start authenticated loopback REST API over local workers
  hiram api <M> <PATH>        Send authenticated API discovery or raw requests
  hiram file <command>        Analyze, measure (volume/area/mass/center-of-mass), or convert CAD files
  hiram fdm <command>         Slice 3MF plates or independently verify FDM G-code/packages via API
  hiram mcp serve             Run scoped stdio JSON-RPC MCP tool server
  hiram orca <command>        Direct Orca worker (demo, slice, doctor, serve, verify)
  hiram cam <command>         Direct CAM worker (demo, doctor, serve, analyze-v2, verify, verify-v2)
  hiram cam verify <cmd>      Verify NC v1 programs (worker serve/doctor or API --program)
  hiram cam verify-v2 <cmd>   Verify NC v2 programs (worker serve/doctor or API --program)
  hiram perf                  Show verified benchmark results
  hiram notices               Show license and dependency notices

Use hiram <subcommand> --help for command options.";

fn collect_utf8(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Vec<String>, ExitCode> {
    let mut argv = Vec::new();
    for arg in args {
        let Ok(arg) = arg.into_string() else {
            eprintln!("Expected UTF-8 arguments");
            return Err(ExitCode::from(2));
        };
        argv.push(arg);
    }
    Ok(argv)
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let program = args.next().unwrap_or_default();
    let alias = Path::new(&program).file_name().and_then(|s| s.to_str());
    let command = match alias {
        Some("hiram-orca") => Some("orca".into()),
        Some("hiram-cam") => Some("cam".into()),
        _ => args.next(),
    };
    let name = match command.as_ref().and_then(|s| s.to_str()) {
        Some("orca") => "orca",
        Some("cam") => "cam",
        Some("serve") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::serve_entry(&argv),
                Err(code) => code,
            };
        }
        Some("api") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::api_entry(&argv),
                Err(code) => code,
            };
        }
        Some("file") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::file_entry(&argv),
                Err(code) => code,
            };
        }
        Some("fdm") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::fdm_entry(&argv),
                Err(code) => code,
            };
        }
        Some("mcp") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::mcp_entry(&argv),
                Err(code) => code,
            };
        }
        Some("codegen") => {
            return match collect_utf8(args) {
                Ok(argv) => hiram_gateway::cli::codegen_entry(&argv),
                Err(code) => code,
            };
        }
        Some("perf") if args.len() == 0 => {
            print!("{}", include_str!("performance.txt"));
            return ExitCode::SUCCESS;
        }
        Some("notices") if args.len() == 0 => {
            println!(
                "{}\n{}\n{}",
                include_str!("../LICENSE"),
                include_str!("../workers/cam/native/LICENSE_LGPL_21.txt"),
                include_str!("../workers/cam/native/OCCT_LGPL_EXCEPTION.txt")
            );
            return hiram_orca::cli::entry(vec!["notices".into()], hiram_orca::tools::Layout::Unified);
        }
        Some("--version" | "-V") => {
            println!("hiram {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {
            println!("{HELP}");
            return if command.is_none() || command.is_some_and(|v| v == "-h" || v == "--help") {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };

    let argv = match collect_utf8(args) {
        Ok(v) => v,
        Err(code) => return code,
    };

    // Route `hiram cam verify --program ...` and `hiram cam verify-v2 --program ...`
    // to the unified API client, while strictly forwarding `hiram cam analyze-v2 ...`,
    // `hiram cam verify {serve|doctor}`, `hiram cam verify-v2 {serve|doctor}`, and
    // `hiram orca verify {serve|doctor}` directly to their isolated worker binaries.
    if name == "cam" && argv.iter().any(|a| a == "--program") {
        match argv.first().map(String::as_str) {
            Some("verify") => return hiram_gateway::cli::cam_verify_api_entry(&argv[1..]),
            Some("verify-v2") => return hiram_gateway::cli::cam_verify_v2_api_entry(&argv[1..]),
            _ => {}
        }
    }

    // Explicit source overrides preserve checkout pinning. By default run the
    // linked code even when the user renames the binary or puts files beside it.
    let (source, other) = if name == "orca" {
        ("HIRAM_ORCA_SOURCE_ROOT", "HIRAM_CAM_")
    } else {
        ("HIRAM_CAM_SOURCE_ROOT", "HIRAM_ORCA_")
    };
    let remove: Vec<_> = env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| k.as_encoded_bytes().starts_with(other.as_bytes()))
        .collect();
    let mut cmd = if let Some(root) = env::var_os(source) {
        let root = PathBuf::from(root);
        if !root.is_absolute() {
            eprintln!("{source} must be absolute");
            return ExitCode::from(2);
        }
        Command::new(root.join("target/release").join(format!("hiram-{name}")))
    } else if !remove.is_empty() {
        // Drop credentials for the other worker before entering the service.
        let Ok(exe) = env::current_exe() else {
            return ExitCode::FAILURE;
        };
        let mut cmd = Command::new(exe);
        cmd.arg0(format!("hiram-{name}"));
        cmd
    } else if name == "orca" {
        return hiram_orca::cli::entry(argv, hiram_orca::tools::Layout::Unified);
    } else {
        return hiram_cam_contract::cli::entry(argv);
    };
    for key in remove {
        cmd.env_remove(key);
    }
    let err = cmd.args(argv).exec();
    eprintln!("Cannot start {name} ({err})");
    ExitCode::from(127)
}
