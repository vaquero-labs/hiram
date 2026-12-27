//! One executable, with isolated worker processes and legacy argv[0] aliases.
use std::{
    env,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "Hiram · local manufacturing workers

  hiram orca <command>    Slice approved 3MF plates
  hiram cam <command>     Analyze approved STEP solids
  hiram cam verify <cmd>  Check external 3-axis NC programs
  hiram perf              Show verified benchmark results
  hiram notices           Show license and dependency notices

Use hiram orca --help or hiram cam --help for worker commands.";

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

    // Explicit source overrides preserve checkout pinning. By default run the
    // linked code even when the user renames the binary or puts files beside it.
    let (source, other) = if name == "orca" {
        ("HIRAM_ORCA_SOURCE_ROOT", "HIRAM_CAM_")
    } else {
        ("HIRAM_CAM_SOURCE_ROOT", "HIRAM_ORCA_")
    };
    let mut argv = Vec::new();
    for arg in args {
        let Ok(arg) = arg.into_string() else {
            eprintln!("Expected UTF-8 arguments");
            return ExitCode::from(2);
        };
        argv.push(arg);
    }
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
