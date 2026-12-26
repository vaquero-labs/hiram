//! A worker selector with no engine, journal or network dependencies.
use std::{
    env,
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let worker = args.next();
    let (name, source) = match worker.as_ref().and_then(|s| s.to_str()) {
        Some("orca") => ("hiram-orca", "HIRAM_ORCA_SOURCE_ROOT"),
        Some("cam") => ("hiram-cam", "HIRAM_CAM_SOURCE_ROOT"),
        Some("perf") if args.len() == 0 => {
            print!("{}", include_str!("performance.txt"));
            return ExitCode::SUCCESS;
        }
        Some("--version" | "-V") => {
            println!("hiram {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {
            println!("Usage: hiram <orca|cam> [arguments]\n       hiram perf\nEach worker is installed separately.");
            return if worker.is_none() || worker.is_some_and(|v| v == "-h" || v == "--help") {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };
    let binary = if let Some(root) = env::var_os(source) {
        let root = PathBuf::from(root);
        if !root.is_absolute() {
            eprintln!("{source} must be absolute");
            return ExitCode::from(2);
        }
        root.join("target/release").join(name)
    } else {
        let Ok(exe) = env::current_exe().and_then(|p| p.canonicalize()) else {
            return ExitCode::FAILURE;
        };
        exe.with_file_name(name)
    };
    let mut command = Command::new(&binary);
    for (key, _) in env::vars_os() {
        let other = if name == "hiram-orca" { "HIRAM_CAM_" } else { "HIRAM_ORCA_" };
        if key.as_encoded_bytes().starts_with(other.as_bytes()) {
            command.env_remove(key);
        }
    }
    let err = command.args(args).exec();
    eprintln!("Cannot start {} ({err})", binary.display());
    ExitCode::from(127)
}
