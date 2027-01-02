//! Supervised headless `hiram-gpu-exec` binary (`DEVICE` — `G9`).
//!
//! Subcommands:
//! - `hiram-gpu-exec doctor [--cpu-only] [--cache-dir <dir>] [--vram-cap-mib <mib>]`
//! - `hiram-gpu-exec exec [--cpu-only] [--fault <spec>] [--cache-dir <dir>] [--vram-cap-mib <mib>]`
//!   Reads length-framed binary IPC requests on stdin and writes length-framed replies on stdout.

use hiram_gpu_exec::fault::FaultInjection;
use hiram_gpu_exec::ipc::{
    OP_FDM_BEAD, OP_FDM_NOZZLE_SCREEN, OP_PROBE_DEVICE, OP_SCREEN_TASKS, OP_STOCK_CUT,
    STATUS_INVALID_REQUEST, decode_fdm_request, decode_nozzle_screen_request,
    decode_screen_request, decode_stock_request, encode_fdm_response,
    encode_nozzle_screen_response, encode_screen_response, encode_stock_response, read_frame,
    write_frame,
};
use hiram_gpu_exec::limits::{DEFAULT_VRAM_CAP_BYTES, ExecutionMode};
use hiram_gpu_exec::{ExecutorConfig, GpuExecutor};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut subcmd = "exec";
    let mut config = ExecutorConfig::default();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "doctor" | "exec" => {
                subcmd = a;
            }
            "--cpu-only" => {
                config.default_mode = ExecutionMode::CpuOnly;
            }
            "--metal-only" => {
                config.default_mode = ExecutionMode::MetalOnly;
            }
            "--vulkan-only" => {
                config.default_mode = ExecutionMode::VulkanOnly;
            }
            "--cache-dir" => {
                i += 1;
                let Some(dir) = args.get(i) else {
                    eprintln!("missing value for --cache-dir");
                    return ExitCode::from(2);
                };
                config.cache_dir = Some(PathBuf::from(dir));
            }
            "--vram-cap-mib" => {
                i += 1;
                let Some(val) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("invalid value for --vram-cap-mib");
                    return ExitCode::from(2);
                };
                config.vram_cap_bytes = val.saturating_mul(1024 * 1024).min(DEFAULT_VRAM_CAP_BYTES);
            }
            "--fault" => {
                i += 1;
                let Some(spec) = args.get(i) else {
                    eprintln!("missing value for --fault");
                    return ExitCode::from(2);
                };
                match FaultInjection::parse_cli(spec) {
                    Ok(f) => config.forced_fault = f,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
            }
            other if other.starts_with("--fault=") => {
                let spec = &other["--fault=".len()..];
                match FaultInjection::parse_cli(spec) {
                    Ok(f) => config.forced_fault = f,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let exec = GpuExecutor::new(config);
    if subcmd == "doctor" {
        println!("{}", exec.doctor_json());
        return ExitCode::SUCCESS;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        let frame = match read_frame(&mut reader) {
            Ok(Some(f)) => f,
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ipc_error: {e}");
                return ExitCode::from(3);
            }
        };
        let (op, payload) = frame;
        let reply_payload = match op {
            OP_PROBE_DEVICE => exec.doctor_json().into_bytes(),
            OP_SCREEN_TASKS => match decode_screen_request(&payload) {
                Ok(req) => encode_screen_response(&exec.execute_screen_tasks(&req)),
                Err(e) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&STATUS_INVALID_REQUEST.to_le_bytes());
                    out.extend_from_slice(&(e.len() as u32).to_le_bytes());
                    out.extend_from_slice(e.as_bytes());
                    out
                }
            },
            OP_STOCK_CUT => match decode_stock_request(&payload) {
                Ok(req) => encode_stock_response(&exec.execute_stock_cut(&req)),
                Err(e) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&STATUS_INVALID_REQUEST.to_le_bytes());
                    out.extend_from_slice(&(e.len() as u32).to_le_bytes());
                    out.extend_from_slice(e.as_bytes());
                    out
                }
            },
            OP_FDM_BEAD => match decode_fdm_request(&payload) {
                Ok(req) => encode_fdm_response(&exec.execute_fdm_bead(&req)),
                Err(e) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&STATUS_INVALID_REQUEST.to_le_bytes());
                    out.extend_from_slice(&(e.len() as u32).to_le_bytes());
                    out.extend_from_slice(e.as_bytes());
                    out
                }
            },
            OP_FDM_NOZZLE_SCREEN => match decode_nozzle_screen_request(&payload) {
                Ok(req) => encode_nozzle_screen_response(&exec.execute_fdm_nozzle_screen(&req)),
                Err(e) => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&STATUS_INVALID_REQUEST.to_le_bytes());
                    out.extend_from_slice(&(e.len() as u32).to_le_bytes());
                    out.extend_from_slice(e.as_bytes());
                    out
                }
            },
            _ => {
                let msg = b"unknown_op";
                let mut out = Vec::new();
                out.extend_from_slice(&STATUS_INVALID_REQUEST.to_le_bytes());
                out.extend_from_slice(&(msg.len() as u32).to_le_bytes());
                out.extend_from_slice(msg);
                out
            }
        };

        if let Err(e) = write_frame(&mut writer, op, &reply_payload) {
            eprintln!("ipc_write_error: {e}");
            return ExitCode::from(4);
        }
    }
}
