//! One executable, with unified API server/clients, isolated worker processes,
//! and legacy argv[0] aliases.
use serde_json::{Value, json};
use std::{
    env,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[cfg(all(feature = "commercial", any(embedded_orca, embedded_engine)))]
compile_error!(
    "The `commercial` Cargo feature cannot be combined with an embedded OrcaSlicer image (AGPL-3.0-only)."
);

const HELP: &str = "Hiram · local manufacturing toolchain

  hiram serve [options]       Start authenticated loopback REST API over local workers
  hiram api <M> <PATH>        Send authenticated API discovery or raw requests
  hiram file <command>        Analyze, measure (volume/area/mass/center-of-mass), or convert CAD files
  hiram fdm <command>         Slice 3MF plates or independently verify FDM G-code/packages via API
  hiram mcp serve             Run scoped stdio JSON-RPC MCP tool server
  hiram orca <command>        Direct Orca worker (demo, slice, doctor, serve, verify, verify-v2)
  hiram cam <command>         Direct CAM worker (demo, doctor, serve, analyze-v2, verify, verify-v2, notices, inventory)
  hiram cam verify <cmd>      Verify NC v1 programs (worker serve/doctor or API --program)
  hiram cam verify-v2 <cmd>   Verify NC v2 programs (worker serve/doctor or API --program)
  hiram inventory [--json]    Show exact linked/embedded artifact inventory and license metadata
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

fn build_inventory() -> Value {
    let has_occt = cfg!(feature = "native-occt");
    let has_orca = cfg!(feature = "orca");
    let commercial = cfg!(feature = "commercial");
    let occt_link_mode = hiram_cam_contract::notices::occt_link_mode();

    #[cfg(feature = "orca")]
    let (flavor, embedded_image) = (
        hiram_orca::tools::build_flavor(),
        hiram_orca::tools::embedded_image_info().map(|(name, sha, bytes)| {
            json!({
                "name": name,
                "sha256": sha,
                "bytes": bytes,
                "license": "AGPL-3.0-only",
            })
        }),
    );
    #[cfg(not(feature = "orca"))]
    let (flavor, embedded_image): (&'static str, Option<Value>) = ("cam-only", None);

    let mut fixtures = vec!["nist_ftc_09_asme1_rd.stp", "box.step", "pair.step"];
    if has_orca {
        fixtures.extend(["baseline.3mf", "reinforced.3mf", "box.3mf", "lid.stl"]);
    }

    let mut components = vec![
        json!({"name": "hiram-gateway", "kind": "workspace_crate", "license": env!("CARGO_PKG_LICENSE")}),
        json!({"name": "hiram-wire", "kind": "workspace_crate", "license": env!("CARGO_PKG_LICENSE")}),
        json!({"name": "hiram-runtime", "kind": "workspace_crate", "license": env!("CARGO_PKG_LICENSE")}),
        json!({"name": "hiram-cam", "kind": "workspace_crate", "license": env!("CARGO_PKG_LICENSE")}),
    ];
    if has_orca {
        components.push(json!({
            "name": "hiram-orca",
            "kind": "workspace_crate",
            "license": env!("CARGO_PKG_LICENSE"),
        }));
    }
    if has_occt {
        components.push(json!({
            "name": "occt-8.0.1",
            "kind": "native_library",
            "linkMode": occt_link_mode,
            "license": "LGPL-2.1-only WITH OCCT-exception-1.0",
        }));
    }
    if embedded_image.is_some() {
        components.push(json!({
            "name": "orcaslicer-2.5.3",
            "kind": "embedded_image",
            "license": "AGPL-3.0-only",
        }));
    }

    json!({
        "artifact": "hiram",
        "version": env!("CARGO_PKG_VERSION"),
        "license": env!("CARGO_PKG_LICENSE"),
        "flavor": flavor,
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "commercial": commercial,
        "has_occt": has_occt,
        "has_orca": has_orca,
        "linksOcct": has_occt,
        "occtLinkMode": if has_occt { occt_link_mode } else { "none" },
        "linksOrca": has_orca,
        "linksLibarchive": false,
        "linksRoxmltree": has_orca,
        "embedsNistFtc09": true,
        "embedsOrcaImage": embedded_image.is_some(),
        "embeddedImage": embedded_image,
        "embeddedFixtures": fixtures,
        "components": components,
    })
}

fn main() -> ExitCode {
    #[cfg(all(feature = "commercial", feature = "orca"))]
    if hiram_orca::tools::embedded_image_info().is_some() {
        eprintln!("hiram: refusing to run commercial-flagged build with embedded OrcaSlicer image");
        return ExitCode::from(2);
    }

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
        Some("inventory") => {
            let argv = match collect_utf8(args) {
                Ok(v) => v,
                Err(code) => return code,
            };
            let valid = match argv.as_slice() {
                [] => true,
                [flag] if flag == "--json" => true,
                _ => false,
            };
            if !valid {
                eprintln!("Usage: hiram inventory [--json]");
                return ExitCode::from(2);
            }
            println!("{}", serde_json::to_string_pretty(&build_inventory()).unwrap());
            return ExitCode::SUCCESS;
        }
        Some("perf") if args.len() == 0 => {
            print!("{}", include_str!("performance.txt"));
            return ExitCode::SUCCESS;
        }
        Some("notices") if args.len() == 0 => {
            #[cfg(feature = "orca")]
            {
                if cfg!(feature = "native-occt") {
                    println!(
                        "{}\n{}\n{}",
                        include_str!("../LICENSE"),
                        include_str!("../workers/cam/native/LICENSE_LGPL_21.txt"),
                        include_str!("../workers/cam/native/OCCT_LGPL_EXCEPTION.txt")
                    );
                } else {
                    println!("{}", include_str!("../LICENSE"));
                }
                return hiram_orca::cli::entry(
                    vec!["notices".into()],
                    hiram_orca::tools::Layout::Unified,
                );
            }
            #[cfg(not(feature = "orca"))]
            {
                print!(
                    "{}",
                    hiram_cam_contract::notices::render_full_notices_with_flags(
                        cfg!(feature = "native-occt"),
                        hiram_cam_contract::notices::occt_link_mode(),
                        env!("CARGO_PKG_LICENSE"),
                    )
                );
                return ExitCode::SUCCESS;
            }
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
        #[cfg(feature = "orca")]
        {
            return hiram_orca::cli::entry(argv, hiram_orca::tools::Layout::Unified);
        }
        #[cfg(not(feature = "orca"))]
        {
            eprintln!("hiram: built without `orca` feature");
            return ExitCode::from(2);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_level_inventory_reports_accurate_components_license_and_flags() {
        let inv = build_inventory();
        assert_eq!(inv["artifact"], "hiram");
        assert_eq!(inv["license"], "AGPL-3.0-only");
        assert_eq!(inv["has_occt"], cfg!(feature = "native-occt"));
        assert_eq!(inv["has_orca"], cfg!(feature = "orca"));
        assert_eq!(inv["linksOcct"], cfg!(feature = "native-occt"));
        assert_eq!(inv["linksOrca"], cfg!(feature = "orca"));
        assert_eq!(inv["linksLibarchive"], false);
        assert_eq!(inv["embedsNistFtc09"], true);
        let comps = inv["components"].as_array().unwrap();
        assert!(comps.iter().any(|c| c["name"] == "hiram-cam"));
        assert_eq!(comps.iter().any(|c| c["name"] == "hiram-orca"), cfg!(feature = "orca"));
        assert_eq!(comps.iter().any(|c| c["name"] == "occt-8.0.1"), cfg!(feature = "native-occt"));
    }
}
