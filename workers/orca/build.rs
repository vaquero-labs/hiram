include!("asset.rs");
include!("embed_policy.rs");

fn main() {
    println!("cargo:rerun-if-env-changed=HIRAM_ORCA_EMBED_IMAGE");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=embed_policy.rs");
    println!("cargo:rustc-check-cfg=cfg(embedded_engine)");
    println!("cargo:rerun-if-changed=images.sha256");
    println!("cargo:rerun-if-changed=asset.rs");

    let target = asset(
        &std::env::var("CARGO_CFG_TARGET_OS").unwrap(),
        &std::env::var("CARGO_CFG_TARGET_ARCH").unwrap(),
    );
    let raw = match std::env::var_os("HIRAM_ORCA_EMBED_IMAGE") {
        None => None,
        Some(v) => Some(v.into_string().expect("HIRAM_ORCA_EMBED_IMAGE must be valid UTF-8")),
    };
    let request = resolve_embed_request(raw.as_deref())
        .unwrap_or_else(|msg| panic!("{msg}"));

    match request {
        EmbedRequest::Slim => {
            // Explicitly slim: never auto-embed even if a cached installer image exists under vendor/.
            println!("cargo:rustc-env=HIRAM_ORCA_BUILD_FLAVOR=slim");
        }
        EmbedRequest::Vendored | EmbedRequest::ExplicitPath(_) => {
            let (name, digest) = target.expect("unsupported engine target");
            let path = match request {
                EmbedRequest::Vendored => std::path::Path::new("vendor").join(name),
                EmbedRequest::ExplicitPath(p) => std::path::PathBuf::from(p),
                EmbedRequest::Slim => unreachable!(),
            };
            let mut cmd = if cfg!(target_os = "macos") {
                let mut cmd = std::process::Command::new("shasum");
                cmd.args(["-a", "256"]);
                cmd
            } else {
                std::process::Command::new("sha256sum")
            };
            let result = cmd.arg(&path).output().expect("Cannot hash OrcaSlicer");
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).split_whitespace().next()
                        == Some(digest),
                "invalid embedded OrcaSlicer image"
            );
            let canonical =
                std::fs::canonicalize(&path).expect("Cannot open HIRAM_ORCA_EMBED_IMAGE");
            let canonical = canonical.to_str().expect("Image path must be UTF-8");
            assert!(!canonical.contains(['\r', '\n']), "Invalid image path");
            println!("cargo:rerun-if-changed={canonical}");
            println!("cargo:rustc-env=HIRAM_ORCA_BUILD_FLAVOR=embedded");
            println!("cargo:rustc-env=HIRAM_ORCA_EMBED_NAME={name}");
            println!("cargo:rustc-env=HIRAM_ORCA_EMBED_SHA256={digest}");
            println!("cargo:rustc-env=HIRAM_ORCA_EMBED_PATH={canonical}");
            println!("cargo:rustc-cfg=embedded_engine");
        }
    }
}
