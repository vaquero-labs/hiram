include!("asset.rs");
fn main() {
    println!("cargo:rerun-if-env-changed=HIRAM_ORCA_EMBED_IMAGE");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(embedded_engine)");
    println!("cargo:rerun-if-changed=images.sha256");
    println!("cargo:rerun-if-changed=asset.rs");
    let target = asset(
        &std::env::var("CARGO_CFG_TARGET_OS").unwrap(),
        &std::env::var("CARGO_CFG_TARGET_ARCH").unwrap(),
    );
    let requested = std::env::var_os("HIRAM_ORCA_EMBED_IMAGE");
    let cached = target.is_some_and(|(name, _)| std::path::Path::new("vendor").join(name).is_file());
    if requested.is_some() || (std::env::var("PROFILE").unwrap() == "release" && cached) {
        let input = requested.unwrap_or_else(|| "vendored".into());
        let (name, digest) = target.expect("unsupported engine target");
        let path = if input == "vendored" { std::path::Path::new("vendor").join(name) } else { input.into() };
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
                && String::from_utf8_lossy(&result.stdout).split_whitespace().next() == Some(digest),
            "invalid embedded OrcaSlicer image"
        );
        let path = std::fs::canonicalize(path).expect("Cannot open HIRAM_ORCA_EMBED_IMAGE");
        let path = path.to_str().expect("Image path must be UTF-8");
        assert!(!path.contains(['\r', '\n']), "Invalid image path");
        println!("cargo:rerun-if-changed={path}");
        println!("cargo:rustc-env=HIRAM_ORCA_EMBED_PATH={path}");
        println!("cargo:rustc-cfg=embedded_engine");
    }
}
