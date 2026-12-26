// Optional offline build. Keep the normal binary small and independent of local downloads.
fn main() {
    println!("cargo:rerun-if-env-changed=ORCA_WORKER_EMBED_IMAGE");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(embedded_engine)");
    if let Some(path) = std::env::var_os("ORCA_WORKER_EMBED_IMAGE") {
        let path = std::fs::canonicalize(path).expect("Cannot open ORCA_WORKER_EMBED_IMAGE");
        let path = path.to_str().expect("Image path must be UTF-8");
        assert!(!path.contains(['\r', '\n']), "Invalid image path");
        println!("cargo:rerun-if-changed={path}");
        println!("cargo:rustc-env=ORCA_WORKER_EMBED_PATH={path}");
        println!("cargo:rustc-cfg=embedded_engine");
    }
}
