// The reviewed file list is common to the downloader and local offline builds.
include!("src/assets.rs");

fn main() {
    println!("cargo:rerun-if-env-changed=HIRAM_CAM_EMBED_DIR");
    println!("cargo:rerun-if-changed=src/assets.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(embedded_cam)");
    let Some(dir) = std::env::var_os("HIRAM_CAM_EMBED_DIR") else { return };
    let dir = std::fs::canonicalize(dir).expect("Cannot open HIRAM_CAM_EMBED_DIR");
    assert_eq!(std::env::var("TARGET").unwrap(), "aarch64-apple-darwin");
    for (i, (url, _)) in ARTIFACTS.into_iter().enumerate() {
        let path = dir.join(archive_name(url));
        let path = path.to_str().expect("Asset path must be UTF-8");
        assert!(!path.contains(['\r', '\n']), "Invalid asset path");
        println!("cargo:rerun-if-changed={path}");
        println!("cargo:rustc-env=HIRAM_CAM_ASSET_{i}={path}");
    }
    println!("cargo:rustc-cfg=embedded_cam");
}
