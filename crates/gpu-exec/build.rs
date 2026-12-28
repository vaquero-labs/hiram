use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=native/metal_shim.h");
    println!("cargo:rerun-if-changed=native/metal_shim.mm");
    println!("cargo:rerun-if-changed=shaders/tridexel.metal");
    println!("cargo:rerun-if-changed=shaders/fdm_bead.metal");
    println!("cargo:rerun-if-env-changed=CXX");
    println!("cargo:rerun-if-env-changed=AR");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let cxx = env::var("CXX").unwrap_or_else(|_| "clang++".to_owned());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_owned());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR unset"));

    let obj = out.join("metal_shim.o");
    let mut cmd = Command::new(&cxx);
    cmd.args([
        "-std=c++17",
        "-ObjC++",
        "-fobjc-arc",
        "-O2",
        "-fPIC",
        "-Wall",
        "-Wextra",
        "-Inative",
        "-c",
        "native/metal_shim.mm",
        "-o",
    ])
    .arg(&obj);

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {cxx} for metal_shim.mm: {e}"));
    assert!(status.success(), "failed compiling native/metal_shim.mm");

    let lib = out.join("libhiram_metal_shim.a");
    let _ = std::fs::remove_file(&lib);
    let status = Command::new(&ar)
        .arg("rcs")
        .arg(&lib)
        .arg(&obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {ar}: {e}"));
    assert!(status.success(), "failed archiving libhiram_metal_shim.a");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=hiram_metal_shim");
    println!("cargo:rustc-link-lib=c++");
    println!("cargo:rustc-link-lib=framework=Metal");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
