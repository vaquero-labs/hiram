use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_NATIVE_OCCT").is_none() {
        return;
    }
    println!("cargo:rerun-if-changed=native");
    println!("cargo:rerun-if-env-changed=HIRAM_OCCT_STRICT_FP");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=CXX");
    println!("cargo:rerun-if-env-changed=AR");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let cache = out.ancestors().nth(4).unwrap().join("native");
    // Cargo can build debug and release concurrently against this cache.
    fs::create_dir_all(&cache).unwrap();
    let guard = fs::File::options().create(true).append(true).open(cache.join("occt.lock")).unwrap();
    guard.lock().expect("cannot lock OCCT build cache");
    let status = Command::new("sh")
        .arg("native/build.sh")
        .arg(cache)
        .arg(&out)
        .status()
        .expect("Cannot build bundled OCCT");
    assert!(status.success(), "native OCCT build failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=hiram_step");
    let libs = fs::read_to_string(out.join("libraries")).unwrap();
    let mut paths: Vec<_> = libs.lines().map(std::path::Path::new).collect();
    paths.sort();
    println!("cargo:rustc-link-search=native={}", paths[0].parent().unwrap().display());
    for lib in paths {
        let name = lib.file_stem().unwrap().to_str().unwrap().strip_prefix("lib").unwrap();
        println!("cargo:rustc-link-lib=static={name}");
    }
    match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "macos" => {
            println!("cargo:rustc-link-lib=c++");
            println!("cargo:rustc-link-lib=framework=Foundation");
        }
        "linux" => println!("cargo:rustc-link-lib=stdc++"),
        _ => panic!("unsupported OCCT target"),
    }
}
