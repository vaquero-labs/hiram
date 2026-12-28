use std::{env, fs, path::PathBuf, process::Command};

fn strip_shared_lib_name<'a>(filename: &'a str, target_os: &str) -> Option<&'a str> {
    let without_lib = filename.strip_prefix("lib")?;
    if target_os == "macos" {
        let stem = without_lib.strip_suffix(".dylib")?;
        // Handle both unversioned (`libTKDESTEP.dylib`) and versioned (`libTKDESTEP.8.0.1.dylib`) names.
        Some(stem.split('.').next().unwrap_or(stem))
    } else {
        let stem = without_lib.strip_suffix(".so").or_else(|| {
            without_lib.split_once(".so.").map(|(base, _)| base)
        })?;
        Some(stem)
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=HIRAM_OCCT_LINK");
    if env::var_os("CARGO_FEATURE_NATIVE_OCCT").is_none() {
        println!("cargo:rustc-env=HIRAM_OCCT_LINK_MODE=none");
        return;
    }
    let link_mode = env::var("HIRAM_OCCT_LINK").unwrap_or_else(|_| "static".to_owned());
    assert!(
        matches!(link_mode.as_str(), "static" | "shared"),
        "HIRAM_OCCT_LINK must be 'static' or 'shared', got '{link_mode}'"
    );
    println!("cargo:rustc-env=HIRAM_OCCT_LINK_MODE={link_mode}");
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
        .arg(&cache)
        .arg(&out)
        .env("HIRAM_OCCT_LINK", &link_mode)
        .status()
        .expect("Cannot build bundled OCCT");
    assert!(status.success(), "native OCCT build failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=hiram_step");
    let libs = fs::read_to_string(out.join("libraries")).unwrap();
    let mut paths: Vec<_> = libs
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(std::path::Path::new)
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "OCCT build emitted empty library list");
    let lib_dir = paths[0].parent().unwrap();
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    if link_mode == "static" {
        // Use `static:-bundle=` so the 4,197 OCCT object files are NOT copied into
        // `libhiram_cam_contract.rlib` (~8.9x smaller `.rlib` while linking identically).
        for lib in paths {
            let name = lib.file_stem().unwrap().to_str().unwrap().strip_prefix("lib").unwrap();
            println!("cargo:rustc-link-lib=static:-bundle={name}");
        }
    } else {
        let mut emitted = std::collections::BTreeSet::new();
        for lib in paths {
            let fname = lib.file_name().unwrap().to_str().unwrap();
            if let Some(name) = strip_shared_lib_name(fname, &target_os)
                && emitted.insert(name.to_owned())
            {
                println!("cargo:rustc-link-lib=dylib={name}");
            }
        }
        match target_os.as_str() {
            "macos" => {
                println!("cargo:rustc-link-arg=-Wl,-rpath,@loader_path/../lib/occt");
                println!("cargo:rustc-link-arg=-Wl,-rpath,@executable_path/../lib/occt");
            }
            "linux" => {
                println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../lib/occt");
            }
            _ => panic!("unsupported OCCT target"),
        }
    }
    match target_os.as_str() {
        "macos" => {
            println!("cargo:rustc-link-lib=c++");
            println!("cargo:rustc-link-lib=framework=Foundation");
        }
        "linux" => println!("cargo:rustc-link-lib=stdc++"),
        _ => panic!("unsupported OCCT target"),
    }
}
