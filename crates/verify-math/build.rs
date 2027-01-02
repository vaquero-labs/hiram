use std::env;
use std::path::PathBuf;
use std::process::Command;

const SOURCES: &[&str] = &[
    "csrc/cr_sin.c",
    "csrc/cr_cos.c",
    "csrc/cr_asin.c",
    "csrc/cr_acos.c",
    "csrc/cr_atan2.c",
    "csrc/cr_hypot.c",
    "csrc/cr_exp.c",
    "csrc/cr_ln.c",
];

fn probe_flag(cc: &str, flag: &str) -> bool {
    Command::new(cc)
        .args(["-Werror", flag, "-x", "c", "-fsyntax-only", "-"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=csrc/cr_common.h");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    for src in SOURCES {
        println!("cargo:rerun-if-changed={src}");
    }

    let cc = env::var("CC").unwrap_or_else(|_| "cc".to_owned());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_owned());
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR unset"));

    let mut fp_flags: Vec<&str> = Vec::new();
    for candidate in ["-ffp-contract=off", "-fexcess-precision=standard", "-fno-fast-math"] {
        if probe_flag(&cc, candidate) {
            fp_flags.push(candidate);
        }
    }
    assert!(
        fp_flags.contains(&"-ffp-contract=off"),
        "C compiler '{cc}' must support -ffp-contract=off for deterministic rounding"
    );
    println!("cargo:rustc-env=HIRAM_VERIFY_MATH_FP_FLAGS={}", fp_flags.join(" "));

    let mut objs = Vec::with_capacity(SOURCES.len());
    for src in SOURCES {
        let stem = std::path::Path::new(src)
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap();
        let obj = out.join(format!("{stem}.o"));
        let mut cmd = Command::new(&cc);
        cmd.args(["-std=c99", "-O2", "-fPIC", "-Wall", "-Wextra", "-Icsrc"]);
        cmd.args(&fp_flags);
        cmd.arg("-c").arg(src).arg("-o").arg(&obj);
        let status = cmd.status().unwrap_or_else(|e| panic!("failed to invoke {cc}: {e}"));
        assert!(status.success(), "failed compiling {src}");
        objs.push(obj);
    }

    let lib = out.join("libhiram_verify_math.a");
    let _ = std::fs::remove_file(&lib);
    let mut ar_cmd = Command::new(&ar);
    ar_cmd.arg("rcs").arg(&lib);
    for obj in &objs {
        ar_cmd.arg(obj);
    }
    let status = ar_cmd.status().unwrap_or_else(|e| panic!("failed to invoke {ar}: {e}"));
    assert!(status.success(), "failed archiving libhiram_verify_math.a");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=hiram_verify_math");
}
