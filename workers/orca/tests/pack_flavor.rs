//! Integration tests for PACK (FR-LIC-1, FR-OS-1, G1):
//! - Explicit slim vs offline-embedded build policy (cached images cannot flip flavor)
//! - Deterministic content inventory (`inventory` command + API)
//! - Per-artifact accurate `notices` (`hiram-orca notices` never over-declares OCCT or NIST FTC 09)
//! - Absent-pack, slim offline installation, external CLI pinning, and slim `package` rejection.

use hiram_orca::{
    sha256,
    tools::{
        EmbedRequest, Layout, build_flavor, content_inventory, embedded_image_info, render_notices,
        resolve_embed_request,
    },
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const EXE: &str = env!("CARGO_BIN_EXE_hiram-orca");
const PRESETS: [&str; 3] = ["BBL.opc", "OrcaFilamentLibrary.opc", "Custom.opc"];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hiram-orca-pack-{tag}-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(EXE);
        cmd.env_clear()
            .env("HOME", &self.0)
            .env("HIRAM_HOME", self.0.join(".hiram"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.0);
        cmd
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn embed_policy_is_strictly_explicit_and_rejects_ambiguous_values() {
    // Unset and explicit slim values MUST always select Slim (never silently auto-embed).
    for val in [None, Some(""), Some("none"), Some("NONE"), Some("slim"), Some("SLIM"), Some("0"), Some("false")] {
        assert_eq!(resolve_embed_request(val), Ok(EmbedRequest::Slim), "val={val:?}");
    }

    // Explicit vendored or file path selects embedded mode.
    assert_eq!(resolve_embed_request(Some("vendored")), Ok(EmbedRequest::Vendored));
    assert_eq!(resolve_embed_request(Some("VENDORED")), Ok(EmbedRequest::Vendored));
    assert_eq!(
        resolve_embed_request(Some("/opt/images/OrcaSlicer.dmg")),
        Ok(EmbedRequest::ExplicitPath("/opt/images/OrcaSlicer.dmg"))
    );

    // Ambiguous truthy/auto flags fail closed instead of guessing.
    for ambiguous in ["auto", "AUTO", "true", "TRUE", "1"] {
        assert!(resolve_embed_request(Some(ambiguous)).is_err(), "expected error for {ambiguous:?}");
    }

    // Verify build.rs itself no longer auto-embeds based on cached files in vendor/.
    let build_rs = include_str!("../build.rs");
    assert!(
        !build_rs.contains("PROFILE"),
        "build.rs must not branch on PROFILE to silently auto-embed cached vendor images"
    );
}

#[test]
fn inventory_and_binary_flavor_reflect_slim_vs_embedded_accurately() {
    let temp = TempDir::new("inventory");
    let out = temp.cmd().arg("inventory").output().unwrap();
    assert!(
        out.status.success(),
        "inventory failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cli_inv: Value = serde_json::from_slice(&out.stdout).unwrap();
    let api_inv = content_inventory(Layout::Separate);
    assert_eq!(cli_inv, api_inv);
    assert_eq!(cli_inv["artifact"], "hiram-orca");
    assert_eq!(cli_inv["license"], "AGPL-3.0-only");
    assert_eq!(cli_inv["linksOcct"], false);
    assert_eq!(cli_inv["embedsNistFtc09"], false);
    assert_eq!(cli_inv["linksLibarchive"], false);
    assert_eq!(cli_inv["flavor"], build_flavor());

    if embedded_image_info().is_none() {
        assert_eq!(build_flavor(), "slim");
        assert_eq!(cli_inv["embedsOrcaImage"], false);
        assert!(cli_inv["embeddedImage"].is_null());
        // Slim hiram-orca binary must NOT embed the ~348 MiB OrcaSlicer DMG/AppImage!
        let bin_bytes = fs::metadata(EXE).unwrap().len();
        assert!(
            bin_bytes < 64 * 1024 * 1024,
            "slim hiram-orca binary unexpectedly huge ({bin_bytes} bytes)"
        );
    } else {
        assert_eq!(build_flavor(), "embedded");
        assert_eq!(cli_inv["embedsOrcaImage"], true);
        assert!(cli_inv["embeddedImage"]["sha256"].as_str().is_some_and(|s| s.len() == 64));
    }

    // Unified layout inventory accurately declares OCCT & NIST FTC 09 without changing flavor.
    let unified = content_inventory(Layout::Unified);
    assert_eq!(unified["artifact"], "hiram");
    assert_eq!(unified["linksOcct"], true);
    assert_eq!(unified["embedsNistFtc09"], true);
    assert_eq!(unified["linksLibarchive"], false);
    assert_eq!(unified["flavor"], build_flavor());
}

#[test]
fn per_artifact_notices_do_not_over_declare_occt_or_embedded_images() {
    let temp = TempDir::new("notices");

    // 1. Standalone `hiram-orca notices` (Layout::Separate) MUST NOT declare OCCT or NIST FTC 09!
    let out = temp.cmd().arg("notices").output().unwrap();
    assert!(out.status.success());
    let orca_notices = String::from_utf8(out.stdout).unwrap();
    assert_eq!(orca_notices, render_notices(Layout::Separate));
    assert!(orca_notices.contains("Artifact: hiram-orca"));
    assert!(orca_notices.contains("AGPL-3.0-only"));
    assert!(orca_notices.contains("3MF Consortium"));
    assert!(orca_notices.contains("Gleinkaa"));
    assert!(orca_notices.contains("Hiram Rust dependency notices"));
    assert!(orca_notices.contains("roxmltree 0.20.0"));
    assert!(
        !orca_notices.contains("Open CASCADE")
            && !orca_notices.contains("OCCT")
            && !orca_notices.contains("LGPL-2.1")
            && !orca_notices.contains("NIST FTC 09"),
        "standalone hiram-orca notices must not over-declare OCCT or NIST FTC 09"
    );

    if embedded_image_info().is_none() {
        assert!(orca_notices.contains("This slim build embeds no OrcaSlicer binary or installer image"));
        assert!(!orca_notices.contains("embeds the pinned OrcaSlicer 2.5.3 distribution"));
    } else {
        assert!(orca_notices.contains("embeds the pinned OrcaSlicer 2.5.3 distribution"));
    }

    // 2. Unified `hiram` notices (Layout::Unified) MUST declare OCCT 8.0.1 and NIST FTC 09.
    let unified_notices = render_notices(Layout::Unified);
    assert!(unified_notices.contains("Artifact: hiram "));
    assert!(unified_notices.contains("Open CASCADE Technology 8.0.1"));
    assert!(unified_notices.contains("LGPL-2.1"));
    assert!(unified_notices.contains("NIST FTC 09"));
    assert!(unified_notices.contains("Hiram Rust dependency notices"));

    // 3. `hiram-orca prepare` writes accurate standalone NOTICES.txt (zero false OCCT claim).
    let prep = temp.cmd().args(["prepare", "examples"]).output().unwrap();
    assert!(prep.status.success());
    let written = fs::read_to_string(temp.0.join("examples/NOTICES.txt")).unwrap();
    assert!(!written.contains("Open CASCADE"));
    assert!(written.contains("3MF Consortium"));
    assert!(written.contains("Gleinkaa"));
}

#[test]
fn slim_absent_pack_and_offline_external_install_behave_cleanly() {
    let temp = TempDir::new("absent");

    // 1. With no installed pack, `doctor` fails cleanly with `pack_missing` (exit code 4).
    let doc = temp.cmd().arg("doctor").output().unwrap();
    assert_eq!(doc.status.code(), Some(4));
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["ok"], false);
    assert_eq!(doc_json["error"]["code"], "pack_missing");

    // 2. On slim builds, `install --offline` without --from-file / HIRAM_ORCA_CLI fails cleanly
    //    without touching the network or leaving a partial pack directory, and `package` fails closed.
    if embedded_image_info().is_none() {
        let offline = temp.cmd().args(["install", "--offline", "--engine-only"]).output().unwrap();
        assert!(!offline.status.success());
        let err = String::from_utf8_lossy(&offline.stderr);
        assert!(
            err.contains("Slim build") && err.contains("--from-file"),
            "unexpected offline slim error: {err}"
        );
        assert!(!temp.0.join(".hiram/orca/orca-2.5.3").exists());

        let pkg = temp.cmd().args(["package", "dist-out"]).output().unwrap();
        assert!(!pkg.status.success());
        let pkg_err = String::from_utf8_lossy(&pkg.stderr);
        assert!(
            pkg_err.contains("HIRAM_ORCA_EMBED_IMAGE=vendored") || pkg_err.contains("Slim build"),
            "unexpected slim package error: {pkg_err}"
        );
        assert!(!temp.0.join("dist-out").exists());
    }

    // 3. Offline external CLI enrollment succeeds cleanly on a slim build and reports flavor metadata.
    let bin_dir = temp.0.join("ext/bin");
    let prof_dir = temp.0.join("ext/resources/profiles");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&prof_dir).unwrap();
    for name in PRESETS {
        fs::write(prof_dir.join(name), name).unwrap();
    }
    let ext_cli = bin_dir.join("orca-slicer");
    fs::copy(EXE, &ext_cli).unwrap();
    let ext_hash = sha256(&fs::read(&ext_cli).unwrap());

    let inst = temp
        .cmd()
        .env("HIRAM_ORCA_CLI", &ext_cli)
        .env("HIRAM_ORCA_CLI_SHA256", &ext_hash)
        .args(["install", "--offline", "--engine-only"])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "external offline install failed: {} {}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_json: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_json["flavor"], build_flavor());
    assert_eq!(inst_json["engineOnly"], true);

    // Doctor now succeeds with the exact installed pins!
    let doc_ok = temp.cmd().arg("doctor").output().unwrap();
    assert!(doc_ok.status.success(), "{}", String::from_utf8_lossy(&doc_ok.stdout));
    let doc_ok_json: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(doc_ok_json["pins"], inst_json["pins"]);
}

#[test]
fn cached_vendor_image_never_silently_flips_release_build_rs_to_embedded() {
    let temp = TempDir::new("build-rs-isolation");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for file in ["build.rs", "asset.rs", "embed_policy.rs", "images.sha256"] {
        fs::copy(manifest_dir.join(file), temp.0.join(file)).unwrap();
    }
    // Plant a cached OrcaSlicer image in vendor/ matching the host release asset filename.
    let vendor = temp.0.join("vendor");
    fs::create_dir(&vendor).unwrap();
    for name in [
        "OrcaSlicer_Mac_universal_V2.5.3.dmg",
        "OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage",
        "OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage",
    ] {
        fs::write(vendor.join(name), b"cached-bogus-image-bytes").unwrap();
    }

    let build_bin = temp.0.join("build_script_bin");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compile = Command::new(&rustc)
        .args(["--edition=2024", "build.rs", "-o"])
        .arg(&build_bin)
        .current_dir(&temp.0)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "failed to compile build.rs: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run_build = |embed_env: Option<&str>| {
        let mut cmd = Command::new(&build_bin);
        cmd.current_dir(&temp.0)
            .env_remove("HIRAM_ORCA_EMBED_IMAGE")
            .env("PROFILE", "release")
            .env("CARGO_CFG_TARGET_OS", std::env::consts::OS)
            .env("CARGO_CFG_TARGET_ARCH", std::env::consts::ARCH);
        if let Some(val) = embed_env {
            cmd.env("HIRAM_ORCA_EMBED_IMAGE", val);
        }
        cmd.output().unwrap()
    };

    // 1. Unset or explicit slim under PROFILE=release with cached vendor image present -> SLIM!
    for mode in [None, Some(""), Some("none"), Some("slim")] {
        let out = run_build(mode);
        assert!(
            out.status.success(),
            "slim build.rs failed for {mode:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("cargo:rustc-env=HIRAM_ORCA_BUILD_FLAVOR=slim"), "{stdout}");
        assert!(!stdout.contains("cargo:rustc-cfg=embedded_engine"), "{stdout}");
    }

    // 2. Explicit `vendored` attempts to verify the cached image and rejects the bogus checksum!
    let vendored = run_build(Some("vendored"));
    assert!(!vendored.status.success());
    assert!(
        String::from_utf8_lossy(&vendored.stderr).contains("invalid embedded OrcaSlicer image"),
        "{}",
        String::from_utf8_lossy(&vendored.stderr)
    );

    // 3. Ambiguous `auto` fails closed!
    let auto = run_build(Some("auto"));
    assert!(!auto.status.success());
    assert!(
        String::from_utf8_lossy(&auto.stderr).contains("ambiguous HIRAM_ORCA_EMBED_IMAGE"),
        "{}",
        String::from_utf8_lossy(&auto.stderr)
    );
}
