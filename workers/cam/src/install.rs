//! Install the reviewed Apple silicon pack into a new private directory.
//! No downloads are possible from the worker service or its job requests.
use super::{Engine, Scratch};
use hiram_runtime::{Result, journal::private_dir, platform::installed_digest};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const PACK: &str = "occt-8.0.1-python-3.12.16-arm64";
include!("assets.rs");

#[cfg(embedded_cam)]
const EMBEDDED: Option<[&[u8]; 3]> = Some([
    include_bytes!(env!("HIRAM_CAM_ASSET_0")),
    include_bytes!(env!("HIRAM_CAM_ASSET_1")),
    include_bytes!(env!("HIRAM_CAM_ASSET_2")),
]);
#[cfg(not(embedded_cam))]
const EMBEDDED: Option<[&[u8]; 3]> = None;

pub(super) fn python(home: &Path) -> PathBuf {
    home.join("packs").join(PACK).join("bin/python3.12")
}

fn checked(cmd: &mut Command) -> Result<()> {
    let ok =
        cmd.env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::null()).status().is_ok_and(|s| s.success());
    if ok { Ok(()) } else { Err("pack_install_failed") }
}

fn fetch(
    stage: &Path,
    from: Option<&Path>,
    url: &str,
    expected: &str,
    embedded: Option<&[u8]>,
) -> Result<PathBuf> {
    let name = archive_name(url);
    let path = stage.join(&name);
    if let Some(src) = from {
        fs::copy(src.join(name), &path).map_err(|_| "pack_missing")?;
    } else if let Some(bytes) = embedded {
        fs::write(&path, bytes).map_err(|_| "storage_pressure")?;
    } else {
        checked(
            Command::new("/usr/bin/curl")
                .args([
                    "-q",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "30",
                    "--max-time",
                    "900",
                    "-fsSL",
                    "-o",
                ])
                .arg(&path)
                .arg(url),
        )?;
    }
    if installed_digest(&path)? != expected {
        return Err("pack_digest_mismatch");
    }
    Ok(path)
}

pub(super) fn run(home: &Path, from: Option<&Path>) -> Result<Engine> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Err("use_external_cam_python");
    }
    if std::env::var_os("HIRAM_CAM_PYTHON").is_some() {
        return Err("unset_HIRAM_CAM_PYTHON_to_install");
    }
    let packs = home.join("packs");
    private_dir(&packs)?;
    let target = packs.join(PACK);
    if target.try_exists().map_err(|_| "bad_spool")? {
        private_dir(&target)?;
        return Engine::load(home, false);
    }
    let stage = Scratch::new(&packs)?;
    let python = stage.path().join("python");
    let libs = python.join("lib/python3.12/site-packages");
    for (i, (url, hash)) in ARTIFACTS.into_iter().enumerate() {
        let archive = fetch(stage.path(), from, url, hash, EMBEDDED.map(|a| a[i]))?;
        let destination = if i == 0 { stage.path() } else { &libs };
        // macOS ships bsdtar. These purelib wheels have no relocation hooks.
        checked(Command::new("/usr/bin/tar").arg("-xf").arg(archive).arg("-C").arg(destination))?;
    }
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&python, fs::Permissions::from_mode(0o700)).map_err(|_| "storage_pressure")?;
    let probe = Engine::probe(home, python.join("bin/python3.12"), false)?;
    fs::rename(&python, target).map_err(|_| "pack_install_failed")?;
    let engine = Engine::load(home, false)?;
    if engine.pins != probe.pins {
        return Err("pack_digest_mismatch");
    }
    Ok(engine)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_extract_a_changed_package() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let name = Path::new("sample.whl");
        fs::write(dir.path().join(name), b"invalid").unwrap();
        let stage = Scratch::new(dir.path()).unwrap();
        assert_eq!(
            fetch(stage.path(), Some(dir.path()), "https://example.invalid/sample.whl", ARTIFACTS[1].1, None)
                .unwrap_err(),
            "pack_digest_mismatch"
        );
    }
}
