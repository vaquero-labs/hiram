//! Load a pinned launcher and preset caches. Jobs cannot supply these paths.
use super::Engine;
use crate::journal::Pins;
use crate::{Result, platform, sha256};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pack {
    version: String,
    release_sha256: Option<String>,
    #[serde(default)]
    external: bool,
    launcher: String,
    launcher_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile { path: String, sha256: String }

pub(crate) const PROFILES: [&str; 3] = ["BBL.opc", "OrcaFilamentLibrary.opc", "Custom.opc"];

pub(crate) fn managed_asset() -> Result<(&'static str, &'static str)> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64" | "x86_64") =>
            Ok(("OrcaSlicer_Mac_universal_V2.5.3.dmg",
                "7bc16298bf452f6c497e639c7e87d7f91725c0758ba97828fb48282a129af7bc")),
        ("linux", "x86_64") =>
            Ok(("OrcaSlicer_Linux_AppImage_Ubuntu2404_V2.5.3.AppImage",
                "9f267beb0d6264d0326c888616d2a5a81461acb847de1c44a5a3178b3049b89a")),
        ("linux", "aarch64") =>
            Ok(("OrcaSlicer_Linux_AppImage_Ubuntu2404_aarch64_V2.5.3.AppImage",
                "c81ccb6553e92d138d3a67e887029cf82f7f68c44df7a6c9fea9eb0675f53810")),
        _ => Err("invalid_pack"),
    }
}

fn resolve(base: &Path, path: &Path) -> Result<PathBuf> {
    let path = path.canonicalize().map_err(|_| "pack_missing")?;
    if !path.starts_with(base) || !path.is_file() || path.to_string_lossy().contains(';') {
        return Err("invalid_pack");
    }
    Ok(path)
}

impl Engine {
    pub fn load(home: &Path) -> Result<Self> {
        let engine = Self::read_installed(home)?;
        platform::check_launcher(&engine.launcher)?;
        Ok(engine)
    }

    // Verify the pinned bytes again on every job. Platform trust checks run
    // once at startup, before the supervisor accepts work.
    pub(super) fn verify_installation(&self) -> Result<()> {
        if &Self::read_installed(&self.home)? != self { return Err("invalid_pack"); }
        Ok(())
    }

    pub(crate) fn read_installed(home: &Path) -> Result<Self> {
        let engine = Self::read_pack(home)?;
        let bin = home.join("bin/orcaslicer").canonicalize().map_err(|_| "pack_missing")?;
        if bin != engine.launcher { return Err("invalid_pack"); }
        Ok(engine)
    }

    // Installation must validate a staged pack before publishing its launcher link.
    pub(crate) fn read_pack(home: &Path) -> Result<Self> {
        let folder = home.join("orca-2.5.3").canonicalize().map_err(|_| "pack_missing")?;
        let manifest = fs::read(folder.join("orca.json")).map_err(|_| "pack_missing")?;
        let pack: Pack = serde_json::from_slice(&manifest).map_err(|_| "invalid_pack")?;
        let declared = Path::new(&pack.launcher);
        let bin = folder.join(declared).canonicalize().map_err(|_| "pack_missing")?;
        let valid = if pack.external {
            // Only an explicit local installation may point outside the pack.
            pack.release_sha256.is_none() && declared.is_absolute() && declared == bin
        } else {
            pack.release_sha256.as_deref() == Some(managed_asset()?.1) && declared.is_relative() &&
                bin.starts_with(&folder)
        };
        if !valid || pack.version != "2.5.3" || bin.to_string_lossy().contains(';') ||
            platform::installed_digest(&bin)? != pack.launcher_sha256 {
            return Err("invalid_pack");
        }
        let bytes = fs::read(folder.join("profiles.json")).map_err(|_| "profile_unapproved")?;
        let list: [Profile; 3] = serde_json::from_slice(&bytes).map_err(|_| "profile_unapproved")?;
        let mut profiles = Vec::new();
        for (index, entry) in list.into_iter().enumerate() {
            let path = resolve(&folder, &folder.join(entry.path))?;
            let expected = PROFILES[index];
            if platform::installed_digest(&path)? != entry.sha256 ||
                path.file_name().and_then(|p|p.to_str()) != Some(expected) {
                return Err("profile_unapproved");
            }
            profiles.push(path);
        }
        let exe = std::env::current_exe().map_err(|_| "worker_mismatch")?;
        let pins = Pins {
            worker_sha256: platform::installed_digest(&exe).map_err(|_| "worker_mismatch")?,
            pack_sha256: sha256(&manifest),
            profiles_sha256: sha256(&bytes),
        };
        Ok(Self { home: home.to_owned(), launcher: bin, external: pack.external, profiles, pins })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::Scratch;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    #[test]
    fn external_cli_is_bound_to_its_path_and_digest() {
        let home = std::env::temp_dir().join(platform::random_id().unwrap());
        fs::create_dir(&home).unwrap();
        let _guard = Scratch(home.clone());
        let home = home.canonicalize().unwrap();
        let pack = home.join("orca-2.5.3");
        fs::create_dir(&pack).unwrap();
        fs::create_dir(home.join("bin")).unwrap();
        let cli = home.join("host-cli");
        let link = home.join("bin/orcaslicer");
        fs::write(&cli, b"test bytes").unwrap();
        symlink(&cli, &link).unwrap();
        let mut metadata = json!({"version":"2.5.3","external":true,"launcher":cli,
                                  "launcherSha256":sha256(b"test bytes")});
        let profiles = ["BBL.opc","OrcaFilamentLibrary.opc","Custom.opc"].map(|name| {
            fs::write(pack.join(name), name).unwrap();
            json!({"path":name,"sha256":sha256(name.as_bytes())})
        });
        fs::write(pack.join("profiles.json"), json!(profiles).to_string()).unwrap();
        fs::write(pack.join("orca.json"), metadata.to_string()).unwrap();
        let engine = Engine::read_installed(&home).unwrap();
        assert_eq!(engine.launcher, cli);
        // No attempt to launch a fixture. Executability is checked at startup.
        assert!(matches!(Engine::load(&home), Err("engine_unavailable")));
        fs::write(&cli, b"changed").unwrap();
        assert!(matches!(Engine::read_installed(&home), Err("invalid_pack")));
        fs::write(&cli, b"test bytes").unwrap();
        let other = home.join("other-cli");
        fs::copy(&cli, &other).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(&other, &link).unwrap();
        assert!(matches!(Engine::read_installed(&home), Err("invalid_pack")));
        metadata["launcher"] = json!(other);
        metadata["external"] = json!(false);
        metadata["releaseSha256"] = json!(managed_asset().map(|a| a.1).unwrap_or("unsupported"));
        fs::write(pack.join("orca.json"), metadata.to_string()).unwrap();
        assert!(matches!(Engine::read_installed(&home), Err("invalid_pack")));
    }
}
