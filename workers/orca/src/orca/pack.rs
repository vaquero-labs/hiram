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

include!("../../asset.rs");

pub(crate) fn managed_asset() -> Result<(&'static str, &'static str)> {
    asset(std::env::consts::OS,std::env::consts::ARCH).ok_or("invalid_pack")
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
        let (engine, launcher_sha256) = Self::read_installed_with_digest(home)?;
        let _ = platform::check_launcher_cached_with_stats(home, &engine.launcher, &launcher_sha256)?;
        Ok(engine)
    }

    pub fn trust_diagnostics(&self) -> Option<platform::TrustDiagnostics> {
        platform::last_trust_diagnostics()
    }

    // Verify the pinned bytes again on every job. Platform trust checks run
    // once at startup (cached across identical stat/CodeResources fingerprints),
    // and large immutable installation files use stat-validated digest caching.
    pub(super) fn verify_installation(&self) -> Result<()> {
        if &Self::read_installed(&self.home)? != self { return Err("invalid_pack"); }
        Ok(())
    }

    pub(crate) fn read_installed(home: &Path) -> Result<Self> {
        Ok(Self::read_installed_with_digest(home)?.0)
    }

    fn read_installed_with_digest(home: &Path) -> Result<(Self, String)> {
        let (engine, launcher_sha256) = Self::read_pack_with_digest(home)?;
        let bin = home.join("bin/orcaslicer").canonicalize().map_err(|_| "pack_missing")?;
        if bin != engine.launcher { return Err("invalid_pack"); }
        Ok((engine, launcher_sha256))
    }

    // Installation must validate a staged pack before publishing its launcher link.
    pub(crate) fn read_pack(home: &Path) -> Result<Self> {
        Ok(Self::read_pack_with_digest(home)?.0)
    }

    fn read_pack_with_digest(home: &Path) -> Result<(Self, String)> {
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
        let launcher_digest = platform::installed_digest_cached(&bin)?;
        if !valid || pack.version != "2.5.3" || bin.to_string_lossy().contains(';') ||
            launcher_digest != pack.launcher_sha256 {
            return Err("invalid_pack");
        }
        // When a Linux `pack-manifest.v2.json` is present alongside `orca.json`, verify
        // the complete extracted AppDir tree (usr/bin/orca-slicer, .so libs, bundled Python).
        let manifest_v2_path = folder.join("pack-manifest.v2.json");
        if manifest_v2_path.is_file() {
            let v2_bytes = fs::read(&manifest_v2_path).map_err(|_| "invalid_pack")?;
            let v2: platform::pin_fs::PackManifestV2 =
                serde_json::from_slice(&v2_bytes).map_err(|_| "invalid_pack")?;
            platform::pin_fs::verify_pack_manifest_v2(&folder, &v2)?;
        }
        let bytes = fs::read(folder.join("profiles.json")).map_err(|_| "profile_unapproved")?;
        let list: [Profile; 3] = serde_json::from_slice(&bytes).map_err(|_| "profile_unapproved")?;
        let mut profiles = Vec::new();
        for (index, entry) in list.into_iter().enumerate() {
            let path = resolve(&folder, &folder.join(entry.path))?;
            let expected = PROFILES[index];
            if platform::installed_digest_cached(&path)? != entry.sha256 ||
                path.file_name().and_then(|p|p.to_str()) != Some(expected) {
                return Err("profile_unapproved");
            }
            profiles.push(path);
        }
        let exe = std::env::current_exe().map_err(|_| "worker_mismatch")?;
        let pins = Pins {
            worker_sha256: platform::installed_digest_cached(&exe).map_err(|_| "worker_mismatch")?,
            pack_sha256: sha256(&manifest),
            profiles_sha256: sha256(&bytes),
        };
        Ok((
            Self { home: home.to_owned(), launcher: bin, external: pack.external, profiles, pins },
            launcher_digest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    #[test]
    fn external_cli_is_bound_to_its_path_and_digest() {
        let scratch = platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let home = scratch.path().canonicalize().unwrap();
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
