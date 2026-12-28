//! Stage on the destination volume, verify the pack, then atomically publish the worker.
use super::{Result, Scratch, checksums, installed_digest, new_dir, render_notices, save};
use crate::journal::private_dir;
use crate::orca::{
    Config, Engine,
    pack::{PROFILES, managed_asset},
};
use crate::{platform, sqlite::Db};
use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

include!("../../embed_policy.rs");

const PACK: &str = "orca-2.5.3";
const RELEASE: &str = "https://github.com/OrcaSlicer/OrcaSlicer/releases/download/v2.5.3";

#[cfg(embedded_engine)]
static IMAGE: Option<&[u8]> = Some(include_bytes!(env!("HIRAM_ORCA_EMBED_PATH")));
#[cfg(not(embedded_engine))]
static IMAGE: Option<&[u8]> = None;

pub fn build_flavor() -> &'static str {
    env!("HIRAM_ORCA_BUILD_FLAVOR")
}

pub fn embedded_image_info() -> Option<(&'static str, &'static str, usize)> {
    #[cfg(embedded_engine)]
    {
        IMAGE.map(|bytes| (env!("HIRAM_ORCA_EMBED_NAME"), env!("HIRAM_ORCA_EMBED_SHA256"), bytes.len()))
    }
    #[cfg(not(embedded_engine))]
    {
        None
    }
}

pub fn content_inventory(layout: super::Layout) -> Value {
    content_inventory_with_flags(
        layout,
        layout == super::Layout::Unified,
        env!("CARGO_PKG_LICENSE"),
    )
}

pub fn content_inventory_with_flags(
    layout: super::Layout,
    has_occt: bool,
    license: &str,
) -> Value {
    let embedded = embedded_image_info().map(|(name, sha, bytes)| {
        json!({"name": name, "sha256": sha, "bytes": bytes})
    });
    json!({
        "artifact": if layout == super::Layout::Unified { "hiram" } else { "hiram-orca" },
        "version": env!("CARGO_PKG_VERSION"),
        "license": license,
        "flavor": build_flavor(),
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "linksOcct": has_occt,
        "embedsNistFtc09": layout == super::Layout::Unified,
        "linksLibarchive": false,
        "embedsOrcaImage": embedded.is_some(),
        "embeddedImage": embedded,
        "embeddedFixtures": ["baseline.3mf", "reinforced.3mf", "box.3mf", "lid.stl"]
    })
}

struct Local {
    cli: PathBuf,
    digest: String,
    profiles: PathBuf,
}

fn has_presets(path: &Path) -> bool {
    PROFILES.iter().all(|name| path.join(name).is_file())
}

fn local_cli() -> Result<Option<Local>> {
    let path = env::var_os("HIRAM_ORCA_CLI").map(PathBuf::from);
    let digest = env::var_os("HIRAM_ORCA_CLI_SHA256");
    let folder = env::var_os("HIRAM_ORCA_PROFILES").map(PathBuf::from);
    if path.is_none() && digest.is_none() && folder.is_none() {
        return Ok(None);
    }
    let missing = "Set an absolute HIRAM_ORCA_CLI and its trusted HIRAM_ORCA_CLI_SHA256";
    let cli = path.filter(|p| p.is_absolute()).ok_or(missing)?.canonicalize()?;
    let digest = digest.and_then(|v| v.into_string().ok()).ok_or(missing)?;
    if cli.to_str().is_none_or(|s| s.contains(';')) || cli.metadata()?.permissions().mode() & 0o111 == 0 {
        return Err("Invalid local CLI path".into());
    }
    if installed_digest(&cli)? != digest {
        return Err("Local CLI SHA-256 mismatch".into());
    }
    let bin = cli.parent().ok_or(missing)?;
    let root = bin.parent().unwrap_or(bin);
    let profiles = match folder {
        Some(path) => Some(path).filter(|p| has_presets(p)),
        None => [root.join("Resources/profiles"), root.join("resources/profiles"), bin.join("profiles")]
            .into_iter()
            .find(|p| has_presets(p)),
    }
    .ok_or("Set HIRAM_ORCA_PROFILES to the directory containing the three 2.5.3 presets")?;
    Ok(Some(Local { cli, digest, profiles }))
}

fn checked(cmd: &mut Command) -> Result<()> {
    let status = cmd.stdin(Stdio::null()).stdout(Stdio::null()).status()?;
    if !status.success() {
        return Err(format!("{} failed ({status})", cmd.get_program().to_string_lossy()).into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn extract(asset: &Path, stage: &Path) -> Result<PathBuf> {
    let mount = stage.join("volume");
    fs::create_dir(&mount)?;
    checked(
        Command::new("/usr/bin/hdiutil")
            .args(["attach", "-readonly", "-nobrowse", "-mountpoint"])
            .arg(&mount)
            .arg(asset),
    )?;
    let pack = stage.join(PACK);
    let copy = (|| -> Result<()> {
        for entry in mount.read_dir()? {
            let path = entry?.path();
            if path.file_name().unwrap().to_string_lossy().starts_with("OrcaSlicer")
                && path.extension().is_some_and(|e| e == "app")
            {
                return checked(Command::new("/usr/bin/ditto").arg(path).arg(pack.join("OrcaSlicer.app")));
            }
        }
        Err("Missing OrcaSlicer.app".into())
    })();
    checked(Command::new("/usr/bin/hdiutil").arg("detach").arg(mount))?;
    copy?;
    let contents = Path::new("OrcaSlicer.app/Contents");
    let info = Command::new("/usr/bin/plutil")
        .args(["-extract", "CFBundleExecutable", "raw", "-o", "-"])
        .arg(pack.join(contents).join("Info.plist"))
        .output()?;
    let name = std::str::from_utf8(&info.stdout)?.trim();
    if !info.status.success() || name.is_empty() || name.contains('/') {
        return Err("Missing bundle executable".into());
    }
    Ok(contents.join("MacOS").join(name))
}

#[cfg(target_os = "linux")]
fn extract(asset: &Path, stage: &Path) -> Result<PathBuf> {
    fs::set_permissions(asset, Permissions::from_mode(0o700))?;
    checked(Command::new(asset).current_dir(stage).arg("--appimage-extract"))?;
    fs::rename(stage.join("squashfs-root"), stage.join(PACK))?;
    Ok(PathBuf::from("AppRun"))
}

fn presets(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    if has_presets(dir) {
        return Ok(Some(dir.to_owned()));
    }
    for entry in dir.read_dir()? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Some(path) = presets(&entry.path())? {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

fn managed(stage: &Path, source: Option<&Path>, offline: bool) -> Result<(PathBuf, &'static str)> {
    let (name, expected) =
        managed_asset().map_err(|_| "No managed image for this host. Supply a pinned local CLI")?;
    let asset = stage.join(name);
    let cached = env::home_dir().map(|dir| dir.join("Downloads").join(name));
    if let Some(path) = source {
        fs::copy(path, &asset)?;
    } else if let Some(bytes) = IMAGE {
        save(&asset, bytes)?;
    } else {
        // A browser can still be writing the download. Only map the private copy.
        if let Some(path) = cached.filter(|p| p.is_file()) {
            fs::copy(path, &asset)?;
            if installed_digest(&asset).is_ok_and(|d| d == expected) {
                return Ok((extract(&asset, stage)?, expected));
            }
            fs::remove_file(&asset)?;
        }
        if offline {
            return Err(
                "Slim build has no embedded OrcaSlicer image; supply --from-file IMAGE or HIRAM_ORCA_CLI"
                    .into(),
            );
        }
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
                .arg(&asset)
                .arg(format!("{RELEASE}/{name}")),
        )?;
    }
    if installed_digest(&asset)? != expected {
        return Err("OrcaSlicer release SHA-256 mismatch".into());
    }
    Ok((extract(&asset, stage)?, expected))
}

fn stage_pack(stage: &Path, local: Option<&Local>, source: Option<&Path>, offline: bool) -> Result<()> {
    let pack = stage.join(PACK);
    let (launcher, expected) = if let Some(local) = local {
        let profiles = pack.join("profiles");
        fs::create_dir_all(&profiles)?;
        for name in PROFILES {
            fs::copy(local.profiles.join(name), profiles.join(name))?;
        }
        (local.cli.clone(), local.digest.as_str())
    } else {
        managed(stage, source, offline)?
    };
    let mut manifest = json!({"version":"2.5.3", "launcher":launcher,
                              "launcherSha256":installed_digest(&pack.join(&launcher))?});
    if local.is_some() {
        if manifest["launcherSha256"] != expected {
            return Err("Local CLI SHA-256 mismatch".into());
        }
        manifest["external"] = json!(true);
    } else {
        manifest["releaseSha256"] = json!(expected);
    }
    let folder = presets(&pack)?.ok_or("Missing upstream preset caches")?;
    let mut profiles = Vec::new();
    for name in PROFILES {
        let path = folder.join(name);
        profiles.push(json!({"path":path.strip_prefix(&pack)?, "sha256":installed_digest(&path)?}));
    }
    for (name, data) in [("orca.json", manifest), ("profiles.json", json!(profiles))] {
        let mut bytes = super::pinned_json(&data)?;
        bytes.push(b'\n');
        save(&pack.join(name), bytes)?;
    }
    #[cfg(target_os = "linux")]
    if local.is_none() {
        let v2 = platform::pin_fs::build_pack_manifest_v2(&pack)?;
        let mut bytes = serde_json::to_vec_pretty(&v2)?;
        bytes.push(b'\n');
        save(&pack.join("pack-manifest.v2.json"), bytes)?;
    }
    Ok(())
}

fn verify(home: &Path, local: Option<&Local>, source: Option<&Path>) -> Result<Engine> {
    let engine = Engine::read_pack(home)?;
    if engine.external && source.is_some() {
        return Err("This home already uses a local CLI".into());
    }
    if let Some(local) = local {
        if !engine.external
            || engine.launcher != local.cli
            || installed_digest(&engine.launcher)? != local.digest
        {
            return Err("Engine already pinned. Choose a new HIRAM_HOME to switch engines".into());
        }
        for (name, path) in PROFILES.iter().zip(&engine.profiles) {
            if installed_digest(path)? != installed_digest(&local.profiles.join(name))? {
                return Err(
                    "Profiles already pinned. Choose a new HIRAM_HOME to switch profiles".into()
                );
            }
        }
    }
    platform::check_launcher(&engine.launcher).map_err(|code| match code {
        "engine_untrusted" => "OrcaSlicer signature check failed. Use a trusted installation.",
        other => other,
    })?;
    Ok(engine)
}

fn publish_worker(home: &Path, stage: &Path, binary: &Path, expected: &str) -> Result<()> {
    let target = home.parent().unwrap().join("bin/hiram-orca");
    if target.is_symlink() {
        return Err("Refusing to replace a worker symlink".into());
    }
    if target.try_exists()? && installed_digest(&target)? == expected {
        return Ok(());
    }
    let journal = home.join("data/journal.sqlite3");
    if journal.try_exists()?
        && !Db::read_only(&journal)?.run("SELECT 1 FROM jobs WHERE receipt IS NULL LIMIT 1", &[])?.is_empty()
    {
        return Err("Drain the queue with the pinned worker before upgrading".into());
    }
    let candidate = stage.join("hiram-orca");
    fs::copy(binary, &candidate)?;
    if installed_digest(&candidate)? != expected {
        return Err("Hiram Orca SHA-256 mismatch".into());
    }
    fs::set_permissions(&candidate, Permissions::from_mode(0o755))?;
    fs::rename(candidate, target)?;
    Ok(())
}

pub(super) fn run(default: &Path, args: &[String], layout: super::Layout) -> Result<()> {
    let mut source = None;
    let (mut link, mut engine_only, mut offline) = (false, false, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--from-file" if source.is_none() => {
                source = Some(Path::new(args.next().ok_or("Missing image")?))
            }
            "--offline" if !offline => offline = true,
            "--link" if !link && !engine_only => link = true,
            "--engine-only" if !engine_only && !link => engine_only = true,
            _ => {
                return Err(
                    "Usage: install [--from-file IMAGE] [--offline] [--link | --engine-only]"
                        .into(),
                );
            }
        }
    }
    let local = local_cli()?;
    if local.is_some() && source.is_some() {
        return Err("Choose a local CLI or --from-file".into());
    }
    let user = || env::home_dir().ok_or("Missing home directory");
    let root = default.parent().ok_or("Missing HIRAM_HOME")?;
    private_dir(root)?;
    let _gate = super::migrate::guard(default)?;
    private_dir(&root.join("bin"))?;
    private_dir(default)?;
    let home = default.canonicalize()?;
    let bin = home.parent().unwrap().join("bin");
    let mut links = Vec::new();
    if link {
        let commands: &[&str] = if layout == super::Layout::Unified {
            &["hiram", "hiram-orca", "hiram-cam"]
        } else {
            &["hiram", "hiram-orca"]
        };
        for &name in commands {
            let path = user()?.join(".local/bin").join(name);
            if path.is_symlink() {
                if fs::read_link(&path)? != bin.join(name) {
                    return Err(format!("Existing command at {}", path.display()).into());
                }
            } else if path.try_exists()? {
                return Err(format!("Existing command at {}", path.display()).into());
            }
            links.push((path, bin.join(name)));
        }
    }
    for dir in ["data", "bin", "config", "run", "packs"] {
        private_dir(&home.join(dir))?;
    }
    let lock = File::options()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(home.join("data/worker.lock"))?;
    lock.try_lock().map_err(|_| "Stop the running worker before installation")?;
    Config::read(&home)?;
    let stage = Scratch::new(&home)?;
    let pack = home.join(PACK);
    let fresh = !pack.try_exists()?;
    let base = if fresh {
        stage_pack(stage.path(), local.as_ref(), source, offline)?;
        stage.path()
    } else {
        &home
    };
    let engine = verify(base, local.as_ref(), source)?;
    let launcher = if engine.external {
        engine.launcher
    } else {
        Path::new("..").join(PACK).join(engine.launcher.strip_prefix(base.join(PACK))?)
    };
    let path = home.join("bin/orcaslicer");
    if fresh {
        if path.is_symlink() || path.try_exists()? {
            return Err("Existing launcher without a pack".into());
        }
        fs::rename(stage.path().join(PACK), &pack)?;
    }
    if !path.is_symlink() {
        symlink(launcher, path)?;
    }
    // Same preflight and executable digest as doctor, under the service lock.
    let checked = Engine::read_installed(&home)?;
    if engine.pins != checked.pins {
        return Err("Installation changed during preflight".into());
    }
    if !engine_only {
        publish(&home, stage.path(), layout)?;
        for (path, target) in &links {
            fs::create_dir_all(path.parent().unwrap())?;
            if !path.is_symlink() { symlink(target, path)?; }
        }
    }
    let embedded = embedded_image_info()
        .map(|(name, sha, bytes)| json!({"name": name, "sha256": sha, "bytes": bytes}));
    println!(
        "{}",
        json!({
            "home": root,
            "orca": home,
            "flavor": build_flavor(),
            "embeddedImage": embedded,
            "pins": checked.pins,
            "links": links,
            "engineOnly": engine_only
        })
    );
    Ok(())
}

pub(super) fn fixtures(home: &Path) -> Result<()> {
    let fixtures = home.join("fixtures");
    private_dir(&fixtures)?;
    for (name, bytes) in ["baseline.3mf", "reinforced.3mf"].into_iter().zip(crate::project::BUILT_INS) {
        let path = fixtures.join(name);
        if path.is_symlink() || (path.try_exists()? && installed_digest(&path)? != crate::sha256(bytes)) {
            return Err("Existing fixture differs".into());
        }
        if !path.exists() { save(&path, bytes)?; }
    }
    Ok(())
}

// Never search PATH for a companion executable.
pub(super) fn publish(home: &Path, stage: &Path, layout: super::Layout) -> Result<()> {
    let exe = env::current_exe()?;
    let cli = if layout == super::Layout::Unified { exe.clone() } else { exe.with_file_name("hiram") };
    let bin = home.parent().unwrap().join("bin");
    private_dir(&bin)?;
    fixtures(home)?;
    let target = bin.join("hiram");
    if target.is_symlink() || cli.is_symlink() || !cli.is_file() {
        return Err("Expected a trusted sibling hiram executable".into());
    }
    // A CAM alias follows the unified binary on upgrade. Fence both CAM
    // authorities before changing the executable their pending jobs pin.
    let cam = bin.join("hiram-cam");
    let mut guards = Vec::new();
    if layout == super::Layout::Unified {
        if cam.is_symlink() {
            if fs::read_link(&cam)? != Path::new("hiram") {
                return Err("Unexpected hiram-cam link".into());
            }
        } else if cam.try_exists()? {
            return Err("Existing standalone hiram-cam executable".into());
        }
        if target.try_exists()? && installed_digest(&target)? != installed_digest(&cli)? {
            for profile in ["cam", "cam-verify"] {
                let data = home.parent().unwrap().join(profile).join("data");
                if !data.try_exists()? { continue; }
                let guard = File::options().append(true).create(true).mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW).open(data.join("worker.lock"))?;
                guard.try_lock().map_err(|_| "Stop CAM services before upgrading")?;
                let db = data.join("journal.sqlite3");
                if db.try_exists()? && !Db::read_only(&db)?.run(
                    "SELECT 1 FROM jobs WHERE receipt IS NULL LIMIT 1", &[])?.is_empty() {
                    return Err("Drain CAM queues before upgrading".into());
                }
                guards.push(guard);
            }
        }
    }
    let candidate = stage.join("hiram");
    if layout == super::Layout::Unified {
        // Preserve the historical worker path for Core, using one inode for
        // the executable. An upgrade still goes through the journal fence.
        publish_worker(home, stage, &exe, &installed_digest(&exe)?)?;
        fs::hard_link(bin.join("hiram-orca"), &candidate)?;
    } else {
        fs::copy(&cli, &candidate)?;
    }
    if installed_digest(&candidate)? != installed_digest(&cli)? {
        return Err("Hiram CLI SHA-256 mismatch".into());
    }
    fs::set_permissions(&candidate, Permissions::from_mode(0o755))?;
    if layout == super::Layout::Separate {
        publish_worker(home, stage, &exe, &installed_digest(&exe)?)?;
    }
    fs::rename(candidate, target)?;
    if layout == super::Layout::Unified && !cam.is_symlink() {
        symlink("hiram", cam)?;
    }
    Ok(())
}

pub(super) fn package(args: &[String], layout: super::Layout) -> Result<()> {
    if IMAGE.is_none() {
        return Err(
            "Slim build has no embedded OrcaSlicer image. Run make build-embedded (or set HIRAM_ORCA_EMBED_IMAGE=vendored) before packaging"
                .into(),
        );
    }
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Err("The release preview currently supports Apple silicon".into());
    }
    let dir = match args {
        [] => Path::new("dist"),
        [path] if !path.starts_with('-') => Path::new(path),
        _ => return Err("Usage: package [NEW_DIR]".into()),
    };
    new_dir(dir)?;
    let cli = dir.join("hiram-darwin-arm64");
    let exe = env::current_exe()?;
    let source = if layout == super::Layout::Unified { exe } else { exe.with_file_name("hiram") };
    fs::copy(&source, &cli)?;
    if installed_digest(&source)? != installed_digest(&cli)? {
        return Err("Package SHA-256 mismatch".into());
    }
    save(&dir.join("LICENSE"), include_bytes!("../../../../LICENSE"))?;
    save(&dir.join("logo.svg"), include_bytes!("../../../../docs/logo.svg"))?;
    let script = include_str!("preview.sh")
        .replace("@CLI_DIGEST@", &installed_digest(&cli)?)
        .replace("@VERSION@", env!("CARGO_PKG_VERSION"));
    save(&dir.join("install.sh"), script)?;
    fs::set_permissions(dir.join("install.sh"), Permissions::from_mode(0o755))?;
    save(&dir.join("NOTICES.txt"), render_notices(layout))?;
    checksums(dir)?;
    println!("Staged v{} for Darwin arm64 in {}", env!("CARGO_PKG_VERSION"), dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;

    #[test]
    fn upgrade_requires_matching_bytes_and_a_drained_queue() {
        let home = Scratch::new(&env::temp_dir()).unwrap();
        let base = home.path().canonicalize().unwrap();
        let root = base.join("orca");
        private_dir(&base.join("bin")).unwrap();
        let stage = Scratch::new(&base).unwrap();
        for sub in ["data", "bin"] {
            private_dir(&root.join(sub)).unwrap();
        }
        let target = base.join("bin/hiram-orca");
        let binary = root.join("build");
        fs::write(&binary, b"original").unwrap();
        let publish = |bytes| publish_worker(&root, stage.path(), &binary, &sha256(bytes));
        publish(b"original").unwrap();
        let db = Db::open(&root.join("data/journal.sqlite3")).unwrap();
        db.run("CREATE TABLE jobs(receipt BLOB)", &[]).unwrap();
        db.run("INSERT INTO jobs VALUES(NULL)", &[]).unwrap();
        publish(b"original").unwrap();
        fs::write(&binary, b"updated").unwrap();
        assert!(publish(b"updated").unwrap_err().to_string().contains("Drain"));
        assert_eq!(fs::read(&target).unwrap(), b"original");
        db.run("UPDATE jobs SET receipt='done'", &[]).unwrap();
        assert!(publish(b"wrong").unwrap_err().to_string().contains("SHA-256"));
        assert_eq!(fs::read(&target).unwrap(), b"original");
        publish(b"updated").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated");
    }
}
