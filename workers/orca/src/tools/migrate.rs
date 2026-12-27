//! Offline, restartable cutover. Never dispatch a job while inspecting a home.
//! The original tree becomes the backup. An atomic exchange leaves a blocker
//! at its old path so an old supervisor cannot initialize a second database.
use super::{Result, Scratch, install, new_dir, save};
use crate::{
    journal::{Journal, private_dir},
    orca::{Config, Engine},
    platform,
    protocol::{Artifact, Op, SLICE, digest, identifier},
    sha256,
    sqlite::Db,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::CString;
use std::fs::{self, File};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{FileTypeExt, MetadataExt, OpenOptionsExt, symlink},
};
use std::path::{Path, PathBuf};

const STATE: &str = ".orca-migration";
const DB: &str = "data/journal.sqlite3";

fn lock(path: &Path) -> crate::Result<File> {
    let f = File::options().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|_| "bad_spool")?;
    f.try_lock().map_err(|_| "spool_locked")?;
    Ok(f)
}

// Serialize migration and worker startup until the journal lock takes over.
// This also works on the read-only container root.
pub(crate) fn guard(home: &Path) -> crate::Result<File> {
    let root = home.parent().ok_or("bad_config")?;
    private_dir(root)?;
    let gate = lock(root)?;
    let state = root.join(STATE);
    if state.try_exists().map_err(|_| "bad_spool")? {
        let ready = fs::read(state.join("ready")).map_err(|_| "migration_incomplete")?;
        if !home.join(DB).is_file()
            || fs::read(home.join("data/authority")).map_err(|_| "journal_missing")? != ready
        {
            return Err("authority_mismatch");
        }
    } else {
        // A checkout, native install and /opt container all use sibling homes.
        let sibling = root.with_file_name(".orcaworker");
        let legacy = std::env::var_os("ORCA_WORKER_HOME").map(PathBuf::from);
        if root.join(DB).exists()
            || root.join("orca-2.5.3").exists()
            || legacy.is_some()
            || (root.ends_with(".hiram") && sibling.join(DB).exists())
        {
            return Err("migration_required");
        }
    }
    Ok(gate)
}

fn sync(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn exchange(source: &Path, backup: &Path) -> Result<()> {
    let a = CString::new(source.as_os_str().as_bytes())?;
    let b = CString::new(backup.as_os_str().as_bytes())?;
    // SAFETY: both strings are live, NUL-terminated absolute paths. No
    // two-rename fallback is safe, including on different filesystems.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    sync(source.parent().unwrap())?;
    sync(backup.parent().unwrap())
}

fn owned(path: &Path) -> Result<fs::Metadata> {
    let m = path.symlink_metadata()?;
    if m.uid() != platform::uid() {
        return Err("Unexpected owner".into());
    }
    Ok(m)
}

// Hash names, entry types, permissions, link targets and file content.
// Skip the socket and transient SQLite shared-memory index. Keep WAL bytes.
fn inventory(base: &Path, dest: Option<&Path>) -> Result<String> {
    fn visit(base: &Path, rel: &Path, dest: Option<&Path>, out: &mut Vec<Value>) -> Result<()> {
        let mut entries = base.join(rel).read_dir()?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let part = rel.join(entry.file_name());
            let meta = owned(&path)?;
            if (part == Path::new("run/worker.sock") && meta.file_type().is_socket())
                || (part == Path::new("data/journal.sqlite3-shm") && meta.is_file())
            {
                continue;
            }
            let target = dest.map(|d| d.join(&part));
            let mode = meta.mode();
            if meta.is_dir() {
                out.push(json!([part, mode]));
                if let Some(p) = &target {
                    new_dir(p)?;
                }
                visit(base, &part, dest, out)?;
                if let Some(p) = target {
                    fs::set_permissions(&p, meta.permissions())?;
                    sync(&p)?;
                }
            } else if meta.is_file() {
                let hash = if meta.len() == 0 { sha256(&[]) } else { platform::installed_digest(&path)? };
                out.push(json!([part, mode, hash]));
                if let Some(p) = target {
                    fs::copy(&path, &p)?;
                    File::open(p)?.sync_all()?;
                }
            } else if meta.is_symlink() {
                let link = path.read_link()?;
                if part != Path::new("bin/orcaslicer")
                    && (!part.starts_with("orca-2.5.3")
                        || link.is_absolute()
                        || !path.canonicalize()?.starts_with(base.join("orca-2.5.3")))
                {
                    return Err("Unsupported link in migration inventory".into());
                }
                out.push(json!([part, mode, link]));
                if let Some(p) = target {
                    symlink(link, p)?;
                }
            } else {
                return Err("Unexpected special file in migration inventory".into());
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(base, Path::new(""), dest, &mut entries)?;
    Ok(sha256(&serde_json::to_vec(&entries)?))
}

#[derive(Serialize, Deserialize, PartialEq)]
struct Plan {
    source: PathBuf,
    target: PathBuf,
    inventory: String,
    authority: String,
    jobs: String,
    count: usize,
    pins: Option<crate::journal::Pins>,
}

fn pack(home: &Path) -> Result<Option<crate::journal::Pins>> {
    Config::read(home)?;
    if !home.join("orca-2.5.3").try_exists()? && home.join("bin/orcaslicer").symlink_metadata().is_err() {
        return Ok(None);
    }
    let engine = Engine::load(home)?;
    if engine.external && engine.launcher.starts_with(home) {
        return Err("External engine would move with the old home".into());
    }
    for (name, actual) in [
        ("HIRAM_ORCA_PACK_SHA256", &engine.pins.pack_sha256),
        ("HIRAM_ORCA_PROFILES_SHA256", &engine.pins.profiles_sha256),
        ("HIRAM_ORCA_WORKER_SHA256", &engine.pins.worker_sha256),
    ] {
        if std::env::var_os(name).is_some_and(|v| v != actual.as_str()) {
            return Err(format!("Inconsistent {name}").into());
        }
    }
    Ok(Some(engine.pins))
}

// Open only a throwaway copy. Even SQLite read-only opens can create -shm.
// Reject unfinished work *before* Journal::open could perform recovery.
fn inspect(home: &Path) -> Result<(String, String, usize)> {
    let temp = Scratch::new(&std::env::temp_dir())?;
    let data = temp.path().canonicalize()?;
    for name in ["journal.sqlite3", "journal.sqlite3-wal", "authority"] {
        let path = home.join("data").join(name);
        if name != "journal.sqlite3" && !path.try_exists()? {
            continue;
        }
        if !owned(&path)?.is_file() {
            return Err("Invalid journal file".into());
        }
        fs::copy(path, data.join(name))?;
    }
    let db = Db::read_only(&data.join("journal.sqlite3"))?;
    if db.one("PRAGMA integrity_check", &[])?.text(0)? != "ok"
        || !db.run("PRAGMA foreign_key_check", &[])?.is_empty()
    {
        return Err("Corrupt journal".into());
    }
    if !db
        .run(
            "SELECT 1 FROM jobs WHERE receipt IS NULL OR state NOT IN
        ('cancelled','failed','succeeded') LIMIT 1",
            &[],
        )?
        .is_empty()
    {
        return Err("Drain or reconcile pending jobs on the original worker".into());
    }
    let rows = db.run("SELECT key,snapshot FROM jobs ORDER BY key", &[])?;
    let mut records = Vec::new();
    for row in db.run("SELECT kind,hash,data FROM uploads ORDER BY kind,hash", &[])? {
        if sha256(row.bytes(2)) != row.text(1)? {
            return Err("Corrupt upload".into());
        }
        records.push(json!([row.text(0)?, row.text(1)?]));
    }
    drop(db);
    let journal = Journal::open(&data, 1)?;
    for row in &rows {
        let key = row.text(0)?;
        let job = journal.handle(Op::Lookup(key.into()), None, &Value::Null)?.0;
        let hash = job["receiptSha256"].as_str().ok_or("Missing receipt")?;
        let get =
            |role: &str| journal.handle(Op::Get(key.into(), hash.into(), role.into()), None, &Value::Null);
        let receipt: Value = serde_json::from_slice(&get("receipt")?.1)?;
        if !identifier(key)
            || job["key"] != key
            || job["authority"] != journal.authority
            || !job["manifestSha256"].as_str().is_some_and(digest)
            || receipt["v"] != 1
            || !matches!(job["availability"].as_str(), Some("retained" | "acknowledged" | "expired"))
            || ["authority", "jobId", "key", "manifestSha256", "state", "code", "execution"]
                .iter()
                .any(|k| job[k].is_null() || receipt[k] != job[k])
        {
            return Err("Inconsistent job identity".into());
        }
        let artifacts: Vec<Artifact> = serde_json::from_value(receipt["artifacts"].clone())?;
        if job["state"] == "succeeded" {
            SLICE.artifacts(&artifacts)?;
            if job["availability"] != "expired" {
                for a in artifacts {
                    get(&a.role)?;
                }
            }
        } else if !artifacts.is_empty() {
            return Err("Unexpected artifacts".into());
        }
        records.push(json!([key, sha256(row.bytes(1))]));
    }
    Ok((journal.authority, sha256(&serde_json::to_vec(&records)?), rows.len()))
}

fn resolved(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() || path.is_symlink() {
        return Err("Expected an absolute, unlinked home".into());
    }
    let name = path.file_name().ok_or("Invalid home")?;
    Ok(path.parent().unwrap().canonicalize()?.join(name))
}

fn stopped(home: &Path) -> Result<File> {
    for p in [home.to_owned(), home.join("data")] {
        let m = owned(&p)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 {
            return Err("Expected private home and data".into());
        }
    }
    lock(&home.join("data/worker.lock")).map_err(|_| "Stop the original worker and verify its lock".into())
}

fn verify(home: &Path, plan: &Plan) -> Result<()> {
    let (authority, jobs, count) = inspect(home)?;
    if authority != plan.authority || jobs != plan.jobs || count != plan.count || pack(home)? != plan.pins {
        return Err("Inventory changed. Reconcile jobs and pins before restoring a snapshot".into());
    }
    Ok(())
}

pub(super) fn run(home: &Path, args: &[String], layout: super::Layout) -> Result<()> {
    let usage = "migrate --from ABSOLUTE_HOME [--dry-run | --apply | --rollback]";
    let mode = match args {
        [flag, _] if flag == "--from" => "--dry-run",
        [flag, _, mode]
            if flag == "--from" && matches!(mode.as_str(), "--dry-run" | "--apply" | "--rollback") =>
        {
            mode
        }
        _ => return Err(usage.into()),
    };
    let source = resolved(Path::new(&args[1]))?;
    let root = resolved(home.parent().ok_or("Missing home")?)?;
    let target = root.join("orca");
    if source.starts_with(&root) || root.starts_with(&source) {
        return Err("Overlapping homes".into());
    }
    if mode == "--apply" {
        private_dir(&root)?;
    }
    let _gate = if root.try_exists()? { Some(lock(&root)?) } else { None };
    let state = root.join(STATE);
    let record = state.join("plan.json");
    let ready = state.join("ready");
    let backup = state.join("backup");
    if state.is_symlink()
        || target.is_symlink()
        || backup.is_symlink()
        || root.join(DB).exists()
        || root.join("orca-2.5.3").exists()
    {
        return Err("Conflicting migration roots".into());
    }
    let prior = record.try_exists()?;
    if !prior && (target.try_exists()? || backup.try_exists()? || mode == "--rollback") {
        return Err("Expected an unoccupied target or a recorded migration".into());
    }
    let moved = backup.is_dir();
    let original = if moved { &backup } else { &source };
    let _old = stopped(original)?;
    let (authority, jobs, count) = inspect(original)?;
    let plan = Plan {
        source: source.clone(),
        target: target.clone(),
        inventory: inventory(original, None)?,
        authority,
        jobs,
        count,
        pins: pack(original)?,
    };
    let marker = format!("Hiram Orca migration {}\n", plan.authority);
    if prior {
        let saved: Plan = serde_json::from_slice(&fs::read(&record)?)?;
        if saved != plan || (moved && fs::read_to_string(&source)? != marker) {
            return Err("Backup or recorded inventory mismatch".into());
        }
    }
    let _new = if target.try_exists()? {
        if !moved {
            return Err("Unrelated occupied target".into());
        }
        let guard = stopped(&target)?;
        verify(&target, &plan)?;
        Some(guard)
    } else {
        if ready.try_exists()? {
            return Err("Missing migrated home".into());
        }
        None
    };
    println!(
        "{}",
        json!({
            "action":mode, "source":source, "backup":backup, "home":root, "worker":target,
            "authority":plan.authority, "jobs":count, "inventorySha256":plan.inventory, "pins":plan.pins,
            "commands":["hiram-orca serve","hiram-orca serve --stdio"],
            "socket":target.join("run/worker.sock"), "settings":target.join("config/worker.json"),
            "environment":{"ORCA_WORKER_HOME":"HIRAM_HOME", "ORCA_WORKER_CLI":"HIRAM_ORCA_CLI",
                "ORCA_WORKER_CLI_SHA256":"HIRAM_ORCA_CLI_SHA256","ORCA_WORKER_PROFILES":"HIRAM_ORCA_PROFILES",
                "ORCA_AUTHORITY":"HIRAM_ORCA_AUTHORITY","ORCA_API_TOKEN":"HIRAM_ORCA_API_TOKEN",
                "ORCA_SOCKET":"HIRAM_ORCA_SOCKET","ORCA_MODE":"HIRAM_ORCA_MODE","ORCA_PEER_UID":"HIRAM_ORCA_PEER_UID"},
        })
    );
    if mode == "--dry-run" {
        return Ok(());
    }
    private_dir(&state)?;
    if mode == "--rollback" {
        if ready.try_exists()? {
            fs::remove_file(&ready)?;
            sync(&state)?;
        }
        if target.exists() {
            fs::rename(&target, state.join(format!("inactive-{}", platform::random_id()?)))?;
            sync(&root)?;
            sync(&state)?;
        }
        if moved {
            exchange(&source, &backup)?;
        }
        return Ok(());
    }
    if ready.try_exists()? {
        if fs::read(&ready)? != plan.authority.as_bytes() {
            return Err("Authority mismatch".into());
        }
        return Ok(());
    }
    let scratch = Scratch::new(&state)?;
    if !prior {
        let tmp = scratch.path().join("plan");
        save(&tmp, serde_json::to_vec(&plan)?)?;
        fs::rename(tmp, &record)?;
        sync(&state)?;
        sync(&root)?;
    }
    if !target.exists() {
        let stage = scratch.path().join("orca");
        new_dir(&stage)?;
        if inventory(original, Some(&stage))? != plan.inventory || inventory(&stage, None)? != plan.inventory
        {
            return Err("Backup verification failed".into());
        }
        verify(&stage, &plan)?;
        let legacy = stage.join("bin/orca-worker");
        if legacy.try_exists()? {
            fs::remove_file(legacy)?;
        }
        install::fixtures(&stage)?;
        if !stage.join("data/authority").exists() {
            save(&stage.join("data/authority"), &plan.authority)?;
        }
        sync(&stage.join("data"))?;
        sync(&stage)?;
        if !moved {
            if !backup.exists() {
                save(&backup, &marker)?;
            }
            if fs::read_to_string(&backup)? != marker {
                return Err("Unexpected backup marker".into());
            }
            exchange(&source, &backup)?;
        }
        if inventory(&backup, None)? != plan.inventory {
            return Err("Backup changed".into());
        }
        fs::rename(stage, &target)?;
        sync(&root)?;
    }
    install::publish(&target, scratch.path(), layout)?;
    verify(&target, &plan)?;
    let tmp = scratch.path().join("ready");
    save(&tmp, &plan.authority)?;
    fs::rename(tmp, ready)?;
    sync(&state)
}
