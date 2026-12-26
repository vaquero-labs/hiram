//! Local operator commands. These are never dispatched by the service.
mod bench;
mod install;
mod metrics;
pub(crate) mod migrate;
mod models;
mod proof;
mod session;

use crate::{orca::Scratch, platform::installed_digest};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SYSTEM: &str = if cfg!(target_os = "macos") { "Darwin" } else { "Linux" };
const ARCH: &str =
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) { "arm64" } else { std::env::consts::ARCH };

pub const HELP: &str = "  install [--from-file IMAGE] [--link | --engine-only]
  migrate --from ABSOLUTE_HOME [--dry-run | --apply | --rollback]
  package [NEW_DIR]           Stage a local release preview
  fixtures --check | NEW_DIR  Rebuild the two approved fixtures
  prepare [NEW_DIR]           Write box and lid examples with notices and worker.json
  prepare --stl FILE --out NEW_FILE
  prove [--stdio | --one-shot] [NEW_DIR]
  bench [--examples] [--jobs N] [--workers N ...] [--restarts N]
        [--brief] [--save NEW_DIR] [--out NEW_FILE] [--hardware LABEL]
  bench --show FILE | perf    Summarize a report or the embedded baseline
  notices                     Print model and dependency notices";

/// The standalone worker still pairs with a sibling CLI in older deployments.
#[derive(Clone, Copy, PartialEq)]
pub enum Layout {
    Separate,
    Unified,
}

pub fn command(home: &Path, args: &[String], layout: Layout) -> Option<Result<()>> {
    let (cmd, args) = args.split_first()?;
    Some(match cmd.as_str() {
        "migrate" => migrate::run(home, args, layout),
        "install" => install::run(home, args, layout),
        "package" => install::package(args, layout),
        "prepare" => models::prepare(args),
        "fixtures" => models::fixtures(args),
        "prove" => proof::run(home, args),
        "bench" => bench::run(home, args),
        "perf" if args.is_empty() => metrics::show(metrics::BASELINE.as_bytes()),
        "notices" if args.is_empty() => {
            print!("{NOTICES}");
            Ok(())
        }
        _ => return None,
    })
}

const NOTICES: &str = concat!(
    "Box · 3MF Consortium\n\n",
    include_str!("../examples/licenses/3mf-consortium.txt"),
    "\nSensor lid · Gleinkaa\n\n",
    include_str!("../examples/licenses/gleinkaa.txt"),
    "\n", include_str!("../../../THIRD_PARTY_NOTICES.txt")
);

fn new_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

fn save(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    let mut file = File::options().create_new(true).write(true).mode(0o600).open(path)?;
    file.write_all(bytes.as_ref())?;
    file.sync_all()?;
    Ok(())
}

// Existing pack pins and proof member digests include the JSON separators.
fn pinned_json(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    use std::io;
    struct Spaced;
    impl serde_json::ser::Formatter for Spaced {
        fn begin_array_value<W: Write + ?Sized>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
            if first { Ok(()) } else { w.write_all(b", ") }
        }
        fn begin_object_key<W: Write + ?Sized>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
            self.begin_array_value(w, first)
        }
        fn begin_object_value<W: Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
            w.write_all(b": ")
        }
    }
    let mut bytes = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(&mut bytes, Spaced))?;
    Ok(bytes)
}

fn checksums(dir: &Path) -> Result<()> {
    fn collect(root: &Path, dir: &Path, lines: &mut Vec<(String, String)>) -> Result<()> {
        for item in dir.read_dir()? {
            let item = item?;
            let path = item.path();
            if item.file_type()?.is_dir() {
                collect(root, &path, lines)?;
            } else if item.file_type()?.is_file() {
                lines.push((path.strip_prefix(root)?.display().to_string(), installed_digest(&path)?));
            } else {
                return Err("Unexpected output file type".into());
            }
        }
        Ok(())
    }
    let mut lines = Vec::new();
    collect(dir, dir, &mut lines)?;
    lines.sort();
    let sums: String = lines.iter().map(|(path, hash)| format!("{hash}  {path}\n")).collect();
    save(&dir.join("SHA256SUMS"), sums)
}
