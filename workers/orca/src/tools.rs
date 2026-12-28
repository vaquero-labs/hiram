//! Local operator commands. These are never dispatched by the service.
mod bench;
mod install;
mod metrics;
pub(crate) mod migrate;
mod models;
mod proof;
mod session;

pub use install::{
    EmbedRequest, build_flavor, content_inventory, embedded_image_info, resolve_embed_request,
};

use crate::platform::{Scratch, installed_digest};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SYSTEM: &str = if cfg!(target_os = "macos") { "Darwin" } else { "Linux" };
const ARCH: &str =
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) { "arm64" } else { std::env::consts::ARCH };

pub const HELP: &str = "  install [--from-file IMAGE] [--offline] [--link | --engine-only]
  migrate --from ABSOLUTE_HOME [--dry-run | --apply | --rollback]
  package [NEW_DIR]           Stage a local release preview
  inventory                   Print deterministic artifact content inventory JSON
  fixtures --check | NEW_DIR  Rebuild the two approved fixtures
  prepare [NEW_DIR]           Write box and lid examples with notices and worker.json
  prepare --stl FILE --out NEW_FILE
  prove [--stdio | --one-shot] [NEW_DIR]
  bench [--examples] [--jobs N] [--workers N ...] [--restarts N]
        [--brief] [--save NEW_DIR] [--out NEW_FILE] [--hardware LABEL]
  bench --show FILE | perf    Summarize a report or the embedded baseline
  notices                     Print artifact-accurate model and dependency notices";

/// The standalone worker still pairs with a sibling CLI in older deployments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
        "inventory" if args.is_empty() => {
            let bytes = match pinned_json(&install::content_inventory(layout)) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            println!("{}", String::from_utf8_lossy(&bytes));
            Ok(())
        }
        "prepare" => models::prepare(args),
        "fixtures" => models::fixtures(args),
        "prove" => proof::run(home, args),
        "bench" => bench::run(home, args),
        "perf" if args.is_empty() => metrics::show(metrics::BASELINE.as_bytes()),
        "notices" if args.is_empty() => {
            print!("{}", render_notices(layout));
            Ok(())
        }
        _ => return None,
    })
}

const RAW_THIRD_PARTY_NOTICES: &str = include_str!("../../../THIRD_PARTY_NOTICES.txt");
const BOX_NOTICE: &str = include_str!("../examples/licenses/3mf-consortium.txt");
const LID_NOTICE: &str = include_str!("../examples/licenses/gleinkaa.txt");

fn rust_dependency_notices() -> &'static str {
    const MARKER: &str = "Hiram Rust dependency notices";
    match RAW_THIRD_PARTY_NOTICES.find(MARKER) {
        Some(idx) => &RAW_THIRD_PARTY_NOTICES[idx..],
        None => RAW_THIRD_PARTY_NOTICES,
    }
}

/// Render artifact-accurate notices matching the actual binary layout (`hiram` vs
/// standalone `hiram-orca`) and build flavor (`slim` vs `embedded`).
/// Standalone `hiram-orca` does not link Open CASCADE Technology or embed NIST FTC 09,
/// and slim builds do not embed an OrcaSlicer installer image.
pub fn render_notices(layout: Layout) -> String {
    let mut out = String::with_capacity(RAW_THIRD_PARTY_NOTICES.len() + 2048);
    let artifact = match layout {
        Layout::Unified => "hiram",
        Layout::Separate => "hiram-orca",
    };
    let flavor = build_flavor();
    out.push_str(&format!(
        "Artifact: {artifact} {} (flavor: {flavor})\nLicense: AGPL-3.0-only (see LICENSE)\n\n",
        env!("CARGO_PKG_VERSION")
    ));

    if layout == Layout::Unified {
        out.push_str(
            "The CAM demo embeds the unmodified NIST FTC 09 STEP model from the MBE PMI\n\
Validation and Conformance Testing project. NIST does not endorse Hiram.\n\
https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0\n\n\
Hiram links Open CASCADE Technology 8.0.1, copyright © OPEN CASCADE SAS,\n\
under LGPL-2.1 with the Open CASCADE exception. See hiram notices and\n\
workers/cam/native for the license, exception and vendored build sources.\n\
https://github.com/Open-Cascade-SAS/OCCT/tree/V8_0_1\n\n",
        );
    }

    if let Some((name, digest, bytes)) = embedded_image_info() {
        out.push_str(&format!(
            "This offline-embedded build embeds the pinned OrcaSlicer 2.5.3 distribution\n\
({name}, {bytes} bytes, sha256 {digest}).\n\
It runs as a separate process. Its licenses and bundled notices apply.\n\
https://github.com/OrcaSlicer/OrcaSlicer/tree/v2.5.3\n\n"
        ));
    } else {
        out.push_str(
            "This slim build embeds no OrcaSlicer binary or installer image.\n\
External OrcaSlicer 2.5.3 installations run as a separate process via\n\
--from-file or HIRAM_ORCA_CLI; their licenses and bundled notices apply.\n\
https://github.com/OrcaSlicer/OrcaSlicer/tree/v2.5.3\n\n",
        );
    }

    out.push_str("Box · 3MF Consortium\n\n");
    out.push_str(BOX_NOTICE);
    out.push_str("\nSensor lid · Gleinkaa\n\n");
    out.push_str(LID_NOTICE);
    out.push('\n');
    out.push_str(rust_dependency_notices());
    out
}

pub(super) fn model_notices() -> String {
    render_notices(Layout::Separate)
}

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
