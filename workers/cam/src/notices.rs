//! Artifact-accurate notices and content inventory for standalone `hiram-cam` (`R-1` / `R-3`).
//! Wired into `hiram-cam` CLI in Wave 2B; directly unit-tested in Wave 2A via `tests/notices_unit.rs`.

use serde_json::{Value, json};

pub const LICENSE_TEXT: &str = include_str!("../../../LICENSE");
pub const OCCT_LGPL_21_TEXT: &str = include_str!("../native/LICENSE_LGPL_21.txt");
pub const OCCT_EXCEPTION_TEXT: &str = include_str!("../native/OCCT_LGPL_EXCEPTION.txt");
const RAW_THIRD_PARTY_NOTICES: &str = include_str!("../../../THIRD_PARTY_NOTICES.txt");

/// Return the active OCCT link mode (`"static"`, `"shared"`, or `"none"`).
pub fn occt_link_mode() -> &'static str {
    option_env!("HIRAM_OCCT_LINK_MODE").unwrap_or(if cfg!(feature = "native-occt") {
        "static"
    } else {
        "none"
    })
}

/// Extract Rust dependency notices applicable to `hiram-cam`, stripping `roxmltree`
/// (which `hiram-cam` does NOT link; see `rights-inventory.md` `R-3`).
fn cam_rust_dependency_notices() -> String {
    const MARKER: &str = "Hiram Rust dependency notices";
    let section = match RAW_THIRD_PARTY_NOTICES.find(MARKER) {
        Some(idx) => &RAW_THIRD_PARTY_NOTICES[idx..],
        None => RAW_THIRD_PARTY_NOTICES,
    };
    let mut out = String::with_capacity(section.len());
    let mut skip_block = false;
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("roxmltree ") {
            skip_block = true;
            continue;
        }
        if skip_block {
            // End of roxmltree block when the next crate header or separator begins.
            if trimmed.starts_with("memchr ")
                || trimmed.starts_with("memmap2 ")
                || trimmed.starts_with("libc ")
                || trimmed.starts_with("unicode-ident ")
                || trimmed.starts_with("itoa ")
                || trimmed.starts_with("Unicode")
            {
                skip_block = false;
            } else {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Render artifact-accurate notices for the compiled `hiram-cam` binary.
pub fn render_notices() -> String {
    render_notices_with_flags(
        cfg!(feature = "native-occt"),
        occt_link_mode(),
        env!("CARGO_PKG_LICENSE"),
    )
}

/// Render artifact-accurate notices for `hiram-cam` with explicit `has_occt`, `occt_link`,
/// and SPDX `license` flags (`R-1` / `R-3` / `R-5`).
pub fn render_notices_with_flags(has_occt: bool, occt_link: &str, license: &str) -> String {
    let effective_link = if has_occt { occt_link } else { "none" };
    let mut out = String::with_capacity(RAW_THIRD_PARTY_NOTICES.len() + 4096);
    out.push_str(&format!(
        "Artifact: hiram-cam {} (occt: {effective_link})\nLicense: {license} (see LICENSE)\n\n",
        env!("CARGO_PKG_VERSION")
    ));

    out.push_str(
        "The CAM demo embeds the unmodified NIST FTC 09 STEP model from the MBE PMI\n\
Validation and Conformance Testing project. NIST does not endorse Hiram.\n\
https://www.nist.gov/ctl/smart-connected-systems-division/smart-connected-manufacturing-systems-group/mbe-pmi-0\n\n",
    );

    if has_occt {
        let link_note = if effective_link == "shared" {
            "Linked dynamically (LGPL-2.1 section 6(b) shared library mechanism: lib/occt/)."
        } else {
            "Linked statically (LGPL-2.1 section 6(a) source / relinkable object obligations apply)."
        };
        out.push_str(&format!(
            "Hiram CAM links Open CASCADE Technology 8.0.1, copyright © OPEN CASCADE SAS,\n\
under LGPL-2.1-only WITH OCCT-exception-1.0.\n\
Note: OCCT_LGPL_EXCEPTION.txt covers header material only (not library archives).\n\
{link_note}\n\
https://github.com/Open-Cascade-SAS/OCCT/tree/V8_0_1\n\n"
        ));
    } else {
        out.push_str(
            "This pure-Rust hiram-cam verifier build was compiled without native-occt\n\
and links zero Open CASCADE Technology libraries.\n\n",
        );
    }

    out.push_str(&cam_rust_dependency_notices());
    out
}

/// Render full standalone `hiram-cam notices` output including verbatim `LICENSE`
/// and (when `has_occt == true`) `LICENSE_LGPL_21.txt` + `OCCT_LGPL_EXCEPTION.txt`.
pub fn render_full_notices_with_flags(has_occt: bool, occt_link: &str, license: &str) -> String {
    let mut out = String::new();
    out.push_str(LICENSE_TEXT);
    out.push('\n');
    if has_occt {
        out.push_str(OCCT_LGPL_21_TEXT);
        out.push('\n');
        out.push_str(OCCT_EXCEPTION_TEXT);
        out.push('\n');
    }
    out.push_str(&render_notices_with_flags(has_occt, occt_link, license));
    out
}

/// Deterministic artifact content inventory JSON for standalone `hiram-cam`.
pub fn content_inventory() -> Value {
    content_inventory_with_flags(
        cfg!(feature = "native-occt"),
        occt_link_mode(),
        env!("CARGO_PKG_LICENSE"),
    )
}

pub fn content_inventory_with_flags(has_occt: bool, occt_link: &str, license: &str) -> Value {
    let effective_link = if has_occt { occt_link } else { "none" };
    json!({
        "artifact": "hiram-cam",
        "version": env!("CARGO_PKG_VERSION"),
        "license": license,
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "linksOcct": has_occt,
        "occtLinkMode": effective_link,
        "embedsNistFtc09": true,
        "linksLibarchive": false,
        "embedsOrcaImage": false,
        "linksRoxmltree": false,
        "embeddedFixtures": ["nist_ftc_09_asme1_rd.stp", "box.step", "pair.step"],
    })
}
