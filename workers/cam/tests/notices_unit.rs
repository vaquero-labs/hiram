//! Unit tests for `workers/cam/src/notices.rs` (`R-1` / `R-3` / `R-5`) loaded directly via
//! `#[path = "../src/notices.rs"]` so `workers/cam/src/{cli.rs,lib.rs}` stay untouched in Wave 2A.

#[path = "../src/notices.rs"]
mod notices;

#[test]
fn cam_notices_with_occt_static_and_shared_are_accurate_and_omit_orca_and_roxmltree() {
    let shared = notices::render_notices_with_flags(true, "shared", env!("CARGO_PKG_LICENSE"));
    assert!(shared.contains("Artifact: hiram-cam"));
    assert!(shared.contains("(occt: shared)"));
    assert!(shared.contains("NIST FTC 09"));
    assert!(shared.contains("Open CASCADE Technology 8.0.1"));
    assert!(shared.contains("LGPL-2.1-only WITH OCCT-exception-1.0"));
    assert!(shared.contains("header material only"));
    assert!(shared.contains("section 6(b)"));
    assert!(shared.contains("Hiram Rust dependency notices"));
    assert!(!shared.contains("roxmltree"), "hiram-cam must not over-declare roxmltree");
    assert!(!shared.contains("OrcaSlicer"), "hiram-cam must not over-declare OrcaSlicer");
    assert!(!shared.contains("libarchive"), "hiram-cam must not over-declare libarchive");

    let static_txt = notices::render_notices_with_flags(true, "static", env!("CARGO_PKG_LICENSE"));
    assert!(static_txt.contains("(occt: static)"));
    assert!(static_txt.contains("section 6(a)"));

    let full = notices::render_full_notices_with_flags(true, "shared", env!("CARGO_PKG_LICENSE"));
    assert!(full.contains("GNU LESSER GENERAL PUBLIC LICENSE"));
    assert!(full.contains("Open CASCADE exception (version 1.0)"));
}

#[test]
fn cam_notices_without_occt_and_custom_license_omit_all_occt_claims() {
    let no_occt = notices::render_notices_with_flags(false, "static", "Apache-2.0");
    assert!(no_occt.contains("License: Apache-2.0"));
    assert!(no_occt.contains("(occt: none)"));
    assert!(no_occt.contains("NIST FTC 09"));
    assert!(no_occt.contains("without native-occt"));
    assert!(!no_occt.contains("LGPL-2.1"));
    assert!(!no_occt.contains("roxmltree"));

    let inv_none = notices::content_inventory_with_flags(false, "static", "Apache-2.0");
    assert_eq!(inv_none["artifact"], "hiram-cam");
    assert_eq!(inv_none["license"], "Apache-2.0");
    assert_eq!(inv_none["linksOcct"], false);
    assert_eq!(inv_none["occtLinkMode"], "none");
    assert_eq!(inv_none["linksRoxmltree"], false);
    assert_eq!(inv_none["linksLibarchive"], false);
    assert_eq!(inv_none["embedsOrcaImage"], false);

    let default_inv = notices::content_inventory();
    assert_eq!(default_inv["linksOcct"], cfg!(feature = "native-occt"));
    assert_eq!(default_inv["license"], env!("CARGO_PKG_LICENSE"));
    assert_eq!(notices::render_notices(), notices::render_notices_with_flags(
        cfg!(feature = "native-occt"),
        notices::occt_link_mode(),
        env!("CARGO_PKG_LICENSE"),
    ));
}
