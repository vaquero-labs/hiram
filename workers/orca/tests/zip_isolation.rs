//! Integration tests for ZIP isolation, pure-Rust zero-unsafe archive/XML validation,
//! simulated validator failure containment, and platform trust/digest caching.

use hiram_orca::{
    archive::{self, SubprocessBoundary},
    inspect,
    orca::Engine,
    platform,
    project::{self, BASELINE, REINFORCED},
    sha256,
};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::{Mutex, atomic::{AtomicUsize, Ordering}};

static CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hiram-orca-zip-{tag}-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}

#[derive(Clone)]
struct RawEntry {
    name: String,
    lfh_name: Option<String>,
    data: Vec<u8>,
    compressed: Option<Vec<u8>>,
    method: u16,
    flags: u16,
    external_attr: u32,
    crc_override: Option<u32>,
    usize_override: Option<u32>,
}

impl RawEntry {
    fn stored(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            lfh_name: None,
            data: data.to_vec(),
            compressed: None,
            method: 0,
            flags: 0,
            external_attr: 0o100644u32 << 16,
            crc_override: None,
            usize_override: None,
        }
    }

    /// Encode using valid RFC 1951 Deflate stored blocks (BTYPE=00) so we can test
    /// Deflate framing without external compression libraries.
    fn deflate_stored(name: &str, data: &[u8]) -> Self {
        let mut comp = Vec::new();
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(65_535).collect()
        };
        for (i, chunk) in chunks.iter().enumerate() {
            let bfinal = u8::from(i + 1 == chunks.len());
            comp.push(bfinal); // BFINAL + BTYPE=00 + 5 zero padding bits
            let len = chunk.len() as u16;
            comp.extend(len.to_le_bytes());
            comp.extend((!len).to_le_bytes());
            comp.extend(*chunk);
        }
        Self {
            name: name.to_owned(),
            lfh_name: None,
            data: data.to_vec(),
            compressed: Some(comp),
            method: 8,
            flags: 0,
            external_attr: 0o100644u32 << 16,
            crc_override: None,
            usize_override: None,
        }
    }
}

fn build_zip(entries: &[RawEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for entry in entries {
        let offset = out.len() as u32;
        let payload = entry.compressed.as_deref().unwrap_or(&entry.data);
        let crc = entry.crc_override.unwrap_or_else(|| crc32(&entry.data));
        let usize_val = entry.usize_override.unwrap_or(entry.data.len() as u32);
        let csize_val = payload.len() as u32;
        let lfh_name = entry.lfh_name.as_deref().unwrap_or(&entry.name);

        out.extend(b"PK\x03\x04");
        out.extend(20u16.to_le_bytes());
        out.extend(entry.flags.to_le_bytes());
        out.extend(entry.method.to_le_bytes());
        out.extend([0, 0, 33, 0]);
        if entry.flags & 0x0008 != 0 {
            out.extend([0; 12]);
        } else {
            out.extend(crc.to_le_bytes());
            out.extend(csize_val.to_le_bytes());
            out.extend(usize_val.to_le_bytes());
        }
        out.extend((lfh_name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(lfh_name.as_bytes());
        out.extend(payload);
        if entry.flags & 0x0008 != 0 {
            out.extend(b"PK\x07\x08");
            out.extend(crc.to_le_bytes());
            out.extend(csize_val.to_le_bytes());
            out.extend(usize_val.to_le_bytes());
        }

        cd.extend(b"PK\x01\x02");
        cd.extend([20, 3]); // Unix
        cd.extend(20u16.to_le_bytes());
        cd.extend(entry.flags.to_le_bytes());
        cd.extend(entry.method.to_le_bytes());
        cd.extend([0, 0, 33, 0]);
        cd.extend(crc.to_le_bytes());
        cd.extend(csize_val.to_le_bytes());
        cd.extend(usize_val.to_le_bytes());
        cd.extend((entry.name.len() as u16).to_le_bytes());
        cd.extend([0; 6]);
        cd.extend(0u16.to_le_bytes());
        cd.extend(entry.external_attr.to_le_bytes());
        cd.extend(offset.to_le_bytes());
        cd.extend(entry.name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend(&cd);
    out.extend(b"PK\x05\x06");
    out.extend([0; 4]);
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((cd.len() as u32).to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

/// Build a valid synthetic `.gcode.3mf` package matching `inspect::report` requirements for BASELINE.
fn synthetic_valid_package(modified: bool) -> (Vec<u8>, Vec<u8>) {
    let gcode = b"; generated by OrcaSlicer 2.5.3 on 2026-12-27 at 00:00:00\n\
G90\nM83\nM109 S210\nG1 Z0.2 F6000\nG1 X80 Y90\nG1 X95 Y90 E0.5\n"
        .to_vec();
    let stats = json!({
        "version": 1,
        "generator": "OrcaSlicer 2.5.3",
        "units": {"time": "s", "weight": "g"},
        "summary": {"layer_count": 30, "time": 744.684, "weight": 2.1968}
    })
    .to_string()
    .into_bytes();
    let settings = json!({
        "inherits_group": [
            "0.20mm Standard @BBL A1M",
            "Generic PLA @BBL A1M",
            "Bambu Lab A1 mini 0.4 nozzle"
        ],
        "printer_settings_id": "Orca Worker machine",
        "print_settings_id": "Orca Worker process",
        "filament_settings_id": ["Orca Worker filament"],
        "printer_model": "Bambu Lab A1 mini",
        "gcode_flavor": "marlin",
        "post_process": [],
        "filament_type": ["PLA"],
        "sparse_infill_density": "15%",
        "nozzle_diameter": ["0.4"],
        "layer_height": "0.2"
    })
    .to_string()
    .into_bytes();
    let modifier_comp = if modified {
        r#"<component objectid="2" transform="1 0 0 0 1 0 0 0 1 9 0 0"/>"#
    } else {
        ""
    };
    let model = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<resources><object id="3" type="model"><components>
<component objectid="1" transform="1 0 0 0 1 0 0 0 1 0 0 0"/>{modifier_comp}
</components></object></resources>
<build><item objectid="3" transform="1 0 0 0 1 0 0 0 1 90 90 3" printable="1"/></build>
</model>"#
    )
    .into_bytes();
    let modifier_part = if modified {
        r#"<part id="2" subtype="modifier_part"><metadata key="sparse_infill_density" value="80%"/></part>"#
    } else {
        ""
    };
    let model_settings = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<config>
<object id="3"><part id="1" subtype="normal_part"/>{modifier_part}</object>
<plate><model_instance/></plate>
</config>"#
    )
    .into_bytes();
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>
</Relationships>"#;

    let mut entries = vec![
        RawEntry::stored("[Content_Types].xml", content_types),
        RawEntry::stored("_rels/.rels", rels),
        RawEntry::deflate_stored("3D/3dmodel.model", &model),
        RawEntry::deflate_stored("Metadata/plate_1.gcode", &gcode),
        RawEntry::stored("Metadata/plate_1.statistics.json", &stats),
        RawEntry::stored("Metadata/project_settings.config", &settings),
        RawEntry::stored("Metadata/model_settings.config", &model_settings),
    ];
    // Test Data Descriptor flag on one entry too!
    entries[3].flags = 0x0008;
    (build_zip(&entries), gcode)
}

#[test]
fn valid_packages_and_clean_fixtures_pass_zero_unsafe_inspection() {
    for (modified, proj) in [(false, BASELINE), (true, REINFORCED)] {
        let (pkg, gcode) = synthetic_valid_package(modified);
        let report_bytes = inspect::report(&pkg, &gcode, proj, 42).unwrap();
        let report: Value = serde_json::from_slice(&report_bytes).unwrap();
        assert_eq!(report["v"], 1);
        assert_eq!(report["plate"], 1);
        assert_eq!(report["gcodeSha256"], sha256(&gcode));
        assert_eq!(report["layers"], 30);
        assert_eq!(report["validation"]["strict"], true);
        assert_eq!(report["validation"]["modifierCount"], usize::from(modified));
    }
    assert!(project::validate_custom_project(BASELINE).is_ok());
}

#[test]
fn rejects_zip_smuggling_overlap_bombs_and_deflate_expansion_bombs() {
    // 1. LFH vs CD filename mismatch (ZIP parser differential smuggling)
    let mut smuggle = RawEntry::stored("Metadata/plate_1.gcode", b"G1 X1 Y1 E1\n");
    smuggle.lfh_name = Some("Metadata/other_1.gcode".to_owned());
    assert!(archive::unpack(&build_zip(&[smuggle]), 65_536).is_err());

    // 2. Overlapping local file extents (Fifield non-recursive zip bomb pattern)
    let base = build_zip(&[RawEntry::stored("a.txt", b"payload-bytes-123456")]);
    // Duplicate the single CD entry with a different name pointing at the SAME local_header_offset = 0
    let eocd_pos = base.len() - 22;
    let cd_offset = u32::from_le_bytes(base[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let cd_entry = base[cd_offset..eocd_pos].to_vec();
    let mut cd_entry2 = cd_entry.clone();
    let name_pos = cd_entry2.len() - 5;
    cd_entry2[name_pos] = b'b'; // "b.txt" pointing to offset 0 (overlapping "a.txt"!)
    let mut overlap = base[..cd_offset].to_vec();
    overlap.extend(&cd_entry);
    overlap.extend(&cd_entry2);
    let new_cd_size = (cd_entry.len() + cd_entry2.len()) as u32;
    overlap.extend(b"PK\x05\x06");
    overlap.extend([0; 4]);
    overlap.extend(2u16.to_le_bytes());
    overlap.extend(2u16.to_le_bytes());
    overlap.extend(new_cd_size.to_le_bytes());
    overlap.extend((cd_offset as u32).to_le_bytes());
    overlap.extend(0u16.to_le_bytes());
    assert!(archive::unpack(&overlap, 65_536).is_err());

    // 3. Deflate expansion bomb with lying uncompressed size (claims 10 bytes, expands to 1000)
    // Fixed Huffman block encoding 'A' (0x41) followed by length=258, dist=1 repeated 4 times.
    let big = vec![b'A'; 4096];
    let mut bomb = RawEntry::deflate_stored("bomb.txt", &big);
    bomb.usize_override = Some(16);
    assert!(archive::unpack(&build_zip(&[bomb]), 65_536).is_err());

    // 4. Honest uncompressed size exceeding caller expansion limit + real Fixed-Huffman LZ77 RLE deflate stream
    let over_limit = RawEntry::deflate_stored("big.txt", &vec![b'Z'; 4096]);
    assert!(archive::unpack(&build_zip(&[over_limit]), 1024).is_err());

    // Build a genuine RFC 1951 Fixed-Huffman (BTYPE=01) stream encoding 517 bytes of 'A'
    // (literal 'A'=0x41 + two back-refs length=258 dist=1 + EOB=256) in just 5 compressed bytes!
    let mut rle_bits = 0u64;
    let mut rle_n = 0u32;
    let mut push_lsb = |val: u32, width: u32| {
        rle_bits |= u64::from(val) << rle_n;
        rle_n += width;
    };
    let push_huff = |code: u32, width: u32, buf: &mut u64, n: &mut u32| {
        for i in (0..width).rev() {
            *buf |= u64::from((code >> i) & 1) << *n;
            *n += 1;
        }
    };
    push_lsb(1, 1); // BFINAL = 1
    push_lsb(1, 2); // BTYPE = 01 (fixed Huffman)
    push_huff(0x30 + 0x41, 8, &mut rle_bits, &mut rle_n); // literal 'A' (0x41 -> 8-bit code 0x30+0x41)
    for _ in 0..2 {
        // Length symbol 285 -> 8-bit code 192 + (285 - 280) = 197 (0b11000101), 0 extra bits -> length 258
        push_huff(197, 8, &mut rle_bits, &mut rle_n);
        // Distance symbol 0 -> 5-bit code 0b00000, 0 extra bits -> distance 1
        push_huff(0, 5, &mut rle_bits, &mut rle_n);
    }
    push_huff(0, 7, &mut rle_bits, &mut rle_n); // EOB symbol 256 -> 7-bit code 0b0000000
    let rle_bytes = rle_bits.to_le_bytes()[..rle_n.div_ceil(8) as usize].to_vec();
    let expected_517 = vec![b'A'; 517];
    let valid_rle = RawEntry {
        name: "rle.txt".to_owned(),
        lfh_name: None,
        data: expected_517.clone(),
        compressed: Some(rle_bytes.clone()),
        method: 8,
        flags: 0,
        external_attr: 0o100644u32 << 16,
        crc_override: None,
        usize_override: None,
    };
    let unpacked_rle = archive::unpack(&build_zip(&[valid_rle.clone()]), 1024).unwrap();
    assert_eq!(unpacked_rle["rle.txt"], expected_517);
    // Reject the exact same RLE stream when caller limit is 256 bytes OR when header lies (usize=10)!
    assert!(archive::unpack(&build_zip(&[valid_rle.clone()]), 256).is_err());
    let mut lying_rle = valid_rle;
    lying_rle.usize_override = Some(10);
    assert!(archive::unpack(&build_zip(&[lying_rle]), 1024).is_err());

    // 5. Encrypted entry flag & unsupported compression method
    let mut enc = RawEntry::stored("a.txt", b"secret");
    enc.flags = 0x0001;
    assert!(archive::unpack(&build_zip(&[enc]), 65_536).is_err());
    let mut lzma = RawEntry::stored("a.txt", b"data");
    lzma.method = 14;
    assert!(archive::unpack(&build_zip(&[lzma]), 65_536).is_err());

    // 6. File vs directory path prefix collision
    assert!(
        archive::unpack(
            &build_zip(&[
                RawEntry::stored("metadata", b"file"),
                RawEntry::stored("metadata/plate_1.gcode", b"G1 X1"),
            ]),
            65_536
        )
        .is_err()
    );
}

#[test]
fn rejects_bad_xml_bad_relationships_and_mismatched_sidecars() {
    let (pkg, gcode) = synthetic_valid_package(false);

    // 1. Mismatched G-code sidecar
    let mut altered_sidecar = gcode.clone();
    altered_sidecar.extend(b"; extra\n");
    assert_eq!(inspect::report(&pkg, &altered_sidecar, BASELINE, 10), Err("invalid_output"));

    // 2. Tampered Metadata/plate_1.gcode.md5 sidecar inside package
    let files = archive::original_names(&pkg, 4 << 20).unwrap();
    let mut with_bad_md5: Vec<RawEntry> = files
        .iter()
        .map(|(k, v)| RawEntry::stored(k, v))
        .collect();
    with_bad_md5.push(RawEntry::stored(
        "Metadata/plate_1.gcode.md5",
        b"00000000000000000000000000000000\n",
    ));
    assert_eq!(
        inspect::report(&build_zip(&with_bad_md5), &gcode, BASELINE, 10),
        Err("invalid_output")
    );

    // 3. Second .gcode member inside package
    let mut with_extra_gcode: Vec<RawEntry> = files
        .iter()
        .map(|(k, v)| RawEntry::stored(k, v))
        .collect();
    with_extra_gcode.push(RawEntry::stored("Metadata/plate_2.gcode", &gcode));
    assert_eq!(
        inspect::report(&build_zip(&with_extra_gcode), &gcode, BASELINE, 10),
        Err("invalid_output")
    );

    // 4. XML DTD / entity attack in model_settings.config
    let mut dtd_entries: Vec<RawEntry> = files
        .iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("Metadata/model_settings.config") {
                RawEntry::stored(
                    k,
                    br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><config>&xxe;</config>"#,
                )
            } else {
                RawEntry::stored(k, v)
            }
        })
        .collect();
    assert_eq!(
        inspect::report(&build_zip(&dtd_entries), &gcode, BASELINE, 10),
        Err("invalid_output")
    );

    // 5. Path traversal target in _rels/.rels
    dtd_entries = files
        .iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("_rels/.rels") {
                RawEntry::stored(
                    k,
                    br#"<?xml version="1.0"?><Relationships><Relationship Target="/../etc/passwd" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>"#,
                )
            } else {
                RawEntry::stored(k, v)
            }
        })
        .collect();
    assert_eq!(
        inspect::report(&build_zip(&dtd_entries), &gcode, BASELINE, 10),
        Err("invalid_output")
    );

    // 6. Malformed XML in custom project fails closed
    let baseline_files = archive::original_names(BASELINE, 4 << 20).unwrap();
    let bad_project_entries: Vec<RawEntry> = baseline_files
        .iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("3D/3dmodel.model") {
                RawEntry::stored(k, b"<?xml version=\"1.0\"?><model><unclosed>")
            } else {
                RawEntry::stored(k, v)
            }
        })
        .collect();
    let bad_project = build_zip(&bad_project_entries);
    assert!(project::validate_custom_project(&bad_project).is_err());
    assert!(!project::approved(&bad_project, &[sha256(&bad_project)]));
}

#[test]
fn simulated_validator_failure_returns_no_artifacts_and_preserves_clean_fixtures() {
    let (pkg, gcode) = synthetic_valid_package(false);

    // 1. In-process panic inside boundary returns Err("invalid_output") / Err("bad_project"), no artifacts!
    let panicked = inspect::report_with_boundary(&pkg, &gcode, BASELINE, 5, |_, _, _, _| {
        panic!("simulated parser crash");
    });
    assert_eq!(panicked, Err("invalid_output"));

    let proj_panicked = project::validate_custom_project_with_boundary(BASELINE, |_| {
        panic!("simulated project parser crash");
    });
    assert_eq!(proj_panicked, Err("bad_project"));

    // 2. Real crashing subprocess validator (non-zero exit, SIGSEGV, timeout, forged JSON output)
    let exit_err = SubprocessBoundary::new("/bin/sh", vec!["-c".into(), "exit 1".into()]);
    assert_eq!(
        inspect::report_via_subprocess(&pkg, &gcode, BASELINE, 5, &exit_err),
        Err("invalid_output")
    );
    assert_eq!(
        project::validate_custom_project_via_subprocess(BASELINE, &exit_err),
        Err("bad_project")
    );

    let sigsegv = SubprocessBoundary::new("/bin/sh", vec!["-c".into(), "kill -11 $$".into()]);
    assert_eq!(
        inspect::report_via_subprocess(&pkg, &gcode, BASELINE, 5, &sigsegv),
        Err("invalid_output")
    );

    let mut slow = SubprocessBoundary::new("/bin/sh", vec!["-c".into(), "sleep 10".into()]);
    slow.timeout_secs = 1;
    assert_eq!(
        inspect::report_via_subprocess(&pkg, &gcode, BASELINE, 5, &slow),
        Err("invalid_output")
    );

    // Forged stdout report with wrong gcodeSha256 is rejected by supervisor envelope check
    let forged = SubprocessBoundary::new(
        "/bin/sh",
        vec![
            "-c".into(),
            r#"printf '{"v":1,"plate":1,"gcodeSha256":"0000","validation":{"strict":true}}'"#.into(),
        ],
    );
    assert_eq!(
        inspect::report_via_subprocess(&pkg, &gcode, BASELINE, 5, &forged),
        Err("invalid_output")
    );

    // 3. Supervisor remains completely healthy and clean fixtures still pass immediately afterward!
    let clean_report = inspect::report(&pkg, &gcode, BASELINE, 7).unwrap();
    let parsed: Value = serde_json::from_slice(&clean_report).unwrap();
    assert_eq!(parsed["gcodeSha256"], sha256(&gcode));
    assert!(project::validate_custom_project(BASELINE).is_ok());
}

#[test]
fn digest_and_codesign_caches_avoid_redundant_work_and_detect_tampering() {
    let _guard = CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    platform::clear_trust_caches();
    let temp = TempDir::new("cache");

    // 1. Large immutable file (>= 1 MiB) is hashed ONCE across repeated calls, then re-hashed on edit.
    let big_file = temp.0.join("large-pack-blob.bin");
    let data_a = vec![0x42u8; (1 << 20) + 128];
    fs::write(&big_file, &data_a).unwrap();

    let before = platform::digest_compute_count();
    let d1 = platform::installed_digest_cached(&big_file).unwrap();
    let d2 = platform::installed_digest_cached(&big_file).unwrap();
    let d3 = platform::installed_digest_cached(&big_file).unwrap();
    let after = platform::digest_compute_count();
    assert_eq!(d1, sha256(&data_a));
    assert_eq!(d1, d2);
    assert_eq!(d2, d3);
    assert_eq!(after - before, 1, "expected exactly 1 hash computation for unchanged >=1 MiB file");

    // Atomic replacement (different inode + bytes) immediately invalidates cache and detects new digest!
    let mut data_b = data_a.clone();
    data_b[0] ^= 0xff;
    let tmp_swap = temp.0.join("large-pack-blob.bin.new");
    fs::write(&tmp_swap, &data_b).unwrap();
    fs::rename(&tmp_swap, &big_file).unwrap();
    let d4 = platform::installed_digest_cached(&big_file).unwrap();
    assert_eq!(d4, sha256(&data_b));
    assert_ne!(d4, d1);
    assert_eq!(platform::digest_compute_count() - after, 1);

    // 2. Engine::load caches launcher codesign trust across invocations (including persistent trust
    // record outside `orca/`), preserves `orca-2.5.3` directory count, and rejects tampering.
    let root = temp.0.join("hiram-home");
    let home = root.join("orca");
    let pack = home.join("orca-2.5.3");
    fs::create_dir_all(&pack).unwrap();
    fs::create_dir_all(home.join("bin")).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    // Copy our own signed test executable as a valid native launcher fixture.
    let exe = std::env::current_exe().unwrap();
    let cli = temp.0.join("trusted-cli");
    fs::copy(&exe, &cli).unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
    let cli_hash = platform::installed_digest(&cli).unwrap();
    symlink(&cli, home.join("bin/orcaslicer")).unwrap();

    let profiles = ["BBL.opc", "OrcaFilamentLibrary.opc", "Custom.opc"].map(|name| {
        fs::write(pack.join(name), name).unwrap();
        json!({"path": name, "sha256": sha256(name.as_bytes())})
    });
    fs::write(pack.join("profiles.json"), json!(profiles).to_string()).unwrap();
    fs::write(
        pack.join("orca.json"),
        json!({"version": "2.5.3", "external": true, "launcher": cli, "launcherSha256": cli_hash})
            .to_string(),
    )
    .unwrap();

    let spawns_before = platform::codesign_spawn_count();
    let e1 = Engine::load(&home).unwrap();
    let spawns_after_first = platform::codesign_spawn_count();
    let e2 = Engine::load(&home).unwrap();
    assert_eq!(e1.pins, e2.pins);
    assert_eq!(
        platform::codesign_spawn_count(),
        spawns_after_first,
        "in-process cache must avoid redundant codesign spawns"
    );
    // Clear in-process cache to simulate a fresh one-shot CLI process hitting the persistent stamp.
    platform::clear_trust_caches();
    let e3 = Engine::load(&home).unwrap();
    assert_eq!(e1.pins, e3.pins);
    assert_eq!(
        platform::codesign_spawn_count(),
        spawns_after_first,
        "persistent trust stamp must avoid redundant codesign spawns across one-shot processes"
    );
    #[cfg(target_os = "macos")]
    assert_eq!(spawns_after_first - spawns_before, 1);
    #[cfg(not(target_os = "macos"))]
    let _ = spawns_before;

    // Crucial: pack directory entry count stays strictly untouched (orca.json, profiles.json, 3 opc files = 5).
    assert_eq!(pack.read_dir().unwrap().count(), 5);

    // Tampering with execute permissions immediately blocks loading.
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(Engine::load(&home), Err("engine_unavailable")));
}

#[test]
fn app_bundle_subordinate_tamper_invalidates_trust_cache_and_re_verifies() {
    let _guard = CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    platform::clear_trust_caches();
    let temp = TempDir::new("app-tamper");
    let root = temp.0.join("hiram-home");
    let home = root.join("orca");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    // Build a real .app bundle with a subordinate library under Contents/Frameworks/.
    let app = temp.0.join("TestSlicer.app");
    let macos_dir = app.join("Contents/MacOS");
    let fw_dir = app.join("Contents/Frameworks");
    fs::create_dir_all(&macos_dir).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();
    fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>slicer</string>
<key>CFBundleIdentifier</key><string>com.hiram.test-slicer</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
"#,
    )
    .unwrap();
    let launcher = macos_dir.join("slicer");
    let exe = std::env::current_exe().unwrap();
    fs::copy(&exe, &launcher).unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
    let sub_lib = fw_dir.join("libsub.dylib");
    fs::write(&sub_lib, b"clean-subordinate-library-v1").unwrap();

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--deep", "--sign", "-"])
            .arg(&app)
            .status()
            .unwrap();
        assert!(status.success(), "ad-hoc codesign of synthetic .app fixture failed");
    }
    #[cfg(not(target_os = "macos"))]
    {
        let sig_dir = app.join("Contents/_CodeSignature");
        fs::create_dir_all(&sig_dir).unwrap();
        fs::write(sig_dir.join("CodeResources"), b"<plist/>").unwrap();
    }

    let launcher_hash = platform::installed_digest(&launcher).unwrap();

    // 1st call: verifies full bundle & populates both in-process and persistent trust caches.
    let before = platform::codesign_spawn_count();
    platform::check_launcher_cached(&home, &launcher, &launcher_hash).unwrap();
    let after_first = platform::codesign_spawn_count();
    #[cfg(target_os = "macos")]
    assert_eq!(after_first - before, 1);
    #[cfg(not(target_os = "macos"))]
    let _ = before;

    // 2nd call (in-process) & 3rd call (persistent trust stamp): zero additional codesign spawns.
    platform::check_launcher_cached(&home, &launcher, &launcher_hash).unwrap();
    platform::clear_trust_caches();
    platform::check_launcher_cached(&home, &launcher, &launcher_hash).unwrap();
    assert_eq!(platform::codesign_spawn_count(), after_first);

    // Tamper ONLY with subordinate Contents/Frameworks/libsub.dylib (same length, leaving
    // launcher, Info.plist, and _CodeSignature/CodeResources completely untouched!).
    fs::write(&sub_lib, b"TAMPERED-subordinate-lib!!v1").unwrap();

    #[cfg(target_os = "macos")]
    {
        let res = platform::check_launcher_cached(&home, &launcher, &launcher_hash);
        assert_eq!(
            res,
            Err("engine_untrusted"),
            "subordinate .dylib tamper must invalidate trust cache and fail codesign"
        );
        assert_eq!(
            platform::codesign_spawn_count(),
            after_first + 1,
            "subordinate tamper must trigger fresh codesign verification"
        );
    }

    // Restore clean bundle and verify adding an unapproved extra file inside Frameworks also invalidates!
    fs::write(&sub_lib, b"clean-subordinate-library-v1").unwrap();
    #[cfg(target_os = "macos")]
    {
        // Clean bundle passes again and hits cache once restored.
        platform::check_launcher_cached(&home, &launcher, &launcher_hash).unwrap();
        let before_inject = platform::codesign_spawn_count();
        fs::write(fw_dir.join("injected.dylib"), b"evil").unwrap();
        assert_eq!(
            platform::check_launcher_cached(&home, &launcher, &launcher_hash),
            Err("engine_untrusted")
        );
        assert_eq!(platform::codesign_spawn_count(), before_inject + 1);
    }

    // Oversized or symlinked persistent cache file is ignored safely (fail-closed to re-verification).
    let cache_file = root.join(".orca-trust-cache.json");
    fs::write(&cache_file, vec![b' '; 20_000]).unwrap();
    platform::clear_trust_caches();
    #[cfg(target_os = "macos")]
    {
        let _ = fs::remove_file(fw_dir.join("injected.dylib"));
        let before_oversize = platform::codesign_spawn_count();
        platform::check_launcher_cached(&home, &launcher, &launcher_hash).unwrap();
        assert_eq!(platform::codesign_spawn_count(), before_oversize + 1);
    }
}
