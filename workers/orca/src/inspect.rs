use crate::profiles::{BAMBU_A1_MINI_ID, PrinterProfile, PrinterProfileRegistry};
use crate::project::{BASELINE, REINFORCED};
use crate::protocol::MAX_OUTPUT;
use crate::{Result, archive, sha256};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::str::from_utf8;

const XML_NODES_LIMIT: u32 = 400_000;

/// Materialize the default `slice.v1` A1 mini user presets under `config`.
pub fn profiles(config: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let registry = PrinterProfileRegistry::locked();
    profiles_for(config, registry.default_profile())
}

/// Materialize user presets for any locked `PrinterProfile` from `PrinterProfileRegistry`.
pub fn profiles_for(
    config: &std::path::Path,
    profile: &PrinterProfile,
) -> Result<Vec<std::path::PathBuf>> {
    profile.materialize_user_presets(config)
}

fn parse_bounded_xml<'a>(data: &'a [u8], err: &'static str) -> Result<roxmltree::Document<'a>> {
    if data.contains(&0) {
        return Err(err);
    }
    let text = from_utf8(data).map_err(|_| err)?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(err);
    }
    let options = roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: XML_NODES_LIMIT };
    roxmltree::Document::parse_with_options(text, options).map_err(|_| err)
}

fn validate_package_xml_relationships(
    files: &std::collections::HashMap<String, Vec<u8>>,
) -> Result<()> {
    let err = "invalid_output";
    if let Some(types) = files.get("[content_types].xml") {
        let doc = parse_bounded_xml(types, err)?;
        if doc.root_element().tag_name().name() != "Types" {
            return Err(err);
        }
    }
    if let Some(rels) = files.get("_rels/.rels") {
        let doc = parse_bounded_xml(rels, err)?;
        if doc.root_element().tag_name().name() != "Relationships" {
            return Err(err);
        }
        let mut saw_model = false;
        for rel in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
        {
            let target = rel.attribute("Target").ok_or(err)?;
            let normalized = target.trim_start_matches('/');
            if normalized.is_empty()
                || normalized.contains(['\\', ':'])
                || normalized.bytes().any(|b| b < 0x20 || b == 0x7f)
                || normalized.split('/').any(|seg| matches!(seg, "" | "." | ".."))
            {
                return Err(err);
            }
            if rel
                .attribute("Type")
                .is_some_and(|t| t.ends_with("/3dmodel"))
            {
                if !normalized.eq_ignore_ascii_case("3d/3dmodel.model") {
                    return Err(err);
                }
                saw_model = true;
            }
        }
        if !saw_model {
            return Err(err);
        }
    }
    Ok(())
}

fn translation(node: roxmltree::Node) -> Result<[f64; 3]> {
    let values: Vec<f64> = node.attribute("transform").ok_or("placement_mismatch")?
        .split_ascii_whitespace().map(str::parse).collect::<std::result::Result<_,_>>()
        .map_err(|_| "placement_mismatch")?;
    if values.len() != 12 || values[..9] != [1.,0.,0.,0.,1.,0.,0.,0.,1.] ||
        values.iter().any(|v| !v.is_finite()) { return Err("placement_mismatch"); }
    Ok([values[9], values[10], values[11]])
}

fn placement(
    data: &[u8],
    modified: bool,
    fixture: bool,
    profile: &PrinterProfile,
) -> Result<()> {
    let err = "placement_mismatch";
    let model = parse_bounded_xml(data, err)?;
    let nodes = |name: &str| {
        model
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == name)
            .collect::<Vec<_>>()
    };
    let items = nodes("item");
    let parts = nodes("component");
    let objects = nodes("object");
    if model.root_element().attribute("unit") != Some("millimeter") {
        return Err(err);
    }
    // Preserve exact `slice.v1` fixture placement invariants on the locked A1 mini profile.
    if fixture && profile.id == BAMBU_A1_MINI_ID {
        if objects.len() != 1
            || items.len() != 1
            || parts.len() != 1 + usize::from(modified)
            || items[0].attribute("objectid") != objects[0].attribute("id")
            || items[0].attribute("printable") != Some("1")
        {
            return Err(err);
        }
        let base = translation(items[0])?;
        for (i, part) in parts.iter().enumerate() {
            let offset = translation(*part)?;
            let center = [base[0] + offset[0], base[1] + offset[1], base[2] + offset[2]];
            if center != [[90., 90., 3.], [99., 90., 3.]][i] {
                return Err(err);
            }
        }
        return Ok(());
    }

    // General multi-body / multi-printer placement check: every printable item must
    // reference a declared object and have a finite rigid translation within the
    // selected printer profile's locked build volume.
    if objects.is_empty() || items.is_empty() {
        return Err(err);
    }
    let object_ids: HashSet<&str> = objects
        .iter()
        .filter_map(|o| o.attribute("id"))
        .collect();
    let bv = &profile.build_volume;
    let in_bounds = |pt: [f64; 3]| {
        pt[0] >= bv.x_min_mm - 1e-6
            && pt[0] <= bv.x_max_mm + 1e-6
            && pt[1] >= bv.y_min_mm - 1e-6
            && pt[1] <= bv.y_max_mm + 1e-6
            && pt[2] >= bv.z_min_mm - 1e-6
            && pt[2] <= bv.z_max_mm + 1e-6
    };
    let mut printable_items = 0usize;
    for item in &items {
        let printable = item.attribute("printable").unwrap_or("1");
        if printable == "0" {
            continue;
        }
        if printable != "1" {
            return Err(err);
        }
        let obj_id = item.attribute("objectid").ok_or(err)?;
        if !object_ids.contains(obj_id) {
            return Err(err);
        }
        let base = if item.attribute("transform").is_some() {
            translation(*item)?
        } else {
            [0.0, 0.0, 0.0]
        };
        if !in_bounds(base) {
            return Err(err);
        }
        printable_items += 1;
    }
    if printable_items == 0 {
        return Err(err);
    }
    for part in &parts {
        if part.attribute("transform").is_some() {
            let _ = translation(*part)?;
        }
    }
    Ok(())
}

// A valid estimate is still an engine prediction. It cannot establish actual
// consumption or authorize a stock movement.
fn statistics(stats: &[u8], fixture: bool) -> Result<Value> {
    let err = "invalid_output";
    let stats: Value = serde_json::from_slice(stats).map_err(|_| err)?;
    if stats["version"] != 1 || stats["generator"] != "OrcaSlicer 2.5.3" ||
        stats["units"]["time"] != "s" || stats["units"]["weight"] != "g" ||
        stats["summary"]["layer_count"].as_u64().unwrap_or(0) == 0 ||
        ["time", "weight"].iter().any(|key| {
            !stats["summary"][*key].as_f64().is_some_and(|n| n.is_finite() && n > 0.)
        }) ||
        (fixture && stats["summary"]["layer_count"] != 30) {
        return Err(err);
    }
    Ok(stats)
}

/// Inspect a sliced `.gcode.3mf` package and sidecar G-code inside a zero-unsafe,
/// bounded, panic-isolated boundary using the default locked `slice.v1` A1 mini profile.
/// Any malformed archive, XML bomb, sidecar mismatch, or unexpected fault returns
/// `Err(...)` and produces zero artifacts.
pub fn report(package: &[u8], sidecar: &[u8], project: &[u8], elapsed: u128) -> Result<Vec<u8>> {
    let registry = PrinterProfileRegistry::locked();
    report_for_profile(package, sidecar, project, elapsed, registry.default_profile())
}

/// Inspect a sliced `.gcode.3mf` package against an explicit locked `PrinterProfile`
/// from `PrinterProfileRegistry`, failing closed on cross-printer or setting drift.
pub fn report_for_profile(
    package: &[u8],
    sidecar: &[u8],
    project: &[u8],
    elapsed: u128,
    profile: &PrinterProfile,
) -> Result<Vec<u8>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        report_inner(package, sidecar, project, elapsed, profile)
    }))
    .unwrap_or(Err("invalid_output"))
}

/// Execute inspection through an injectable fault-isolated boundary (returning zero
/// artifacts whenever the validator fails or panics).
pub fn report_with_boundary<F>(
    package: &[u8],
    sidecar: &[u8],
    project: &[u8],
    elapsed: u128,
    boundary: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8], &[u8], &[u8], u128) -> Result<Vec<u8>>,
{
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        boundary(package, sidecar, project, elapsed)
    }))
    .unwrap_or(Err("invalid_output"))?;
    verify_report_envelope(&result, sidecar)?;
    Ok(result)
}

/// Execute package inspection in an isolated child process using length-prefixed
/// binary framing. If the child crashes, hangs, exits non-zero, or returns a report
/// whose digest disagrees with `sidecar`, returns `Err("invalid_output")` with zero artifacts.
pub fn report_via_subprocess(
    package: &[u8],
    sidecar: &[u8],
    project: &[u8],
    elapsed: u128,
    boundary: &archive::SubprocessBoundary,
) -> Result<Vec<u8>> {
    let frame = encode_inspect_frame(package, sidecar, project, elapsed)?;
    let out = boundary.run(&frame).map_err(|_| "invalid_output")?;
    verify_report_envelope(&out, sidecar)?;
    Ok(out)
}

/// Child-side stdin/stdout entry point for out-of-process package inspection.
pub fn run_inspect_validator_stdio() -> Result<()> {
    let mut input = Vec::new();
    let max_frame = (MAX_OUTPUT * 3) as u64;
    std::io::stdin()
        .take(max_frame + 1)
        .read_to_end(&mut input)
        .map_err(|_| "invalid_output")?;
    if input.len() as u64 > max_frame {
        return Err("invalid_output");
    }
    let (package, sidecar, project, elapsed) = decode_inspect_frame(&input)?;
    let out = report(package, sidecar, project, elapsed)?;
    std::io::stdout().write_all(&out).map_err(|_| "invalid_output")?;
    Ok(())
}

pub fn encode_inspect_frame(
    package: &[u8],
    sidecar: &[u8],
    project: &[u8],
    elapsed: u128,
) -> Result<Vec<u8>> {
    let pkg_len = u32::try_from(package.len()).map_err(|_| "invalid_output")?;
    let sc_len = u32::try_from(sidecar.len()).map_err(|_| "invalid_output")?;
    let prj_len = u32::try_from(project.len()).map_err(|_| "invalid_output")?;
    let mut buf = Vec::with_capacity(12 + 16 + package.len() + sidecar.len() + project.len());
    buf.extend(pkg_len.to_le_bytes());
    buf.extend(package);
    buf.extend(sc_len.to_le_bytes());
    buf.extend(sidecar);
    buf.extend(prj_len.to_le_bytes());
    buf.extend(project);
    buf.extend(elapsed.to_le_bytes());
    Ok(buf)
}

pub fn decode_inspect_frame(bytes: &[u8]) -> Result<(&[u8], &[u8], &[u8], u128)> {
    let err = "invalid_output";
    let mut off = 0usize;
    let take_slice = |off: &mut usize| -> Result<&[u8]> {
        let len_bytes: [u8; 4] = bytes.get(*off..*off + 4).ok_or(err)?.try_into().map_err(|_| err)?;
        *off += 4;
        let len = u32::from_le_bytes(len_bytes) as usize;
        let end = off.checked_add(len).ok_or(err)?;
        let slice = bytes.get(*off..end).ok_or(err)?;
        *off = end;
        Ok(slice)
    };
    let package = take_slice(&mut off)?;
    let sidecar = take_slice(&mut off)?;
    let project = take_slice(&mut off)?;
    let elapsed_bytes: [u8; 16] =
        bytes.get(off..off + 16).ok_or(err)?.try_into().map_err(|_| err)?;
    off += 16;
    if off != bytes.len() {
        return Err(err);
    }
    Ok((package, sidecar, project, u128::from_le_bytes(elapsed_bytes)))
}

fn verify_report_envelope(report_bytes: &[u8], sidecar: &[u8]) -> Result<()> {
    let err = "invalid_output";
    let val: Value = serde_json::from_slice(report_bytes).map_err(|_| err)?;
    if val["v"] != 1
        || val["plate"] != 1
        || val["gcodeSha256"].as_str() != Some(sha256(sidecar).as_str())
        || val["validation"]["strict"] != true
    {
        return Err(err);
    }
    Ok(())
}

fn report_inner(
    package: &[u8],
    sidecar: &[u8],
    project: &[u8],
    elapsed: u128,
    profile: &PrinterProfile,
) -> Result<Vec<u8>> {
    let err = "invalid_output";
    let files = archive::unpack(package, MAX_OUTPUT * 3).map_err(|_| err)?;
    validate_package_xml_relationships(&files)?;
    let modified = project == REINFORCED;
    let fixture = modified || project == BASELINE;
    placement(
        files.get("3d/3dmodel.model").ok_or(err)?,
        modified,
        fixture,
        profile,
    )?;
    if files.keys().filter(|s| s.ends_with(".gcode") || s.ends_with(".bgcode")).count() != 1 {
        return Err(err);
    }
    let gcode = files.get("metadata/plate_1.gcode").ok_or(err)?;
    if gcode != sidecar { return Err(err); }
    if let Some(md5_bytes) = files.get("metadata/plate_1.gcode.md5") {
        let declared = from_utf8(md5_bytes).map_err(|_| err)?.trim();
        if declared.len() != 32
            || !declared.bytes().all(|b| b.is_ascii_hexdigit())
            || !declared.eq_ignore_ascii_case(&archive::md5_hex(gcode))
        {
            return Err(err);
        }
    }
    let stats = files.get("metadata/plate_1.statistics.json").ok_or(err)?;
    let stats = statistics(stats, fixture && profile.id == BAMBU_A1_MINI_ID)?;
    let text = from_utf8(gcode).map_err(|_| err)?;
    let moves = text.lines().filter(|line| {
        let line = line.split(';').next().unwrap_or("");
        line.starts_with("G1 ") && line.contains(" E") && (line.contains(" X") || line.contains(" Y"))
    }).count();
    if moves == 0 || text.as_bytes().contains(&0) { return Err(err); }
    let settings = files.get("metadata/project_settings.config").ok_or(err)?;
    let config: Value = serde_json::from_slice(settings).map_err(|_| err)?;
    profile.validate_project_settings(&config)?;
    let model = files.get("metadata/model_settings.config").ok_or(err)?;
    let xml = parse_bounded_xml(model, err)?;
    let modifiers: Vec<_> = xml
        .descendants()
        .filter(|n| n.has_tag_name("part") && n.attribute("subtype") == Some("modifier_part"))
        .collect();
    if fixture && profile.id == BAMBU_A1_MINI_ID {
        for (tag, count) in [("plate", 1), ("object", 1), ("model_instance", 1)] {
            if xml.descendants().filter(|n| n.has_tag_name(tag)).count() != count {
                return Err(err);
            }
        }
        if xml.descendants().filter(|n| n.has_tag_name("part")).count() != 1 + usize::from(modified)
            || modifiers.len() != usize::from(modified)
            || modified
                && !modifiers[0].children().any(|n| {
                    n.attribute("key") == Some("sparse_infill_density")
                        && n.attribute("value") == Some("80%")
                })
        {
            return Err("modifier_mismatch");
        }
    } else {
        if xml.descendants().filter(|n| n.has_tag_name("plate")).count() != 1
            || xml.descendants().filter(|n| n.has_tag_name("object")).count() == 0
            || xml.descendants().filter(|n| n.has_tag_name("model_instance")).count() == 0
            || xml.descendants().filter(|n| n.has_tag_name("part")).count() == 0
        {
            return Err(err);
        }
        if modified
            && (modifiers.len() != 1
                || !modifiers[0].children().any(|n| {
                    n.attribute("key") == Some("sparse_infill_density")
                        && n.attribute("value") == Some("80%")
                }))
        {
            return Err("modifier_mismatch");
        }
    }
    let mut report_val = json!({
        "v":1,"plate":1,"gcodeSha256":sha256(gcode),"effectiveSettingsSha256":sha256(settings),
        "elapsedMs":elapsed,"warnings":null,"resources":null,
        "estimates":{"timeSeconds":stats["summary"]["time"],"weightGrams":stats["summary"]["weight"]},
        "layers":stats["summary"]["layer_count"],
        "validation":{"strict":true,"profilesMatch":true,"modifierCount":modifiers.len(),
                      "fixturePlacementChecked":fixture && profile.id == BAMBU_A1_MINI_ID,
                      "linearExtrusionCommands":moves}
    });
    if profile.id != BAMBU_A1_MINI_ID {
        report_val["printerProfileId"] = json!(profile.id);
        report_val["printerProfileSha256"] = json!(profile.profile_sha256());
    }
    Ok(report_val.to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_require_positive_numbers_in_seconds_and_grams() {
        let stats = json!({"version":1,"generator":"OrcaSlicer 2.5.3",
            "units":{"time":"s","weight":"g"},
            "summary":{"layer_count":30,"time":744.684,"weight":2.1968}});
        let check = |s: &Value| statistics(&serde_json::to_vec(s).unwrap(), true);
        assert_eq!(check(&stats).unwrap(), stats);
        for field in ["time", "weight"] {
            let mut bad = stats.clone();
            bad["summary"].as_object_mut().unwrap().remove(field);
            assert_eq!(check(&bad), Err("invalid_output"));
            for value in [Value::Null, json!("1"), json!(true), json!(0), json!(-0.1)] {
                bad["summary"][field] = value;
                assert_eq!(check(&bad), Err("invalid_output"));
            }
            let mut wrong_units = stats.clone();
            wrong_units["units"][field] = json!("other");
            assert_eq!(check(&wrong_units), Err("invalid_output"));
        }
    }
}

#[test]
fn embedded_profile_ids_are_part_of_slice_v1() {
    let scratch = crate::platform::Scratch::new(&std::env::temp_dir()).unwrap();
    let paths = profiles(scratch.path()).unwrap();
    for (file, (id, base)) in paths.iter().zip([
        ("Orca Worker process", "0.20mm Standard @BBL A1M"),
        ("Orca Worker machine", "Bambu Lab A1 mini 0.4 nozzle"),
        ("Orca Worker filament", "Generic PLA @BBL A1M"),
    ]) {
        let value: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(value["name"], id);
        assert_eq!(value["inherits"], base);
    }
}
