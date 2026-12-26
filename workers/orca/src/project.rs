//! Input policy shared by the queue, one-shot CLI, and slicer.
use crate::{Result, archive, sha256};
use std::str::from_utf8;

pub const BASELINE: &[u8] = include_bytes!("../examples/fixtures/baseline.3mf");
pub(crate) const REINFORCED: &[u8] = include_bytes!("../examples/fixtures/reinforced.3mf");
pub(crate) const BUILT_INS: [&[u8]; 2] = [BASELINE, REINFORCED];

pub fn approved(project: &[u8], extra: &[String]) -> bool {
    approved_digest(project, extra).is_ok()
}

pub(crate) fn approved_digest(project: &[u8], extra: &[String]) -> Result<String> {
    let digest = sha256(project);
    if permitted(project, &digest, extra) { Ok(digest) } else { Err("bad_project") }
}

/// The caller must first verify the digest against these exact bytes.
pub(crate) fn permitted(project: &[u8], digest: &str, extra: &[String]) -> bool {
    BUILT_INS.contains(&project) ||
        (extra.iter().any(|d| d == digest) && custom_body(project).is_ok())
}

/// Approved custom bodies must use the baseline container. Only the vertices
/// and triangles of object 1 can change. The job cannot add executable data.
fn custom_body(project: &[u8]) -> Result<()> {
    const MODEL: &str = "3d/3dmodel.model";
    let err = "bad_project";
    let mut expected = archive::unpack(BASELINE, 1 << 20)?;
    let mut files = archive::unpack(project, 12 << 20).map_err(|_| err)?;
    let original = expected.remove(MODEL).ok_or(err)?;
    let model = files.remove(MODEL).ok_or(err)?;
    for name in ["plate", "plate_no_light", "top", "pick"] {
        let path = format!("metadata/{name}_1.png");
        let png = files.remove(&path).ok_or(err)?;
        let reference = expected.remove(&path).ok_or(err)?;
        if png.len() != reference.len() || png[..33] != reference[..33] { return Err(err); }
    }
    if files != expected { return Err(err); }
    let template = from_utf8(&original).map_err(|_| err)?;
    let xml = from_utf8(&model).map_err(|_| err)?;
    let start = template.split_once("<vertices>").ok_or(err)?.0;
    let end = template.split_once("</triangles>").ok_or(err)?.1;
    if !xml.starts_with(start) || !xml.ends_with(end) ||
        xml.contains("<!") || xml.contains('&') || xml.matches("<?").count() != 1 {
        return Err(err);
    }
    let options = roxmltree::ParsingOptions { nodes_limit: 400_000, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, options).map_err(|_| err)?;
    let mut vertices = 0usize;
    let mut triangles = 0usize;
    let mut top = 0.0_f64;
    let mut bottom = 180.0_f64;
    let mut shape = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if tag != "vertex" && tag != "triangle" {
            if shape.len() > 20 { return Err(err); }
            shape.push(tag);
            continue;
        }
        if node.attributes().len() != 3 || node.has_children() || node.namespaces().count() != 1 {
            return Err(err);
        }
        let parent = node.parent_element().ok_or(err)?;
        if tag == "vertex" {
            if !parent.has_tag_name("vertices") { return Err(err); }
            for axis in ["x","y","z"] {
                let n = node.attribute(axis).ok_or(err)?.parse::<f64>().map_err(|_| err)?;
                if axis == "z" {
                    if !(0.0..=175.).contains(&n) { return Err(err); }
                    bottom = bottom.min(n);
                    top = top.max(n);
                } else if !(-85.0..=85.).contains(&n) { return Err(err); }
            }
            vertices += 1;
        } else {
            if !parent.has_tag_name("triangles") { return Err(err); }
            let mut indices = [0usize;3];
            for (i, key) in ["v1","v2","v3"].iter().enumerate() {
                let index = node.attribute(*key).ok_or(err)?.parse::<usize>().map_err(|_| err)?;
                if index >= vertices || indices[..i].contains(&index) { return Err(err); }
                indices[i] = index;
            }
            triangles += 1;
        }
    }
    if shape != ["model","metadata","resources","object","mesh","vertices","triangles",
                 "object","components","component","build","item"] ||
        bottom != 0. || top <= 0. || vertices < 4 || triangles < 4 {
        return Err(err);
    }
    Ok(())
}

#[test]
fn custom_projects_have_a_fixed_structure() {
    assert!(custom_body(BASELINE).is_ok());
    assert!(custom_body(REINFORCED).is_err());
}

#[test]
fn approval_checks_geometry_even_for_listed_hashes() {
    for project in BUILT_INS {
        assert_eq!(approved_digest(project, &[]), Ok(sha256(project)));
    }
    let invalid = b"invalid project";
    assert!(!approved(invalid, &[sha256(invalid)]));
}
