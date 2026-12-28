//! Input policy shared by the queue, one-shot CLI, and slicer, plus the pure-Rust
//! multi-body 3MF geometric hygiene validator (`FARM`, `FR-FDM-2`, `G6`).
use crate::profiles::PrinterProfile;
use crate::verify::BuildVolume;
use crate::{Result, archive, sha256};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::str::from_utf8;

pub const BASELINE: &[u8] = include_bytes!("../examples/fixtures/baseline.3mf");
pub const REINFORCED: &[u8] = include_bytes!("../examples/fixtures/reinforced.3mf");
pub(crate) const BUILT_INS: [&[u8]; 2] = [BASELINE, REINFORCED];

const XML_LIMIT: u32 = 400_000;
const MAX_HYGIENE_UNPACK_BYTES: usize = 32 << 20;
const MAX_HYGIENE_BODIES: usize = 128;
const MAX_HYGIENE_VERTICES: usize = 500_000;
const MAX_HYGIENE_TRIANGLES: usize = 1_000_000;
const MAX_COMPONENT_DEPTH: usize = 16;
const MAX_HYGIENE_DIAGNOSTICS: usize = 64;

const GEOM_EPS: f64 = 1e-9;
const DEGEN_AREA2_SQ_EPS: f64 = 1e-20;
const MIN_EDGE_LEN_SQ_EPS: f64 = 1e-18;

pub fn approved(project: &[u8], extra: &[String]) -> bool {
    approved_digest(project, extra).is_ok()
}

pub(crate) fn approved_digest(project: &[u8], extra: &[String]) -> Result<String> {
    let digest = sha256(project);
    if permitted(project, &digest, extra) {
        Ok(digest)
    } else {
        Err("bad_project")
    }
}

/// The caller must first verify the digest against these exact bytes.
pub(crate) fn permitted(project: &[u8], digest: &str, extra: &[String]) -> bool {
    BUILT_INS.contains(&project)
        || (extra.iter().any(|d| d == digest) && validate_custom_project(project).is_ok())
}

/// Validate a custom 3MF project inside a panic-catching fail-closed boundary.
pub fn validate_custom_project(project: &[u8]) -> Result<()> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| custom_body(project)))
        .unwrap_or(Err("bad_project"))
}

/// Run custom-project validation through an injectable boundary (for isolated
/// subprocess execution or simulated validator fault testing).
pub fn validate_custom_project_with_boundary<F>(project: &[u8], boundary: F) -> Result<()>
where
    F: FnOnce(&[u8]) -> Result<()>,
{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| boundary(project)))
        .unwrap_or(Err("bad_project"))
        .map_err(|_| "bad_project")
}

/// Run custom-project validation inside a separate bounded child process.
/// Any child crash, signal, timeout, or unexpected output returns `Err("bad_project")`.
pub fn validate_custom_project_via_subprocess(
    project: &[u8],
    boundary: &archive::SubprocessBoundary,
) -> Result<()> {
    let out = boundary.run(project).map_err(|_| "bad_project")?;
    if out == b"OK\n" {
        Ok(())
    } else {
        Err("bad_project")
    }
}

/// Child-side stdin/stdout entry point for out-of-process custom-project validation.
pub fn run_project_validator_stdio() -> Result<()> {
    let mut project = Vec::new();
    std::io::stdin()
        .take((crate::protocol::MAX_PROJECT as u64) + 1)
        .read_to_end(&mut project)
        .map_err(|_| "bad_project")?;
    if project.is_empty() || project.len() > crate::protocol::MAX_PROJECT {
        return Err("bad_project");
    }
    validate_custom_project(&project)?;
    std::io::stdout()
        .write_all(b"OK\n")
        .map_err(|_| "bad_project")?;
    Ok(())
}

fn parse_strict_xml(bytes: &[u8]) -> Result<roxmltree::Document<'_>> {
    let err = "bad_project";
    if bytes.contains(&0) {
        return Err(err);
    }
    let text = from_utf8(bytes).map_err(|_| err)?;
    if text.contains("<!") || text.contains('&') || text.matches("<?").count() != 1 {
        return Err(err);
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: XML_LIMIT,
    };
    roxmltree::Document::parse_with_options(text, options).map_err(|_| err)
}

fn parse_hygiene_xml(bytes: &[u8]) -> Result<roxmltree::Document<'_>> {
    let err = "bad_project";
    if bytes.contains(&0) {
        return Err(err);
    }
    let text = from_utf8(bytes).map_err(|_| err)?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(err);
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: XML_LIMIT,
    };
    roxmltree::Document::parse_with_options(text, options).map_err(|_| err)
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
        if png.len() != reference.len() || png[..33] != reference[..33] {
            return Err(err);
        }
    }
    // Validate XML container metadata before comparing exact bytes against baseline.
    let content_types = files.get("[content_types].xml").ok_or(err)?;
    let _ = parse_strict_xml(content_types)?;
    let rels = files.get("_rels/.rels").ok_or(err)?;
    let rels_doc = parse_strict_xml(rels)?;
    let rel_nodes: Vec<_> = rels_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
        .collect();
    if rel_nodes.len() != 1 || rel_nodes[0].attribute("Target") != Some("/3D/3dmodel.model") {
        return Err(err);
    }
    if files != expected {
        return Err(err);
    }
    let template = from_utf8(&original).map_err(|_| err)?;
    let xml = from_utf8(&model).map_err(|_| err)?;
    let start = template.split_once("<vertices>").ok_or(err)?.0;
    let end = template.split_once("</triangles>").ok_or(err)?.1;
    if !xml.starts_with(start) || !xml.ends_with(end) {
        return Err(err);
    }
    let doc = parse_strict_xml(&model)?;
    let mut vertices = Vec::new();
    let mut triangles = Vec::new();
    let mut top = 0.0_f64;
    let mut bottom = 180.0_f64;
    let mut shape = Vec::new();
    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if tag != "vertex" && tag != "triangle" {
            if shape.len() > 20 {
                return Err(err);
            }
            shape.push(tag);
            continue;
        }
        if node.attributes().len() != 3 || node.has_children() || node.namespaces().count() != 1 {
            return Err(err);
        }
        let parent = node.parent_element().ok_or(err)?;
        if tag == "vertex" {
            if !parent.has_tag_name("vertices") {
                return Err(err);
            }
            let mut xyz = [0.0_f64; 3];
            for (idx, axis) in ["x", "y", "z"].iter().enumerate() {
                let n = node
                    .attribute(*axis)
                    .ok_or(err)?
                    .parse::<f64>()
                    .map_err(|_| err)?;
                if !n.is_finite() {
                    return Err(err);
                }
                if *axis == "z" {
                    if !(0.0..=175.).contains(&n) {
                        return Err(err);
                    }
                    bottom = bottom.min(n);
                    top = top.max(n);
                } else if !(-85.0..=85.).contains(&n) {
                    return Err(err);
                }
                xyz[idx] = n;
            }
            vertices.push(xyz);
        } else {
            if !parent.has_tag_name("triangles") {
                return Err(err);
            }
            let mut indices = [0usize; 3];
            for (i, key) in ["v1", "v2", "v3"].iter().enumerate() {
                let index = node
                    .attribute(*key)
                    .ok_or(err)?
                    .parse::<usize>()
                    .map_err(|_| err)?;
                if index >= vertices.len() || indices[..i].contains(&index) {
                    return Err(err);
                }
                indices[i] = index;
            }
            triangles.push(indices);
        }
    }
    if shape
        != [
            "model",
            "metadata",
            "resources",
            "object",
            "mesh",
            "vertices",
            "triangles",
            "object",
            "components",
            "component",
            "build",
            "item",
        ]
        || bottom != 0.
        || top <= 0.
        || vertices.len() < 4
        || triangles.len() < 4
    {
        return Err(err);
    }
    // Also enforce closed manifold, outward winding, and BVH self-intersection hygiene
    // on custom `slice.v1` bodies so malformed geometry fails closed before slicing.
    let mut diags = Vec::new();
    let _ = inspect_mesh_hygiene("1", false, &vertices, &triangles, &mut diags);
    if !diags.is_empty() {
        return Err(err);
    }
    Ok(())
}

// ---------- Pure-Rust Multi-Body 3MF Geometric Hygiene Gate ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HygieneIssueCode {
    InvalidArchive,
    InvalidModelXml,
    CyclicComponentGraph,
    MissingReferencedObject,
    SingularTransform,
    EmptyBuild,
    ResourceLimit,
    DegenerateTriangle,
    OpenBoundaryEdge,
    NonManifoldEdge,
    NonManifoldVertex,
    InvertedWinding,
    SelfIntersection,
    IntersectingBodies,
    OutOfBuildVolume,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneDiagnostic {
    pub code: HygieneIssueCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_body_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triangle_index: Option<usize>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyHygieneSummary {
    pub object_id: String,
    pub is_modifier: bool,
    pub vertices: usize,
    pub triangles: usize,
    pub components: usize,
    pub signed_volume_mm3: f64,
    pub bbox_min_mm: [f64; 3],
    pub bbox_max_mm: [f64; 3],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HygieneReport {
    pub valid: bool,
    pub bodies: Vec<BodyHygieneSummary>,
    pub total_triangles: usize,
    pub total_components: usize,
    pub diagnostics: Vec<HygieneDiagnostic>,
}

/// Inspect a multi-body 3MF container inside a panic-catching fail-closed boundary,
/// checking closed manifold edge incidence, positive outward signed tetrahedral volume
/// per component, degenerate triangles, BVH intra-body self-intersection, inter-body
/// solid intersection, and optional build-volume containment.
pub fn inspect_multibody_3mf_hygiene(
    project: &[u8],
    build_volume: Option<BuildVolume>,
) -> HygieneReport {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        inspect_multibody_3mf_inner(project, build_volume)
    }))
    .unwrap_or_else(|_| HygieneReport {
        valid: false,
        bodies: Vec::new(),
        total_triangles: 0,
        total_components: 0,
        diagnostics: vec![HygieneDiagnostic {
            code: HygieneIssueCode::InvalidModelXml,
            body_id: None,
            other_body_id: None,
            component_index: None,
            triangle_index: None,
            message: "3MF hygiene validator failed closed on unexpected parser fault".to_owned(),
        }],
    })
}

/// Validate a multi-body 3MF project fail-closed, returning `Ok(report)` only when all
/// geometric and topological hygiene checks pass with zero diagnostics.
pub fn validate_multibody_3mf(
    project: &[u8],
) -> std::result::Result<HygieneReport, HygieneReport> {
    let report = inspect_multibody_3mf_hygiene(project, None);
    if report.valid && report.diagnostics.is_empty() {
        Ok(report)
    } else {
        Err(report)
    }
}

/// Validate a multi-body 3MF project against a locked `PrinterProfile`'s build volume
/// in addition to full manifold, winding, and BVH intersection hygiene.
pub fn validate_multibody_3mf_for_profile(
    project: &[u8],
    profile: &PrinterProfile,
) -> std::result::Result<HygieneReport, HygieneReport> {
    let report = inspect_multibody_3mf_hygiene(project, Some(profile.build_volume));
    if report.valid && report.diagnostics.is_empty() {
        Ok(report)
    } else {
        Err(report)
    }
}

/// Directly validate one raw triangle mesh (useful for unit tests and external pre-checks).
pub fn validate_mesh_hygiene(
    body_id: &str,
    vertices: &[[f64; 3]],
    triangles: &[[usize; 3]],
) -> std::result::Result<BodyHygieneSummary, Vec<HygieneDiagnostic>> {
    let mut diagnostics = Vec::new();
    let (summary, _) = inspect_mesh_hygiene(body_id, false, vertices, triangles, &mut diagnostics);
    if diagnostics.is_empty() {
        Ok(summary)
    } else {
        Err(diagnostics)
    }
}

// ---------- 3MF Scene Extraction & Transform Math ----------

#[derive(Clone, Copy, Debug)]
struct Transform3x4([f64; 12]);

impl Transform3x4 {
    const IDENTITY: Self = Self([1., 0., 0., 0., 1., 0., 0., 0., 1., 0., 0., 0.]);

    fn parse(raw: &str) -> Result<Self> {
        let vals: Vec<f64> = raw
            .split_ascii_whitespace()
            .map(str::parse::<f64>)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| "bad_project")?;
        if vals.len() != 12 || vals.iter().any(|v| !v.is_finite()) {
            return Err("bad_project");
        }
        let mut arr = [0.0; 12];
        arr.copy_from_slice(&vals);
        Ok(Self(arr))
    }

    fn apply(&self, p: [f64; 3]) -> [f64; 3] {
        let m = &self.0;
        [
            p[0] * m[0] + p[1] * m[3] + p[2] * m[6] + m[9],
            p[0] * m[1] + p[1] * m[4] + p[2] * m[7] + m[10],
            p[0] * m[2] + p[1] * m[5] + p[2] * m[8] + m[11],
        ]
    }

    /// Compose `child` followed by `parent`: `apply(compose(child, parent), p) == apply(parent, apply(child, p))`.
    fn compose(child: &Self, parent: &Self) -> Self {
        let c = &child.0;
        let p = &parent.0;
        let mut out = [0.0; 12];
        for r in 0..3 {
            for col in 0..3 {
                out[r * 3 + col] =
                    c[r * 3] * p[col] + c[r * 3 + 1] * p[3 + col] + c[r * 3 + 2] * p[6 + col];
            }
        }
        for col in 0..3 {
            out[9 + col] = c[9] * p[col] + c[10] * p[3 + col] + c[11] * p[6 + col] + p[9 + col];
        }
        Self(out)
    }

    fn det3x3(&self) -> f64 {
        let m = &self.0;
        m[0] * (m[4] * m[8] - m[5] * m[7])
            - m[1] * (m[3] * m[8] - m[5] * m[6])
            + m[2] * (m[3] * m[7] - m[4] * m[6])
    }
}

enum ObjectDef {
    Mesh {
        vertices: Vec<[f64; 3]>,
        triangles: Vec<[usize; 3]>,
    },
    Components(Vec<(String, Transform3x4)>),
}

struct BodyInstance {
    object_id: String,
    is_modifier: bool,
    vertices: Vec<[f64; 3]>,
    triangles: Vec<[usize; 3]>,
}

fn push_diag(diags: &mut Vec<HygieneDiagnostic>, diag: HygieneDiagnostic) {
    if diags.len() < MAX_HYGIENE_DIAGNOSTICS {
        diags.push(diag);
    }
}

fn fail_report(code: HygieneIssueCode, message: impl Into<String>) -> HygieneReport {
    HygieneReport {
        valid: false,
        bodies: Vec::new(),
        total_triangles: 0,
        total_components: 0,
        diagnostics: vec![HygieneDiagnostic {
            code,
            body_id: None,
            other_body_id: None,
            component_index: None,
            triangle_index: None,
            message: message.into(),
        }],
    }
}

fn parse_modifier_ids(files: &HashMap<String, Vec<u8>>) -> Result<HashSet<String>> {
    let mut modifiers = HashSet::new();
    let Some(bytes) = files.get("metadata/model_settings.config") else {
        return Ok(modifiers);
    };
    let doc = parse_hygiene_xml(bytes)?;
    for node in doc
        .descendants()
        .filter(|n| n.is_element() && n.has_tag_name("part"))
    {
        if node.attribute("subtype") == Some("modifier_part")
            && let Some(id) = node.attribute("id")
        {
            modifiers.insert(id.to_owned());
        }
    }
    Ok(modifiers)
}

fn inspect_multibody_3mf_inner(
    project: &[u8],
    build_volume: Option<BuildVolume>,
) -> HygieneReport {
    let files = match archive::unpack_isolated(project, MAX_HYGIENE_UNPACK_BYTES) {
        Ok(f) => f,
        Err(code) => {
            return fail_report(
                HygieneIssueCode::InvalidArchive,
                format!("Failed to unpack 3MF ZIP archive safely ({code})"),
            );
        }
    };

    // Validate OPC container XML relationships.
    let Some(ct_bytes) = files.get("[content_types].xml") else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing [Content_Types].xml in 3MF archive",
        );
    };
    let Ok(ct_doc) = parse_hygiene_xml(ct_bytes) else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Malformed [Content_Types].xml",
        );
    };
    if ct_doc.root_element().tag_name().name() != "Types" {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Invalid root element in [Content_Types].xml",
        );
    }
    let Some(rels_bytes) = files.get("_rels/.rels") else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing _rels/.rels in 3MF archive",
        );
    };
    let Ok(rels_doc) = parse_hygiene_xml(rels_bytes) else {
        return fail_report(HygieneIssueCode::InvalidModelXml, "Malformed _rels/.rels");
    };
    let mut saw_model_rel = false;
    for rel in rels_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
    {
        let Some(target) = rel.attribute("Target") else {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                "Relationship missing Target attribute",
            );
        };
        let norm = target.trim_start_matches('/');
        if norm.is_empty()
            || norm.contains(['\\', ':'])
            || norm.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                format!("Unsafe relationship target '{target}'"),
            );
        }
        if rel
            .attribute("Type")
            .is_some_and(|t| t.ends_with("/3dmodel"))
        {
            if !norm.eq_ignore_ascii_case("3d/3dmodel.model") {
                return fail_report(
                    HygieneIssueCode::InvalidModelXml,
                    format!("Unsupported 3D model relationship target '{target}'"),
                );
            }
            saw_model_rel = true;
        }
    }
    if !saw_model_rel {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing 3D model relationship in _rels/.rels",
        );
    }

    let Ok(modifier_ids) = parse_modifier_ids(&files) else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Malformed Metadata/model_settings.config XML",
        );
    };

    let Some(model_bytes) = files.get("3d/3dmodel.model") else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing 3D/3dmodel.model in 3MF archive",
        );
    };
    let Ok(model_doc) = parse_hygiene_xml(model_bytes) else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Malformed 3D/3dmodel.model XML",
        );
    };
    let root = model_doc.root_element();
    if root.tag_name().name() != "model" || root.attribute("unit") != Some("millimeter") {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "3D/3dmodel.model must be a <model unit=\"millimeter\"> document",
        );
    }

    let Some(resources) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "resources")
    else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing <resources> section in 3dmodel.model",
        );
    };
    let Some(build) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "build")
    else {
        return fail_report(
            HygieneIssueCode::InvalidModelXml,
            "Missing <build> section in 3dmodel.model",
        );
    };

    let mut objects: HashMap<String, ObjectDef> = HashMap::new();
    let mut parsed_verts = 0usize;
    let mut parsed_tris = 0usize;

    for obj_node in resources
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "object")
    {
        let Some(id) = obj_node.attribute("id").filter(|s| !s.trim().is_empty()) else {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                "Resource <object> missing valid id",
            );
        };
        if objects.contains_key(id) {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                format!("Duplicate <object id=\"{id}\"> in <resources>"),
            );
        }
        let mesh_node = obj_node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "mesh");
        let comps_node = obj_node
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "components");
        match (mesh_node, comps_node) {
            (Some(mesh), None) => {
                let mut vertices = Vec::new();
                let mut triangles = Vec::new();
                if let Some(verts_node) = mesh
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "vertices")
                {
                    for v in verts_node
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "vertex")
                    {
                        parsed_verts += 1;
                        if parsed_verts > MAX_HYGIENE_VERTICES {
                            return fail_report(
                                HygieneIssueCode::ResourceLimit,
                                "3MF vertex count exceeds hygiene limit",
                            );
                        }
                        let parse_coord = |attr: &str| -> Option<f64> {
                            v.attribute(attr)?.parse::<f64>().ok().filter(|f| f.is_finite())
                        };
                        let (Some(x), Some(y), Some(z)) =
                            (parse_coord("x"), parse_coord("y"), parse_coord("z"))
                        else {
                            return fail_report(
                                HygieneIssueCode::InvalidModelXml,
                                format!("Invalid non-finite vertex coordinate in object '{id}'"),
                            );
                        };
                        vertices.push([x, y, z]);
                    }
                }
                if let Some(tris_node) = mesh
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "triangles")
                {
                    for t in tris_node
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "triangle")
                    {
                        parsed_tris += 1;
                        if parsed_tris > MAX_HYGIENE_TRIANGLES {
                            return fail_report(
                                HygieneIssueCode::ResourceLimit,
                                "3MF triangle count exceeds hygiene limit",
                            );
                        }
                        let parse_idx = |attr: &str| -> Option<usize> {
                            t.attribute(attr)?.parse::<usize>().ok()
                        };
                        let (Some(v1), Some(v2), Some(v3)) =
                            (parse_idx("v1"), parse_idx("v2"), parse_idx("v3"))
                        else {
                            return fail_report(
                                HygieneIssueCode::InvalidModelXml,
                                format!("Malformed triangle vertex index in object '{id}'"),
                            );
                        };
                        if v1 >= vertices.len() || v2 >= vertices.len() || v3 >= vertices.len() {
                            return fail_report(
                                HygieneIssueCode::InvalidModelXml,
                                format!("Out-of-range triangle vertex index in object '{id}'"),
                            );
                        }
                        triangles.push([v1, v2, v3]);
                    }
                }
                if vertices.len() < 4 || triangles.len() < 4 {
                    return fail_report(
                        HygieneIssueCode::OpenBoundaryEdge,
                        format!("Mesh object '{id}' has fewer than 4 vertices or triangles"),
                    );
                }
                objects.insert(id.to_owned(), ObjectDef::Mesh { vertices, triangles });
            }
            (None, Some(comps)) => {
                let mut list = Vec::new();
                for c in comps
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "component")
                {
                    if c.attribute("path").is_some() {
                        return fail_report(
                            HygieneIssueCode::InvalidModelXml,
                            "External component paths are not permitted in 3MF hygiene gate",
                        );
                    }
                    let Some(target_id) = c.attribute("objectid").filter(|s| !s.trim().is_empty())
                    else {
                        return fail_report(
                            HygieneIssueCode::InvalidModelXml,
                            format!("Component in object '{id}' missing objectid"),
                        );
                    };
                    let tf = match c.attribute("transform") {
                        Some(raw) => match Transform3x4::parse(raw) {
                            Ok(t) => t,
                            Err(_) => {
                                return fail_report(
                                    HygieneIssueCode::SingularTransform,
                                    format!("Malformed transform on component '{target_id}'"),
                                );
                            }
                        },
                        None => Transform3x4::IDENTITY,
                    };
                    list.push((target_id.to_owned(), tf));
                }
                if list.is_empty() {
                    return fail_report(
                        HygieneIssueCode::EmptyBuild,
                        format!("Component object '{id}' contains zero components"),
                    );
                }
                objects.insert(id.to_owned(), ObjectDef::Components(list));
            }
            _ => {
                return fail_report(
                    HygieneIssueCode::InvalidModelXml,
                    format!("Object '{id}' must contain exactly one <mesh> or <components>"),
                );
            }
        }
    }

    let mut diagnostics = Vec::new();
    let mut instances = Vec::new();
    let mut total_inst_tris = 0usize;

    #[allow(clippy::too_many_arguments)]
    fn expand_object(
        obj_id: &str,
        world_tf: Transform3x4,
        objects: &HashMap<String, ObjectDef>,
        modifier_ids: &HashSet<String>,
        visiting: &mut Vec<String>,
        instances: &mut Vec<BodyInstance>,
        total_inst_tris: &mut usize,
        diagnostics: &mut Vec<HygieneDiagnostic>,
    ) {
        if visiting.iter().any(|v| v == obj_id) {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::CyclicComponentGraph,
                    body_id: Some(obj_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: None,
                    message: format!("Cyclic 3MF <component> reference involving object '{obj_id}'"),
                },
            );
            return;
        }
        if visiting.len() >= MAX_COMPONENT_DEPTH {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::CyclicComponentGraph,
                    body_id: Some(obj_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: None,
                    message: format!("3MF component nesting exceeded depth limit at '{obj_id}'"),
                },
            );
            return;
        }
        let Some(def) = objects.get(obj_id) else {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::MissingReferencedObject,
                    body_id: Some(obj_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: None,
                    message: format!("Referenced object '{obj_id}' not found in <resources>"),
                },
            );
            return;
        };
        let det = world_tf.det3x3();
        if !det.is_finite() || det.abs() < 1e-12 {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::SingularTransform,
                    body_id: Some(obj_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: None,
                    message: format!(
                        "Singular 3MF transform (det={det:.3e}) applied to object '{obj_id}'"
                    ),
                },
            );
            return;
        }
        visiting.push(obj_id.to_owned());
        match def {
            ObjectDef::Mesh {
                vertices,
                triangles,
            } => {
                if instances.len() >= MAX_HYGIENE_BODIES
                    || total_inst_tris.saturating_add(triangles.len()) > MAX_HYGIENE_TRIANGLES
                {
                    push_diag(
                        diagnostics,
                        HygieneDiagnostic {
                            code: HygieneIssueCode::ResourceLimit,
                            body_id: Some(obj_id.to_owned()),
                            other_body_id: None,
                            component_index: None,
                            triangle_index: None,
                            message: "Instantiated multi-body count or triangle count exceeded budget"
                                .to_owned(),
                        },
                    );
                } else {
                    *total_inst_tris += triangles.len();
                    let world_verts = vertices.iter().map(|&p| world_tf.apply(p)).collect();
                    instances.push(BodyInstance {
                        object_id: obj_id.to_owned(),
                        is_modifier: modifier_ids.contains(obj_id),
                        vertices: world_verts,
                        triangles: triangles.clone(),
                    });
                }
            }
            ObjectDef::Components(children) => {
                for (child_id, child_tf) in children {
                    let combined = Transform3x4::compose(child_tf, &world_tf);
                    expand_object(
                        child_id,
                        combined,
                        objects,
                        modifier_ids,
                        visiting,
                        instances,
                        total_inst_tris,
                        diagnostics,
                    );
                }
            }
        }
        visiting.pop();
    }

    for item in build
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "item")
    {
        let printable = item.attribute("printable").unwrap_or("1");
        if printable == "0" {
            continue;
        }
        if printable != "1" {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                format!("Invalid printable attribute '{printable}' on <item>"),
            );
        }
        let Some(obj_id) = item.attribute("objectid").filter(|s| !s.trim().is_empty()) else {
            return fail_report(
                HygieneIssueCode::InvalidModelXml,
                "<build><item> missing objectid",
            );
        };
        let tf = match item.attribute("transform") {
            Some(raw) => match Transform3x4::parse(raw) {
                Ok(t) => t,
                Err(_) => {
                    return fail_report(
                        HygieneIssueCode::SingularTransform,
                        format!("Malformed transform on build item '{obj_id}'"),
                    );
                }
            },
            None => Transform3x4::IDENTITY,
        };
        let mut visiting = Vec::new();
        expand_object(
            obj_id,
            tf,
            &objects,
            &modifier_ids,
            &mut visiting,
            &mut instances,
            &mut total_inst_tris,
            &mut diagnostics,
        );
    }

    if instances.is_empty() && diagnostics.is_empty() {
        return fail_report(
            HygieneIssueCode::EmptyBuild,
            "3MF <build> contains no printable bodies",
        );
    }

    // Run per-body manifold, winding, degenerate-triangle, and intra-body BVH self-intersection checks.
    let mut summaries = Vec::with_capacity(instances.len());
    let mut body_bvhs: Vec<(usize, Bvh)> = Vec::new();
    let mut total_triangles = 0usize;
    let mut total_components = 0usize;

    for (idx, body) in instances.iter().enumerate() {
        let (summary, maybe_bvh) = inspect_mesh_hygiene(
            &body.object_id,
            body.is_modifier,
            &body.vertices,
            &body.triangles,
            &mut diagnostics,
        );
        if let Some(bv) = build_volume
            && !body.is_modifier
        {
            let mn = summary.bbox_min_mm;
            let mx = summary.bbox_max_mm;
            if mn[0] < bv.x_min_mm - 1e-6
                || mx[0] > bv.x_max_mm + 1e-6
                || mn[1] < bv.y_min_mm - 1e-6
                || mx[1] > bv.y_max_mm + 1e-6
                || mn[2] < bv.z_min_mm - 1e-6
                || mx[2] > bv.z_max_mm + 1e-6
            {
                push_diag(
                    &mut diagnostics,
                    HygieneDiagnostic {
                        code: HygieneIssueCode::OutOfBuildVolume,
                        body_id: Some(body.object_id.clone()),
                        other_body_id: None,
                        component_index: None,
                        triangle_index: None,
                        message: format!(
                            "Body '{}' bbox [{:.2}..{:.2}, {:.2}..{:.2}, {:.2}..{:.2}] mm exceeds build volume",
                            body.object_id, mn[0], mx[0], mn[1], mx[1], mn[2], mx[2]
                        ),
                    },
                );
            }
        }
        total_triangles += summary.triangles;
        total_components += summary.components;
        summaries.push(summary);
        if let Some(bvh) = maybe_bvh {
            body_bvhs.push((idx, bvh));
        }
    }

    // Cross-body BVH intersection + solid containment check across all printable `normal_part` bodies.
    // (`modifier_part` volumes are intentionally allowed to overlap normal printable bodies.)
    for a_pos in 0..body_bvhs.len() {
        let (idx_a, ref bvh_a) = body_bvhs[a_pos];
        if instances[idx_a].is_modifier {
            continue;
        }
        for &(idx_b, ref bvh_b) in &body_bvhs[a_pos + 1..] {
            if instances[idx_b].is_modifier {
                continue;
            }
            if !bvh_a.root_aabb().overlaps(&bvh_b.root_aabb()) {
                continue;
            }
            let mut hit_pair: Option<(usize, usize)> = None;
            Bvh::query_pair(bvh_a, bvh_b, |tri_a, tri_b| {
                if hit_pair.is_some() {
                    return false;
                }
                if triangles_intersect_disjoint(&tri_a.verts, &tri_b.verts) {
                    hit_pair = Some((tri_a.tri_idx, tri_b.tri_idx));
                    return false;
                }
                true
            });
            if let Some((ta, tb)) = hit_pair {
                push_diag(
                    &mut diagnostics,
                    HygieneDiagnostic {
                        code: HygieneIssueCode::IntersectingBodies,
                        body_id: Some(instances[idx_a].object_id.clone()),
                        other_body_id: Some(instances[idx_b].object_id.clone()),
                        component_index: None,
                        triangle_index: Some(ta),
                        message: format!(
                            "Multi-body surface intersection between body '{}' (tri {ta}) and body '{}' (tri {tb})",
                            instances[idx_a].object_id, instances[idx_b].object_id
                        ),
                    },
                );
                continue;
            }
            // No surface crossing: also check strict volumetric containment (body A strictly
            // nested inside body B, or body B strictly nested inside body A).
            let a_in_b = bvh_a
                .sample_surface_point()
                .is_some_and(|pt| bvh_b.point_strictly_inside(pt));
            let b_in_a = !a_in_b
                && bvh_b
                    .sample_surface_point()
                    .is_some_and(|pt| bvh_a.point_strictly_inside(pt));
            if a_in_b || b_in_a {
                push_diag(
                    &mut diagnostics,
                    HygieneDiagnostic {
                        code: HygieneIssueCode::IntersectingBodies,
                        body_id: Some(instances[idx_a].object_id.clone()),
                        other_body_id: Some(instances[idx_b].object_id.clone()),
                        component_index: None,
                        triangle_index: None,
                        message: format!(
                            "Multi-body solid overlap: body '{}' and body '{}' are strictly nested",
                            instances[idx_a].object_id, instances[idx_b].object_id
                        ),
                    },
                );
            }
        }
    }

    HygieneReport {
        valid: diagnostics.is_empty(),
        bodies: summaries,
        total_triangles,
        total_components,
        diagnostics,
    }
}

// ---------- Per-Mesh Topology, Winding & BVH Self-Intersection ----------

#[inline]
fn sub3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[inline]
fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[inline]
fn cross3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

#[inline]
fn norm_sq3(a: [f64; 3]) -> f64 {
    dot3(a, a)
}

fn inspect_mesh_hygiene(
    body_id: &str,
    is_modifier: bool,
    vertices: &[[f64; 3]],
    triangles: &[[usize; 3]],
    diagnostics: &mut Vec<HygieneDiagnostic>,
) -> (BodyHygieneSummary, Option<Bvh>) {
    let mut bbox_min = [f64::INFINITY; 3];
    let mut bbox_max = [f64::NEG_INFINITY; 3];
    for &p in vertices {
        for axis in 0..3 {
            bbox_min[axis] = bbox_min[axis].min(p[axis]);
            bbox_max[axis] = bbox_max[axis].max(p[axis]);
        }
    }
    if vertices.is_empty() {
        bbox_min = [0.0; 3];
        bbox_max = [0.0; 3];
    }

    // 1. Degenerate triangle check + directed-edge & undirected-edge maps.
    let mut directed: HashMap<(usize, usize), u32> = HashMap::with_capacity(triangles.len() * 3);
    let mut half_edge_owner: HashMap<(usize, usize), usize> =
        HashMap::with_capacity(triangles.len() * 3);
    let mut undirected_adj: HashMap<(usize, usize), Vec<usize>> =
        HashMap::with_capacity(triangles.len() * 3 / 2);
    let mut tri_geoms: Vec<TriGeom> = Vec::with_capacity(triangles.len());
    let mut saw_degenerate = false;

    for (ti, &[a, b, c]) in triangles.iter().enumerate() {
        if a >= vertices.len()
            || b >= vertices.len()
            || c >= vertices.len()
            || a == b
            || b == c
            || c == a
        {
            saw_degenerate = true;
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::DegenerateTriangle,
                    body_id: Some(body_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: Some(ti),
                    message: format!(
                        "Degenerate triangle {ti} in body '{body_id}' has duplicate or invalid vertex indices"
                    ),
                },
            );
            continue;
        }
        let p0 = vertices[a];
        let p1 = vertices[b];
        let p2 = vertices[c];
        let e01 = sub3(p1, p0);
        let e02 = sub3(p2, p0);
        let e12 = sub3(p2, p1);
        let n = cross3(e01, e02);
        let area2_sq = norm_sq3(n);
        if !area2_sq.is_finite()
            || area2_sq <= DEGEN_AREA2_SQ_EPS
            || norm_sq3(e01) <= MIN_EDGE_LEN_SQ_EPS
            || norm_sq3(e02) <= MIN_EDGE_LEN_SQ_EPS
            || norm_sq3(e12) <= MIN_EDGE_LEN_SQ_EPS
        {
            saw_degenerate = true;
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::DegenerateTriangle,
                    body_id: Some(body_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: Some(ti),
                    message: format!(
                        "Degenerate zero-area or zero-length triangle {ti} in body '{body_id}'"
                    ),
                },
            );
        } else {
            tri_geoms.push(TriGeom::new(ti, [a, b, c], [p0, p1, p2]));
        }

        for (u, v) in [(a, b), (b, c), (c, a)] {
            *directed.entry((u, v)).or_insert(0) += 1;
            half_edge_owner.entry((u, v)).or_insert(ti);
            let key = if u < v { (u, v) } else { (v, u) };
            undirected_adj.entry(key).or_default().push(ti);
        }
    }

    // 2. Closed manifold directed-edge incidence: every directed edge (u, v) must appear
    //    exactly once and its opposite (v, u) must appear exactly once.
    let mut non_manifold_edges = 0usize;
    let mut open_boundary_edges = 0usize;
    let mut first_non_manifold: Option<(usize, usize, u32)> = None;
    let mut first_open: Option<(usize, usize)> = None;

    for (&(u, v), &cnt) in &directed {
        if cnt > 1 {
            non_manifold_edges += 1;
            if first_non_manifold.is_none() {
                first_non_manifold = Some((u, v, cnt));
            }
        } else {
            let twin = directed.get(&(v, u)).copied().unwrap_or(0);
            if twin == 0 {
                open_boundary_edges += 1;
                if first_open.is_none() {
                    first_open = Some((u, v));
                }
            }
        }
    }
    if let Some((u, v, cnt)) = first_non_manifold {
        push_diag(
            diagnostics,
            HygieneDiagnostic {
                code: HygieneIssueCode::NonManifoldEdge,
                body_id: Some(body_id.to_owned()),
                other_body_id: None,
                component_index: None,
                triangle_index: half_edge_owner.get(&(u, v)).copied(),
                message: format!(
                    "Body '{body_id}' has {non_manifold_edges} non-manifold directed edge(s) (first edge ({u}->{v}) appears {cnt} times)"
                ),
            },
        );
    }
    if let Some((u, v)) = first_open {
        push_diag(
            diagnostics,
            HygieneDiagnostic {
                code: HygieneIssueCode::OpenBoundaryEdge,
                body_id: Some(body_id.to_owned()),
                other_body_id: None,
                component_index: None,
                triangle_index: half_edge_owner.get(&(u, v)).copied(),
                message: format!(
                    "Body '{body_id}' is not closed/watertight: {open_boundary_edges} unpaired open boundary edge(s) (first ({u}->{v}))"
                ),
            },
        );
    }

    // 3. Manifold vertex-fan check (catches bowtie/pinched vertices where two shells touch at 1 vertex).
    if non_manifold_edges == 0 && open_boundary_edges == 0 && !saw_degenerate {
        let mut incident: Vec<Vec<usize>> = vec![Vec::new(); vertices.len()];
        for (ti, &[a, b, c]) in triangles.iter().enumerate() {
            incident[a].push(ti);
            incident[b].push(ti);
            incident[c].push(ti);
        }
        let mut pinch_count = 0usize;
        let mut first_pinch_v = None;
        for (v, fan) in incident.iter().enumerate() {
            if fan.len() < 2 {
                continue;
            }
            // Walk around vertex `v` via outgoing half-edge -> twin triangle.
            let mut visited_count = 0usize;
            let start = fan[0];
            let mut cur = start;
            loop {
                visited_count += 1;
                let [a, b, c] = triangles[cur];
                let next_v = if a == v {
                    b
                } else if b == v {
                    c
                } else {
                    a
                };
                let Some(&twin_tri) = half_edge_owner.get(&(next_v, v)) else {
                    break;
                };
                cur = twin_tri;
                if cur == start || visited_count > fan.len() {
                    break;
                }
            }
            if visited_count != fan.len() {
                pinch_count += 1;
                if first_pinch_v.is_none() {
                    first_pinch_v = Some(v);
                }
            }
        }
        if let Some(v) = first_pinch_v {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::NonManifoldVertex,
                    body_id: Some(body_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: incident[v].first().copied(),
                    message: format!(
                        "Body '{body_id}' has {pinch_count} non-manifold pinched vertex fan(s) (first vertex {v})"
                    ),
                },
            );
        }
    }

    // 4. Connected components & consistent outward triangle winding (positive signed
    //    tetrahedral volume per connected component).
    let mut tri_visited = vec![false; triangles.len()];
    let mut queue = VecDeque::new();
    let mut comp_count = 0usize;
    let mut total_signed_volume = 0.0_f64;

    for start_ti in 0..triangles.len() {
        if tri_visited[start_ti] {
            continue;
        }
        let [sa, sb, sc] = triangles[start_ti];
        if sa >= vertices.len() || sb >= vertices.len() || sc >= vertices.len() {
            tri_visited[start_ti] = true;
            continue;
        }
        let comp_id = comp_count;
        comp_count += 1;
        tri_visited[start_ti] = true;
        queue.clear();
        queue.push_back(start_ti);
        let origin = vertices[sa];
        let mut vol6 = 0.0_f64;

        while let Some(ti) = queue.pop_front() {
            let [a, b, c] = triangles[ti];
            if a < vertices.len() && b < vertices.len() && c < vertices.len() {
                let p0 = sub3(vertices[a], origin);
                let p1 = sub3(vertices[b], origin);
                let p2 = sub3(vertices[c], origin);
                vol6 += dot3(p0, cross3(p1, p2));
                for (u, v) in [(a, b), (b, c), (c, a)] {
                    let key = if u < v { (u, v) } else { (v, u) };
                    if let Some(neighbors) = undirected_adj.get(&key) {
                        for &nb in neighbors {
                            if !tri_visited[nb] {
                                tri_visited[nb] = true;
                                queue.push_back(nb);
                            }
                        }
                    }
                }
            }
        }
        let comp_vol = vol6 / 6.0;
        total_signed_volume += comp_vol;
        if !comp_vol.is_finite() || comp_vol <= GEOM_EPS {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::InvertedWinding,
                    body_id: Some(body_id.to_owned()),
                    other_body_id: None,
                    component_index: Some(comp_id),
                    triangle_index: Some(start_ti),
                    message: format!(
                        "Body '{body_id}' component {comp_id} has non-positive signed volume ({comp_vol:.6} mm^3; inverted winding)"
                    ),
                },
            );
        }
    }

    // 5. BVH-accelerated intra-body triangle-triangle self-intersection check.
    let maybe_bvh = if tri_geoms.is_empty() {
        None
    } else {
        let bvh = Bvh::build(tri_geoms);
        let mut hit: Option<(usize, usize)> = None;
        bvh.query_self(|ta, tb| {
            if hit.is_some() {
                return false;
            }
            if same_body_triangles_intersect(ta, tb) {
                hit = Some((ta.tri_idx, tb.tri_idx));
                return false;
            }
            true
        });
        if let Some((t1, t2)) = hit {
            push_diag(
                diagnostics,
                HygieneDiagnostic {
                    code: HygieneIssueCode::SelfIntersection,
                    body_id: Some(body_id.to_owned()),
                    other_body_id: None,
                    component_index: None,
                    triangle_index: Some(t1),
                    message: format!(
                        "Body '{body_id}' contains self-intersecting triangles ({t1} and {t2})"
                    ),
                },
            );
        }
        Some(bvh)
    };

    let summary = BodyHygieneSummary {
        object_id: body_id.to_owned(),
        is_modifier,
        vertices: vertices.len(),
        triangles: triangles.len(),
        components: comp_count,
        signed_volume_mm3: if total_signed_volume == 0.0 {
            0.0
        } else {
            total_signed_volume
        },
        bbox_min_mm: bbox_min,
        bbox_max_mm: bbox_max,
    };
    (summary, maybe_bvh)
}

// ---------- Flat Deterministic AABB BVH ----------

#[derive(Clone, Copy, Debug)]
struct Aabb {
    min: [f64; 3],
    max: [f64; 3],
}

impl Aabb {
    fn empty() -> Self {
        Self {
            min: [f64::INFINITY; 3],
            max: [f64::NEG_INFINITY; 3],
        }
    }

    fn from_tri(v: &[[f64; 3]; 3]) -> Self {
        let mut min = [f64::INFINITY; 3];
        let mut max = [f64::NEG_INFINITY; 3];
        for p in v {
            for axis in 0..3 {
                min[axis] = min[axis].min(p[axis]);
                max[axis] = max[axis].max(p[axis]);
            }
        }
        Self { min, max }
    }

    fn expand(&mut self, other: &Self) {
        for axis in 0..3 {
            self.min[axis] = self.min[axis].min(other.min[axis]);
            self.max[axis] = self.max[axis].max(other.max[axis]);
        }
    }

    #[inline]
    fn overlaps(&self, other: &Self) -> bool {
        self.min[0] <= other.max[0] + GEOM_EPS
            && self.max[0] + GEOM_EPS >= other.min[0]
            && self.min[1] <= other.max[1] + GEOM_EPS
            && self.max[1] + GEOM_EPS >= other.min[1]
            && self.min[2] <= other.max[2] + GEOM_EPS
            && self.max[2] + GEOM_EPS >= other.min[2]
    }

    #[inline]
    fn intersects_ray(&self, origin: [f64; 3], inv_dir: [f64; 3]) -> bool {
        let mut tmin = 0.0_f64;
        let mut tmax = f64::INFINITY;
        for axis in 0..3 {
            let t1 = (self.min[axis] - GEOM_EPS - origin[axis]) * inv_dir[axis];
            let t2 = (self.max[axis] + GEOM_EPS - origin[axis]) * inv_dir[axis];
            let lo = t1.min(t2);
            let hi = t1.max(t2);
            tmin = tmin.max(lo);
            tmax = tmax.min(hi);
            if tmax < tmin {
                return false;
            }
        }
        tmax >= 0.0
    }
}

#[derive(Clone, Debug)]
struct TriGeom {
    tri_idx: usize,
    v_ids: [usize; 3],
    verts: [[f64; 3]; 3],
    aabb: Aabb,
    centroid: [f64; 3],
}

impl TriGeom {
    fn new(tri_idx: usize, v_ids: [usize; 3], verts: [[f64; 3]; 3]) -> Self {
        let aabb = Aabb::from_tri(&verts);
        let centroid = [
            (verts[0][0] + verts[1][0] + verts[2][0]) / 3.0,
            (verts[0][1] + verts[1][1] + verts[2][1]) / 3.0,
            (verts[0][2] + verts[1][2] + verts[2][2]) / 3.0,
        ];
        Self {
            tri_idx,
            v_ids,
            verts,
            aabb,
            centroid,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct BvhNode {
    aabb: Aabb,
    /// If `count > 0`, leaf covering `tris[first_or_left..first_or_left + count]`.
    /// Otherwise internal node with children `first_or_left` and `right`.
    first_or_left: usize,
    right: usize,
    count: usize,
}

struct Bvh {
    tris: Vec<TriGeom>,
    nodes: Vec<BvhNode>,
}

impl Bvh {
    const LEAF_SIZE: usize = 4;

    fn build(mut tris: Vec<TriGeom>) -> Self {
        let cap = tris.len().saturating_mul(2).max(1);
        let mut nodes = Vec::with_capacity(cap);
        let len = tris.len();
        if len > 0 {
            Self::build_node(&mut tris, &mut nodes, 0, len);
        }
        Self { tris, nodes }
    }

    fn build_node(
        tris: &mut [TriGeom],
        nodes: &mut Vec<BvhNode>,
        start: usize,
        end: usize,
    ) -> usize {
        let mut aabb = Aabb::empty();
        let mut cmin = [f64::INFINITY; 3];
        let mut cmax = [f64::NEG_INFINITY; 3];
        for t in &tris[start..end] {
            aabb.expand(&t.aabb);
            for axis in 0..3 {
                cmin[axis] = cmin[axis].min(t.centroid[axis]);
                cmax[axis] = cmax[axis].max(t.centroid[axis]);
            }
        }
        let count = end - start;
        let node_idx = nodes.len();
        if count <= Self::LEAF_SIZE {
            nodes.push(BvhNode {
                aabb,
                first_or_left: start,
                right: 0,
                count,
            });
            return node_idx;
        }
        let ext = [cmax[0] - cmin[0], cmax[1] - cmin[1], cmax[2] - cmin[2]];
        let axis = if ext[0] >= ext[1] && ext[0] >= ext[2] {
            0
        } else if ext[1] >= ext[2] {
            1
        } else {
            2
        };
        let mid_rel = count / 2;
        tris[start..end].select_nth_unstable_by(mid_rel, |a, b| {
            a.centroid[axis]
                .total_cmp(&b.centroid[axis])
                .then_with(|| a.tri_idx.cmp(&b.tri_idx))
        });
        let mid = start + mid_rel;
        nodes.push(BvhNode {
            aabb,
            first_or_left: 0,
            right: 0,
            count: 0,
        });
        let left = Self::build_node(tris, nodes, start, mid);
        let right = Self::build_node(tris, nodes, mid, end);
        nodes[node_idx].first_or_left = left;
        nodes[node_idx].right = right;
        node_idx
    }

    fn root_aabb(&self) -> Aabb {
        self.nodes.first().map_or_else(Aabb::empty, |n| n.aabb)
    }

    /// Dual-tree self-traversal visiting every pair of triangles `(a, b)` with overlapping
    /// AABBs exactly once (`a` before `b`). Callback returns `false` to early-stop.
    fn query_self<F>(&self, mut on_pair: F)
    where
        F: FnMut(&TriGeom, &TriGeom) -> bool,
    {
        if self.nodes.is_empty() {
            return;
        }
        let mut stack = vec![(0usize, 0usize)];
        while let Some((ia, ib)) = stack.pop() {
            let na = self.nodes[ia];
            let nb = self.nodes[ib];
            if ia == ib {
                if na.count > 0 {
                    let end = na.first_or_left + na.count;
                    for i in na.first_or_left..end {
                        for j in (i + 1)..end {
                            if self.tris[i].aabb.overlaps(&self.tris[j].aabb)
                                && !on_pair(&self.tris[i], &self.tris[j])
                            {
                                return;
                            }
                        }
                    }
                } else {
                    stack.push((na.first_or_left, na.first_or_left));
                    stack.push((na.right, na.right));
                    stack.push((na.first_or_left, na.right));
                }
            } else {
                if !na.aabb.overlaps(&nb.aabb) {
                    continue;
                }
                match (na.count > 0, nb.count > 0) {
                    (true, true) => {
                        for i in na.first_or_left..na.first_or_left + na.count {
                            for j in nb.first_or_left..nb.first_or_left + nb.count {
                                if self.tris[i].aabb.overlaps(&self.tris[j].aabb)
                                    && !on_pair(&self.tris[i], &self.tris[j])
                                {
                                    return;
                                }
                            }
                        }
                    }
                    (false, true) => {
                        stack.push((na.first_or_left, ib));
                        stack.push((na.right, ib));
                    }
                    (true, false) => {
                        stack.push((ia, nb.first_or_left));
                        stack.push((ia, nb.right));
                    }
                    (false, false) => {
                        stack.push((na.first_or_left, nb.first_or_left));
                        stack.push((na.first_or_left, nb.right));
                        stack.push((na.right, nb.first_or_left));
                        stack.push((na.right, nb.right));
                    }
                }
            }
        }
    }

    /// Dual-tree pair traversal between two distinct body BVHs.
    fn query_pair<F>(a: &Self, b: &Self, mut on_pair: F)
    where
        F: FnMut(&TriGeom, &TriGeom) -> bool,
    {
        if a.nodes.is_empty() || b.nodes.is_empty() {
            return;
        }
        let mut stack = vec![(0usize, 0usize)];
        while let Some((ia, ib)) = stack.pop() {
            let na = a.nodes[ia];
            let nb = b.nodes[ib];
            if !na.aabb.overlaps(&nb.aabb) {
                continue;
            }
            match (na.count > 0, nb.count > 0) {
                (true, true) => {
                    for ta in &a.tris[na.first_or_left..na.first_or_left + na.count] {
                        for tb in &b.tris[nb.first_or_left..nb.first_or_left + nb.count] {
                            if ta.aabb.overlaps(&tb.aabb) && !on_pair(ta, tb) {
                                return;
                            }
                        }
                    }
                }
                (false, true) => {
                    stack.push((na.first_or_left, ib));
                    stack.push((na.right, ib));
                }
                (true, false) => {
                    stack.push((ia, nb.first_or_left));
                    stack.push((ia, nb.right));
                }
                (false, false) => {
                    stack.push((na.first_or_left, nb.first_or_left));
                    stack.push((na.first_or_left, nb.right));
                    stack.push((na.right, nb.first_or_left));
                    stack.push((na.right, nb.right));
                }
            }
        }
    }

    fn sample_surface_point(&self) -> Option<[f64; 3]> {
        self.tris.first().map(|t| t.centroid)
    }

    /// Odd-even ray-casting parity test using deterministic irrational ray directions
    /// (with automatic secondary fallback ray if a hit lands within `1e-8` of a triangle edge).
    fn point_strictly_inside(&self, origin: [f64; 3]) -> bool {
        if self.nodes.is_empty() {
            return false;
        }
        const DIRS: [[f64; 3]; 3] = [
            [0.916_515_138_991_168, 0.340_385_112_887_391, 0.209_615_465_974_252],
            [0.371_390_676_354_104, 0.892_221_756_180_512, 0.256_920_639_657_547],
            [0.242_535_625_036_333, 0.436_564_125_065_399, 0.866_263_482_139_748],
        ];
        for dir in DIRS {
            let inv_dir = [1.0 / dir[0], 1.0 / dir[1], 1.0 / dir[2]];
            let mut hits = 0usize;
            let mut grazing = false;
            let mut stack = vec![0usize];
            while let Some(ni) = stack.pop() {
                let node = self.nodes[ni];
                if !node.aabb.intersects_ray(origin, inv_dir) {
                    continue;
                }
                if node.count > 0 {
                    for t in &self.tris[node.first_or_left..node.first_or_left + node.count] {
                        if !t.aabb.intersects_ray(origin, inv_dir) {
                            continue;
                        }
                        match ray_intersects_tri(origin, dir, &t.verts) {
                            RayHit::Miss => {}
                            RayHit::Interior => hits += 1,
                            RayHit::Grazing => {
                                grazing = true;
                                break;
                            }
                        }
                    }
                    if grazing {
                        break;
                    }
                } else {
                    stack.push(node.first_or_left);
                    stack.push(node.right);
                }
            }
            if !grazing {
                return hits % 2 == 1;
            }
        }
        false
    }
}

enum RayHit {
    Miss,
    Interior,
    Grazing,
}

fn ray_intersects_tri(origin: [f64; 3], dir: [f64; 3], tri: &[[f64; 3]; 3]) -> RayHit {
    let e1 = sub3(tri[1], tri[0]);
    let e2 = sub3(tri[2], tri[0]);
    let pvec = cross3(dir, e2);
    let det = dot3(e1, pvec);
    if det.abs() < 1e-12 {
        return RayHit::Miss;
    }
    let inv_det = 1.0 / det;
    let tvec = sub3(origin, tri[0]);
    let u = dot3(tvec, pvec) * inv_det;
    if !(-1e-8..=1.0 + 1e-8).contains(&u) {
        return RayHit::Miss;
    }
    let qvec = cross3(tvec, e1);
    let v = dot3(dir, qvec) * inv_det;
    if v < -1e-8 || u + v > 1.0 + 1e-8 {
        return RayHit::Miss;
    }
    let t = dot3(e2, qvec) * inv_det;
    if t <= 1e-9 {
        return RayHit::Miss;
    }
    if u <= 1e-8 || v <= 1e-8 || u + v >= 1.0 - 1e-8 {
        RayHit::Grazing
    } else {
        RayHit::Interior
    }
}

// ---------- Exact Triangle-Triangle Intersection Predicates ----------

fn unit_normal(tri: &[[f64; 3]; 3]) -> Option<[f64; 3]> {
    let n = cross3(sub3(tri[1], tri[0]), sub3(tri[2], tri[0]));
    let len = norm_sq3(n).sqrt();
    if !len.is_finite() || len <= 1e-12 {
        return None;
    }
    Some([n[0] / len, n[1] / len, n[2] / len])
}

#[inline]
fn dominant_axis(n: [f64; 3]) -> usize {
    let ax = n[0].abs();
    let ay = n[1].abs();
    let az = n[2].abs();
    if ax >= ay && ax >= az {
        0
    } else if ay >= az {
        1
    } else {
        2
    }
}

#[inline]
fn project_2d(p: [f64; 3], drop_axis: usize) -> [f64; 2] {
    match drop_axis {
        0 => [p[1], p[2]],
        1 => [p[0], p[2]],
        _ => [p[0], p[1]],
    }
}

#[inline]
fn cross2(a: [f64; 2], b: [f64; 2]) -> f64 {
    a[0] * b[1] - a[1] * b[0]
}

#[inline]
fn orient2(a: [f64; 2], b: [f64; 2], c: [f64; 2]) -> f64 {
    cross2([b[0] - a[0], b[1] - a[1]], [c[0] - a[0], c[1] - a[1]])
}

fn point_in_tri_2d(p: [f64; 2], tri: &[[f64; 2]; 3], eps: f64) -> bool {
    let d0 = orient2(tri[0], tri[1], p);
    let d1 = orient2(tri[1], tri[2], p);
    let d2 = orient2(tri[2], tri[0], p);
    let has_neg = d0 < -eps || d1 < -eps || d2 < -eps;
    let has_pos = d0 > eps || d1 > eps || d2 > eps;
    !(has_neg && has_pos)
}

fn on_segment_2d(p: [f64; 2], a: [f64; 2], b: [f64; 2], eps: f64) -> bool {
    p[0] >= a[0].min(b[0]) - eps
        && p[0] <= a[0].max(b[0]) + eps
        && p[1] >= a[1].min(b[1]) - eps
        && p[1] <= a[1].max(b[1]) + eps
}

fn segments_intersect_2d(a: [f64; 2], b: [f64; 2], c: [f64; 2], d: [f64; 2], eps: f64) -> bool {
    let o1 = orient2(a, b, c);
    let o2 = orient2(a, b, d);
    let o3 = orient2(c, d, a);
    let o4 = orient2(c, d, b);
    if ((o1 > eps && o2 < -eps) || (o1 < -eps && o2 > eps))
        && ((o3 > eps && o4 < -eps) || (o3 < -eps && o4 > eps))
    {
        return true;
    }
    if o1.abs() <= eps && on_segment_2d(c, a, b, eps) {
        return true;
    }
    if o2.abs() <= eps && on_segment_2d(d, a, b, eps) {
        return true;
    }
    if o3.abs() <= eps && on_segment_2d(a, c, d, eps) {
        return true;
    }
    if o4.abs() <= eps && on_segment_2d(b, c, d, eps) {
        return true;
    }
    false
}

fn tris_overlap_2d(t1: &[[f64; 2]; 3], t2: &[[f64; 2]; 3]) -> bool {
    let eps = 1e-9;
    for &p in t1 {
        if point_in_tri_2d(p, t2, eps) {
            return true;
        }
    }
    for &q in t2 {
        if point_in_tri_2d(q, t1, eps) {
            return true;
        }
    }
    for i in 0..3 {
        let a = t1[i];
        let b = t1[(i + 1) % 3];
        for j in 0..3 {
            let c = t2[j];
            let d = t2[(j + 1) % 3];
            if segments_intersect_2d(a, b, c, d, eps) {
                return true;
            }
        }
    }
    false
}

fn segment_intersects_tri(
    a: [f64; 3],
    b: [f64; 3],
    tri: &[[f64; 3]; 3],
    unit_n: [f64; 3],
) -> bool {
    let da = dot3(unit_n, sub3(a, tri[0]));
    let db = dot3(unit_n, sub3(b, tri[0]));
    if (da > GEOM_EPS && db > GEOM_EPS) || (da < -GEOM_EPS && db < -GEOM_EPS) {
        return false;
    }
    let drop = dominant_axis(unit_n);
    let t2d = [
        project_2d(tri[0], drop),
        project_2d(tri[1], drop),
        project_2d(tri[2], drop),
    ];
    // Segment lies in triangle's plane -> 2D segment-vs-triangle overlap.
    if da.abs() <= GEOM_EPS && db.abs() <= GEOM_EPS {
        let a2 = project_2d(a, drop);
        let b2 = project_2d(b, drop);
        if point_in_tri_2d(a2, &t2d, GEOM_EPS) || point_in_tri_2d(b2, &t2d, GEOM_EPS) {
            return true;
        }
        for i in 0..3 {
            if segments_intersect_2d(a2, b2, t2d[i], t2d[(i + 1) % 3], GEOM_EPS) {
                return true;
            }
        }
        return false;
    }
    let denom = da - db;
    if denom.abs() <= 1e-15 {
        return false;
    }
    let t = (da / denom).clamp(0.0, 1.0);
    let hit = [
        a[0] + t * (b[0] - a[0]),
        a[1] + t * (b[1] - a[1]),
        a[2] + t * (b[2] - a[2]),
    ];
    point_in_tri_2d(project_2d(hit, drop), &t2d, GEOM_EPS)
}

/// Exact triangle-triangle intersection test for two triangles sharing zero vertices
/// (or belonging to two distinct bodies).
fn triangles_intersect_disjoint(t1: &[[f64; 3]; 3], t2: &[[f64; 3]; 3]) -> bool {
    let (Some(u1), Some(u2)) = (unit_normal(t1), unit_normal(t2)) else {
        return false;
    };
    let dp = [
        dot3(u2, sub3(t1[0], t2[0])),
        dot3(u2, sub3(t1[1], t2[0])),
        dot3(u2, sub3(t1[2], t2[0])),
    ];
    if (dp[0] > GEOM_EPS && dp[1] > GEOM_EPS && dp[2] > GEOM_EPS)
        || (dp[0] < -GEOM_EPS && dp[1] < -GEOM_EPS && dp[2] < -GEOM_EPS)
    {
        return false;
    }
    let dq = [
        dot3(u1, sub3(t2[0], t1[0])),
        dot3(u1, sub3(t2[1], t1[0])),
        dot3(u1, sub3(t2[2], t1[0])),
    ];
    if (dq[0] > GEOM_EPS && dq[1] > GEOM_EPS && dq[2] > GEOM_EPS)
        || (dq[0] < -GEOM_EPS && dq[1] < -GEOM_EPS && dq[2] < -GEOM_EPS)
    {
        return false;
    }
    // Coplanar triangles -> 2D triangle-triangle overlap.
    if dp.iter().all(|d| d.abs() <= GEOM_EPS) {
        let drop = dominant_axis(u1);
        let a2 = [
            project_2d(t1[0], drop),
            project_2d(t1[1], drop),
            project_2d(t1[2], drop),
        ];
        let b2 = [
            project_2d(t2[0], drop),
            project_2d(t2[1], drop),
            project_2d(t2[2], drop),
        ];
        return tris_overlap_2d(&a2, &b2);
    }
    for i in 0..3 {
        if segment_intersects_tri(t1[i], t1[(i + 1) % 3], t2, u2) {
            return true;
        }
    }
    for i in 0..3 {
        if segment_intersects_tri(t2[i], t2[(i + 1) % 3], t1, u1) {
            return true;
        }
    }
    false
}

/// Exact intra-body triangle-triangle self-intersection predicate handling shared-edge,
/// shared-vertex, and disjoint cases with zero false positives on legitimate adjacent faces.
fn same_body_triangles_intersect(ta: &TriGeom, tb: &TriGeom) -> bool {
    let mut shared = [0usize; 3];
    let mut shared_count = 0usize;
    for &va in &ta.v_ids {
        if tb.v_ids.contains(&va) {
            shared[shared_count] = va;
            shared_count += 1;
        }
    }
    match shared_count {
        0 => triangles_intersect_disjoint(&ta.verts, &tb.verts),
        3 => true, // Duplicate triangle occupying the exact same 3 vertices
        2 => {
            // Adjacent triangles sharing an edge: they self-intersect ONLY if folded flat
            // back onto each other (outward normals anti-parallel).
            let (Some(u1), Some(u2)) = (unit_normal(&ta.verts), unit_normal(&tb.verts)) else {
                return false;
            };
            dot3(u1, u2) < -1.0 + 1e-7
        }
        1 => {
            // Adjacent triangles sharing 1 vertex `v`: self-intersect iff their opposite edges
            // cross the other triangle OR (if coplanar) their 2D angular wedges overlap.
            let sv = shared[0];
            let mut v_pos = [0.0; 3];
            let mut p = [[0.0; 3]; 2];
            let mut pi = 0usize;
            for (k, &vid) in ta.v_ids.iter().enumerate() {
                if vid == sv {
                    v_pos = ta.verts[k];
                } else {
                    p[pi] = ta.verts[k];
                    pi += 1;
                }
            }
            let mut q = [[0.0; 3]; 2];
            let mut qi = 0usize;
            for (k, &vid) in tb.v_ids.iter().enumerate() {
                if vid != sv {
                    q[qi] = tb.verts[k];
                    qi += 1;
                }
            }
            let (Some(u1), Some(u2)) = (unit_normal(&ta.verts), unit_normal(&tb.verts)) else {
                return false;
            };
            let dp0 = dot3(u2, sub3(p[0], v_pos));
            let dp1 = dot3(u2, sub3(p[1], v_pos));
            if (dp0 > GEOM_EPS && dp1 > GEOM_EPS) || (dp0 < -GEOM_EPS && dp1 < -GEOM_EPS) {
                return false;
            }
            let dq0 = dot3(u1, sub3(q[0], v_pos));
            let dq1 = dot3(u1, sub3(q[1], v_pos));
            if (dq0 > GEOM_EPS && dq1 > GEOM_EPS) || (dq0 < -GEOM_EPS && dq1 < -GEOM_EPS) {
                return false;
            }
            if dp0.abs() <= GEOM_EPS && dp1.abs() <= GEOM_EPS {
                // Coplanar triangles sharing vertex `v`: check strict 2D cone overlap.
                let drop = dominant_axis(u1);
                let v2 = project_2d(v_pos, drop);
                let sub2 = |a: [f64; 2], b: [f64; 2]| [a[0] - b[0], a[1] - b[1]];
                let dot2 = |a: [f64; 2], b: [f64; 2]| a[0] * b[0] + a[1] * b[1];
                let (mut a1, mut a2) = (
                    sub2(project_2d(p[0], drop), v2),
                    sub2(project_2d(p[1], drop), v2),
                );
                if cross2(a1, a2) < 0.0 {
                    std::mem::swap(&mut a1, &mut a2);
                }
                let (mut b1, mut b2) = (
                    sub2(project_2d(q[0], drop), v2),
                    sub2(project_2d(q[1], drop), v2),
                );
                if cross2(b1, b2) < 0.0 {
                    std::mem::swap(&mut b1, &mut b2);
                }
                let in_cone = |r: [f64; 2], c1: [f64; 2], c2: [f64; 2]| {
                    cross2(c1, r) > GEOM_EPS && cross2(r, c2) > GEOM_EPS
                };
                if in_cone(a1, b1, b2)
                    || in_cone(a2, b1, b2)
                    || in_cone(b1, a1, a2)
                    || in_cone(b2, a1, a2)
                {
                    return true;
                }
                let same_ray = |r1: [f64; 2], r2: [f64; 2]| {
                    cross2(r1, r2).abs() <= GEOM_EPS && dot2(r1, r2) > GEOM_EPS
                };
                return same_ray(a1, b1) && same_ray(a2, b2);
            }
            segment_intersects_tri(p[0], p[1], &tb.verts, u2)
                || segment_intersects_tri(q[0], q[1], &ta.verts, u1)
        }
        _ => unreachable!(),
    }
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
