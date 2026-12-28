//! The only native call runs in an isolated re-exec. Rust owns all public formats.
//!
//! - `analyze()` implements legacy `analyze.v1` strictly preserving byte and oracle parity.
//! - `analyze_v2_file()` / `analyze_v2_bytes()` provide the isolated `analyze.v2` XDE kernel:
//!   STEPCAFControl assembly DAG, exact first moments (mass/center of mass), AP242 PMI
//!   association tracing (without ever silently binding graphical PMI), attributed adjacency
//!   graph (AAG), deterministic coaxial split-bore clustering, and PORTABLE canonical/telemetry
//!   separation helpers.
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CStr, CString, c_char};
use std::io::{BufReader, Read, Write};
use std::path::Path;

unsafe extern "C" {
    fn hiram_step() -> i32;
    fn hiram_step_v2(input_path: *const c_char, output_path: *const c_char) -> i32;
    fn hiram_step_compiler_flags() -> *const c_char;
    fn hiram_step_occt_flags() -> *const c_char;
}

const KINDS: [&str; 11] = [
    "Plane",
    "Cylinder",
    "Cone",
    "Sphere",
    "Torus",
    "BezierSurface",
    "BSplineSurface",
    "SurfaceOfRevolution",
    "SurfaceOfExtrusion",
    "OffsetSurface",
    "OtherSurface",
];

#[allow(dead_code)]
const CURVE_KINDS: [&str; 9] = [
    "Line",
    "Circle",
    "Ellipse",
    "Hyperbola",
    "Parabola",
    "BezierCurve",
    "BSplineCurve",
    "OffsetCurve",
    "OtherCurve",
];

#[allow(dead_code)]
const DIM_TYPES: [&str; 32] = [
    "Location_None",
    "Location_CurvedDistance",
    "Location_LinearDistance",
    "Location_LinearDistance_FromCenterToOuter",
    "Location_LinearDistance_FromCenterToInner",
    "Location_LinearDistance_FromOuterToCenter",
    "Location_LinearDistance_FromOuterToOuter",
    "Location_LinearDistance_FromOuterToInner",
    "Location_LinearDistance_FromInnerToCenter",
    "Location_LinearDistance_FromInnerToOuter",
    "Location_LinearDistance_FromInnerToInner",
    "Location_Angular",
    "Location_Oriented",
    "Location_WithPath",
    "Size_CurveLength",
    "Size_Diameter",
    "Size_SphericalDiameter",
    "Size_Radius",
    "Size_SphericalRadius",
    "Size_ToroidalMinorDiameter",
    "Size_ToroidalMajorDiameter",
    "Size_ToroidalMinorRadius",
    "Size_ToroidalMajorRadius",
    "Size_ToroidalHighMajorDiameter",
    "Size_ToroidalLowMajorDiameter",
    "Size_ToroidalHighMajorRadius",
    "Size_ToroidalLowMajorRadius",
    "Size_Thickness",
    "Size_Angular",
    "Size_WithPath",
    "CommonLabel",
    "DimensionPresentation",
];

#[allow(dead_code)]
const TOL_TYPES: [&str; 16] = [
    "None",
    "Angularity",
    "CircularRunout",
    "CircularityOrRoundness",
    "Coaxiality",
    "Concentricity",
    "Cylindricity",
    "Flatness",
    "Parallelism",
    "Perpendicularity",
    "Position",
    "ProfileOfLine",
    "ProfileOfSurface",
    "Straightness",
    "Symmetry",
    "TotalRunout",
];

#[allow(dead_code)]
const TOL_VALUE_TYPES: [&str; 3] = ["None", "Diameter", "SphericalDiameter"];

#[allow(dead_code)]
const MAT_REQ_MODIFS: [&str; 3] = ["None", "M", "L"];

#[allow(dead_code)]
const ZONE_MODIFS: [&str; 4] = ["None", "Projected", "Runout", "NonUniform"];

#[allow(dead_code)]
const DIM_QUALIFIERS: [&str; 4] = ["None", "Min", "Max", "Avg"];

#[allow(dead_code)]
const DATUM_SINGLE_MODIFS: [&str; 22] = [
    "AnyCrossSection",
    "AnyLongitudinalSection",
    "Basic",
    "ContactingFeature",
    "DegreeOfFreedomConstraintU",
    "DegreeOfFreedomConstraintV",
    "DegreeOfFreedomConstraintW",
    "DegreeOfFreedomConstraintX",
    "DegreeOfFreedomConstraintY",
    "DegreeOfFreedomConstraintZ",
    "DistanceVariable",
    "FreeState",
    "LeastMaterialRequirement",
    "Line",
    "MajorDiameter",
    "MaximumMaterialRequirement",
    "MinorDiameter",
    "Orientation",
    "PitchDiameter",
    "Plane",
    "Point",
    "Translation",
];

#[allow(dead_code)]
const TOL_MODIFS: [&str; 17] = [
    "AnyCrossSection",
    "CommonZone",
    "EachRadialElement",
    "FreeState",
    "LeastMaterialRequirement",
    "LineElement",
    "MajorDiameter",
    "MaximumMaterialRequirement",
    "MinorDiameter",
    "NotConvex",
    "PitchDiameter",
    "ReciprocityRequirement",
    "SeparateRequirement",
    "StatisticalTolerance",
    "TangentPlane",
    "AllAround",
    "AllOver",
];

#[allow(dead_code)]
const DIM_MODIFS: [&str; 24] = [
    "ControlledRadius",
    "Square",
    "StatisticalTolerance",
    "ContinuousFeature",
    "TwoPointSize",
    "LocalSizeDefinedBySphere",
    "LeastSquaresAssociationCriterion",
    "MaximumInscribedAssociation",
    "MinimumCircumscribedAssociation",
    "CircumferenceDiameter",
    "AreaDiameter",
    "VolumeDiameter",
    "MaximumSize",
    "MinimumSize",
    "AverageSize",
    "MedianSize",
    "MidRangeSize",
    "RangeOfSizes",
    "AnyRestrictedPortionOfFeature",
    "AnyCrossSection",
    "SpecificFixedCrossSection",
    "CommonTolerance",
    "FreeStateCondition",
    "Between",
];

struct Geometry(BufReader<File>);
impl Geometry {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut b = [0; N];
        self.0.read_exact(&mut b).map_err(|_| "invalid_output")?;
        Ok(b)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.bytes::<1>()?[0])
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_ne_bytes(self.bytes()?))
    }
    fn i32_word(&mut self) -> Result<i32> {
        Ok(i32::from_ne_bytes(self.bytes()?))
    }
    fn number(&mut self) -> Result<f64> {
        let x = f64::from_ne_bytes(self.bytes()?);
        if !x.is_finite() {
            return Err("invalid_output");
        }
        Ok(x)
    }
    #[allow(dead_code)]
    fn canonical_number(&mut self) -> Result<f64> {
        canonical_f64(self.number()?)
    }
    #[allow(dead_code)]
    fn vec3(&mut self) -> Result<[f64; 3]> {
        Ok([self.canonical_number()?, self.canonical_number()?, self.canonical_number()?])
    }
    #[allow(dead_code)]
    fn bounds6(&mut self) -> Result<[f64; 6]> {
        let mut b = [0.0; 6];
        for v in &mut b {
            *v = self.canonical_number()?;
        }
        Ok(b)
    }
    #[allow(dead_code)]
    fn mat16(&mut self) -> Result<[f64; 16]> {
        let mut m = [0.0; 16];
        for v in &mut m {
            *v = self.canonical_number()?;
        }
        Ok(m)
    }
    #[allow(dead_code)]
    fn string(&mut self) -> Result<String> {
        const MAX_STR_LEN: usize = 4096;
        let len = self.word()? as usize;
        if len > MAX_STR_LEN {
            return Err("invalid_output");
        }
        let mut buf = vec![0u8; len];
        self.0.read_exact(&mut buf).map_err(|_| "invalid_output")?;
        String::from_utf8(buf).map_err(|_| "invalid_output")
    }
    #[allow(dead_code)]
    fn u32_vec(&mut self, max_len: usize) -> Result<Vec<u32>> {
        let n = self.word()? as usize;
        if n > max_len {
            return Err("invalid_output");
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.word()?);
        }
        Ok(out)
    }
    #[allow(dead_code)]
    fn expect_eof(&mut self) -> Result<()> {
        let mut extra = [0u8; 1];
        match self.0.read(&mut extra) {
            Ok(0) => Ok(()),
            _ => Err("invalid_output"),
        }
    }
}

#[derive(Default)]
struct Mesh {
    points: Vec<u8>,
    indices: Vec<u8>,
}
impl Mesh {
    fn face(&mut self, g: &mut Geometry) -> Result<u32> {
        let base = (self.points.len() / 12) as u32;
        let n = g.word()?;
        for _ in 0..n {
            let (x, y, z) = (g.number()?, g.number()?, g.number()?);
            for v in [x, z, -y] {
                let p = (v / 1000.) as f32;
                if !p.is_finite() {
                    return Err("invalid_output");
                }
                self.points.extend(p.to_le_bytes());
            }
        }
        let t = g.word()?;
        for _ in 0..t {
            for _ in 0..3 {
                let i = g.word()?;
                if i >= n {
                    return Err("invalid_output");
                }
                self.indices.extend((base + i).to_le_bytes());
            }
        }
        Ok(t)
    }
    fn encode(self) -> Result<Vec<u8>> {
        let mut min = [f32::INFINITY; 3];
        let mut max = [f32::NEG_INFINITY; 3];
        for (i, b) in self.points.chunks_exact(4).enumerate() {
            let v = f32::from_le_bytes(b.try_into().unwrap());
            min[i % 3] = min[i % 3].min(v);
            max[i % 3] = max[i % 3].max(v);
        }
        let len = self.points.len() + self.indices.len();
        let mut doc=json!({
            "asset":{"version":"2.0","generator":"Hiram CAM"},
            "scene":0,"scenes":[{"nodes":[0]}],"nodes":[{"mesh":0}],
            "meshes":[{"primitives":[{"attributes":{"POSITION":0},"indices":1}]}],
            "buffers":[{"byteLength":len}],
            "bufferViews":[{"buffer":0,"byteLength":self.points.len(),"target":34962},
                {"buffer":0,"byteOffset":self.points.len(),"byteLength":self.indices.len(),"target":34963}],
            "accessors":[{"bufferView":0,"componentType":5126,"count":self.points.len()/12,"type":"VEC3","min":min,"max":max},
                {"bufferView":1,"componentType":5125,"count":self.indices.len()/4,"type":"SCALAR"}]
        }).to_string().into_bytes();
        doc.resize(doc.len().next_multiple_of(4), b' ');
        let total = 28 + doc.len() + len;
        if total > MAX_CHILD_FILE || self.indices.is_empty() {
            return Err("resource_limit");
        }
        let mut out = Vec::with_capacity(total);
        out.extend(b"glTF\x02\0\0\0");
        out.extend((total as u32).to_le_bytes());
        out.extend((doc.len() as u32).to_le_bytes());
        out.extend(b"JSON");
        out.extend(doc);
        out.extend((len as u32).to_le_bytes());
        out.extend(b"BIN\0");
        out.extend(self.points);
        out.extend(self.indices);
        Ok(out)
    }
}

/// Legacy `analyze.v1` native entrypoint. Strictly preserves existing role bytes and oracle parity.
pub(super) fn analyze() -> Result<()> {
    let data = read_input("input.step", INPUT)?;
    let hash = sha256(&data);
    if !FIXTURES.lines().any(|line| line.split_whitespace().next() == Some(hash.as_str())) {
        #[cfg(test)]
        if data != include_bytes!("../tests/fixtures/box.step")
            && data != include_bytes!("../tests/fixtures/pair.step")
        {
            return Err("unapproved_input");
        }
        #[cfg(not(test))]
        return Err("unapproved_input");
    }
    // SAFETY: no arguments or shared memory, no exceptions cross this boundary.
    if unsafe { hiram_step() } != 0 {
        return Err("analysis_failed");
    }
    let mut g = Geometry(BufReader::new(File::open("geometry").map_err(|_| "invalid_output")?));
    let unit = match g.word()? {
        1 => "millimetre",
        2 => "metre",
        3 => "inch",
        _ => return Err("invalid_output"),
    };
    let (volume, area) = (g.number()?, g.number()?);
    let mut bounds = [0.; 6];
    for v in &mut bounds {
        *v = g.number()?
    }
    let solids = g.word()?;
    let mut mesh = Mesh::default();
    let (mut surfaces, mut faces) = (Vec::new(), Vec::new());
    let mut neighbors = Vec::new();
    for solid in 0..solids {
        let mut owners: HashMap<u32, BTreeSet<usize>> = HashMap::new();
        for _ in 0..g.word()? {
            let id = faces.len();
            let kind = KINDS.get(g.word()? as usize).ok_or("invalid_output")?;
            let mut surface = json!({"face":id,"surface":kind});
            if *kind == "Cylinder" {
                surface["radiusMm"] = json!(g.number()?);
            }
            surfaces.push(surface);
            neighbors.push(BTreeSet::<usize>::new());
            for _ in 0..g.word()? {
                owners.entry(g.word()?).or_default().insert(id);
            }
            let first = mesh.indices.len() / 12;
            let n = mesh.face(&mut g)?;
            faces.push(json!({"id":id,"solid":solid,"firstTriangle":first,"triangles":n}));
        }
        for group in owners.values() {
            for &id in group {
                neighbors[id].extend(group.iter().copied().filter(|&other| other != id));
            }
        }
    }
    for (surface, ids) in surfaces.iter_mut().zip(neighbors) {
        surface["neighbors"] = json!(ids);
    }
    let metrics = json!({"stepSha256":hash,"sourceUnit":unit,"units":"mm","volumeMm3":volume,
        "areaMm2":area,"boundsMm":bounds,"solidOccurrences":solids,"faces":faces.len(),"triangles":mesh.indices.len()/12});
    let features = json!({"surfaces":surfaces,"holes":"unknown","threads":"unknown","pockets":"unknown","pmi":"unknown","requiresReview":true});
    let glb = mesh.encode()?;
    let mapping = json!({"stepSha256":hash,"glbSha256":sha256(&glb),"faces":faces});
    for (role, obj) in [("metrics", metrics), ("features", features), ("face_map", mapping)] {
        write_output(role, obj.to_string().as_bytes())?;
    }
    write_output("glb", &glb)
}

// ===========================================================================
// PORTABLE (FR-OS-3 / G8): Deterministic FP Flags & Result/Telemetry Separation
// ===========================================================================

/// Floating-point determinism flags compiled into the native C++ bridge (`step.cpp`).
#[allow(dead_code)]
pub fn bridge_compiler_flags() -> &'static str {
    // SAFETY: returns a static null-terminated C string literal from step.cpp.
    unsafe { CStr::from_ptr(hiram_step_compiler_flags()) }.to_str().unwrap_or("")
}

/// Floating-point determinism flags compiled into the bundled OCCT libraries.
#[allow(dead_code)]
pub fn occt_compiler_flags() -> &'static str {
    // SAFETY: returns a static null-terminated C string literal from step.cpp.
    unsafe { CStr::from_ptr(hiram_step_occt_flags()) }.to_str().unwrap_or("")
}

/// Normalize a floating-point value for canonical serialization: reject NaN/Inf and fold -0.0 -> +0.0.
#[allow(dead_code)]
pub fn canonical_f64(value: f64) -> Result<f64> {
    if !value.is_finite() {
        return Err("invalid_output");
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

/// Fixed-decimal quantization for cross-build canonical normalization.
#[allow(dead_code)]
pub fn quantize_f64(value: f64, decimals: u8) -> Result<f64> {
    let v = canonical_f64(value)?;
    if decimals > 12 {
        return Err("bad_request");
    }
    let scale = 10f64.powi(i32::from(decimals));
    let rounded = (v * scale).round() / scale;
    canonical_f64(rounded)
}

/// Recursively canonicalize JSON: lexicographically sort all object keys, reject non-finite
/// numbers, and fold `-0.0` to `+0.0`.
#[allow(dead_code)]
pub fn canonicalize_json(value: &Value) -> Result<Value> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                let c = canonical_f64(f)?;
                serde_json::Number::from_f64(c).map(Value::Number).ok_or("invalid_output")
            } else {
                Err("invalid_output")
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Serialize a JSON value into compact, key-sorted canonical UTF-8 bytes.
#[allow(dead_code)]
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let canon = canonicalize_json(value)?;
    serde_json::to_vec(&canon).map_err(|_| "invalid_output")
}

/// Compute SHA-256 of the canonical UTF-8 JSON representation.
#[allow(dead_code)]
pub fn canonical_sha256(value: &Value) -> Result<String> {
    Ok(sha256(&canonical_json_bytes(value)?))
}

/// Execution telemetry and build/provenance sidecar strictly separated from canonical geometry results.
#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySidecar {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    pub bridge_fp_flags: String,
    pub occt_fp_flags: String,
    pub occt_version: String,
    pub target_os: String,
    pub target_arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tz: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<Value>,
    pub stripped_provenance: BTreeMap<String, Value>,
}

/// Canonical geometry payload paired with its digest and separated telemetry sidecar.
#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SeparatedResult {
    pub schema_version: u32,
    pub kind: String,
    pub canonical_sha256: String,
    pub canonical_result: Value,
    pub telemetry: TelemetrySidecar,
}

#[allow(dead_code)]
const NON_CANONICAL_KEYS: [&str; 16] = [
    "elapsedMs",
    "finishedAt",
    "startedAt",
    "authority",
    "key",
    "jobId",
    "execution",
    "pins",
    "workerSha256",
    "brepPackSha256",
    "compilerFlags",
    "bridgeFpFlags",
    "occtFpFlags",
    "locale",
    "tz",
    "telemetry",
];

#[allow(dead_code)]
fn strip_non_canonical(
    value: &Value,
    prefix: &str,
    stripped: &mut BTreeMap<String, Value>,
) -> Result<Value> {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                let path = if prefix.is_empty() { format!("/{k}") } else { format!("{prefix}/{k}") };
                if NON_CANONICAL_KEYS.contains(&k.as_str()) {
                    stripped.insert(path, v.clone());
                } else {
                    sorted.insert(k.as_str(), strip_non_canonical(v, &path, stripped)?);
                }
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let path = format!("{prefix}/{idx}");
                out.push(strip_non_canonical(item, &path, stripped)?);
            }
            Ok(Value::Array(out))
        }
        other => canonicalize_json(other),
    }
}

/// Separate canonical geometry results from execution telemetry, timing, locale, and build pins.
#[allow(dead_code)]
pub fn separate_result_and_telemetry(
    raw_result: &Value,
    elapsed_ms: Option<u64>,
    pins: Option<Value>,
) -> Result<SeparatedResult> {
    let mut stripped = BTreeMap::new();
    let canonical_result = strip_non_canonical(raw_result, "", &mut stripped)?;
    let canonical_sha = canonical_sha256(&canonical_result)?;
    let telemetry = TelemetrySidecar {
        schema_version: 1,
        kind: "geometry.telemetry.v1".to_owned(),
        elapsed_ms,
        bridge_fp_flags: bridge_compiler_flags().to_owned(),
        occt_fp_flags: occt_compiler_flags().to_owned(),
        occt_version: "8.0.1".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        locale: std::env::var("LC_ALL").ok().or_else(|| std::env::var("LANG").ok()),
        tz: std::env::var("TZ").ok(),
        pins,
        stripped_provenance: stripped,
    };
    Ok(SeparatedResult {
        schema_version: 1,
        kind: "geometry.canonical.v1".to_owned(),
        canonical_sha256: canonical_sha,
        canonical_result,
        telemetry,
    })
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalDiff {
    pub path: String,
    pub kind: String,
    pub detail: String,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CanonicalComparison {
    pub exact_canonical_match: bool,
    pub within_tolerance: bool,
    pub max_abs_delta: f64,
    pub max_rel_delta: f64,
    pub diffs: Vec<CanonicalDiff>,
}

#[allow(dead_code)]
fn diff_values(
    a: &Value,
    b: &Value,
    path: &str,
    abs_tol: f64,
    rel_tol: f64,
    max_abs: &mut f64,
    max_rel: &mut f64,
    diffs: &mut Vec<CanonicalDiff>,
) {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(fa), Some(fb)) = (na.as_f64(), nb.as_f64()) {
                let abs_d = (fa - fb).abs();
                let denom = fa.abs().max(fb.abs());
                let rel_d = if denom > 0.0 { abs_d / denom } else { abs_d };
                *max_abs = max_abs.max(abs_d);
                *max_rel = max_rel.max(rel_d);
                if abs_d > abs_tol && rel_d > rel_tol {
                    diffs.push(CanonicalDiff {
                        path: path.to_owned(),
                        kind: "numeric_drift".to_owned(),
                        detail: format!("a={fa} b={fb} abs={abs_d:.3e} rel={rel_d:.3e}"),
                    });
                }
            } else if na != nb {
                diffs.push(CanonicalDiff {
                    path: path.to_owned(),
                    kind: "number_mismatch".to_owned(),
                    detail: format!("a={na} b={nb}"),
                });
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            if aa.len() != ab.len() {
                diffs.push(CanonicalDiff {
                    path: path.to_owned(),
                    kind: "array_length".to_owned(),
                    detail: format!("len_a={} len_b={}", aa.len(), ab.len()),
                });
            }
            for (i, (va, vb)) in aa.iter().zip(ab.iter()).enumerate() {
                diff_values(va, vb, &format!("{path}/{i}"), abs_tol, rel_tol, max_abs, max_rel, diffs);
            }
        }
        (Value::Object(oa), Value::Object(ob)) => {
            let mut keys = BTreeSet::new();
            keys.extend(oa.keys().map(String::as_str));
            keys.extend(ob.keys().map(String::as_str));
            for k in keys {
                let child = format!("{path}/{k}");
                match (oa.get(k), ob.get(k)) {
                    (Some(va), Some(vb)) => {
                        diff_values(va, vb, &child, abs_tol, rel_tol, max_abs, max_rel, diffs)
                    }
                    (Some(_), None) => diffs.push(CanonicalDiff {
                        path: child,
                        kind: "missing_in_b".to_owned(),
                        detail: "key present only in a".to_owned(),
                    }),
                    (None, Some(_)) => diffs.push(CanonicalDiff {
                        path: child,
                        kind: "missing_in_a".to_owned(),
                        detail: "key present only in b".to_owned(),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ if a != b => diffs.push(CanonicalDiff {
            path: path.to_owned(),
            kind: "value_mismatch".to_owned(),
            detail: format!("a={a} b={b}"),
        }),
        _ => {}
    }
}

/// Compare two canonical geometry results, distinguishing byte-exact canonical match from
/// tolerance-bounded cross-build numerical parity and real drift.
#[allow(dead_code)]
pub fn compare_canonical_results(
    a: &Value,
    b: &Value,
    abs_tol: f64,
    rel_tol: f64,
) -> Result<CanonicalComparison> {
    if !abs_tol.is_finite() || abs_tol < 0.0 || !rel_tol.is_finite() || rel_tol < 0.0 {
        return Err("bad_request");
    }
    let ca = canonicalize_json(a)?;
    let cb = canonicalize_json(b)?;
    let exact = canonical_sha256(&ca)? == canonical_sha256(&cb)?;
    let mut max_abs_delta = 0.0;
    let mut max_rel_delta = 0.0;
    let mut diffs = Vec::new();
    diff_values(&ca, &cb, "", abs_tol, rel_tol, &mut max_abs_delta, &mut max_rel_delta, &mut diffs);
    Ok(CanonicalComparison {
        exact_canonical_match: exact,
        within_tolerance: diffs.is_empty(),
        max_abs_delta,
        max_rel_delta,
        diffs,
    })
}

// ===========================================================================
// XDE + MOMENTS + AAG + COAXIAL SPLIT-BORE CLUSTERING (`analyze.v2`, FR-CAM-1, G5)
// ===========================================================================

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SummaryV2 {
    pub volume_mm3: f64,
    pub area_mm2: f64,
    pub centroid_mm: [f64; 3],
    pub bounds_mm: [f64; 6],
    pub prototype_count: usize,
    pub occurrence_count: usize,
    pub face_count: usize,
    pub edge_count: usize,
    pub all_solids_valid: bool,
    pub open_shell_count: u32,
    pub standalone_open_shells: u32,
    pub has_mirrored_occurrences: bool,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PrototypeV2 {
    pub prototype_id: u32,
    pub label_entry: String,
    pub name: String,
    pub solid_count: u32,
    pub open_shell_count: u32,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AssemblyNodeV2 {
    pub node_id: u32,
    pub parent_node_id: Option<u32>,
    pub prototype_id: Option<u32>,
    pub is_assembly: bool,
    pub label_entry: String,
    pub name: String,
    pub local_transform: [f64; 16],
    pub world_transform: [f64; 16],
    pub determinant: f64,
    pub is_mirrored: bool,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OccurrenceV2 {
    pub occurrence_id: u32,
    pub prototype_id: u32,
    pub node_id: u32,
    pub assembly_path: String,
    pub prototype_label: String,
    pub prototype_name: String,
    pub occurrence_name: String,
    pub transform: [f64; 16],
    pub determinant: f64,
    pub scale: f64,
    pub is_mirrored: bool,
    pub brep_valid: bool,
    pub closed_shells: u32,
    pub open_shells: u32,
    pub signed_volume_mm3: f64,
    pub volume_mm3: f64,
    pub area_mm2: f64,
    pub center_of_mass_mm: [f64; 3],
    pub bounds_mm: [f64; 6],
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FaceOrientation {
    Forward,
    Reversed,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MaterialSide {
    Planar,
    Internal,
    External,
    Unknown,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSense {
    Smooth,
    Convex,
    Concave,
    Seam,
    Boundary,
    NonManifold,
    Unknown,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PlaneGeom {
    pub origin_mm: [f64; 3],
    pub normal: [f64; 3],
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CylinderGeom {
    pub axis_origin_mm: [f64; 3],
    pub axis_direction: [f64; 3],
    pub radius_mm: f64,
    pub sample_u_start_mm: [f64; 3],
    pub sample_u_mid_mm: [f64; 3],
    pub sample_u_end_mm: [f64; 3],
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConeGeom {
    pub apex_mm: [f64; 3],
    pub axis_origin_mm: [f64; 3],
    pub axis_direction: [f64; 3],
    pub semi_angle_rad: f64,
    pub ref_radius_mm: f64,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SphereGeom {
    pub center_mm: [f64; 3],
    pub radius_mm: f64,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TorusGeom {
    pub axis_origin_mm: [f64; 3],
    pub axis_direction: [f64; 3],
    pub major_radius_mm: f64,
    pub minor_radius_mm: f64,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WireLoop {
    pub is_outer: bool,
    pub edge_ids: Vec<u32>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CircleGeom {
    pub radius_mm: f64,
    pub center_mm: [f64; 3],
    pub normal: [f64; 3],
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AagFace {
    pub id: u32,
    pub occurrence_id: u32,
    pub surface: String,
    pub orientation: FaceOrientation,
    pub material_side: MaterialSide,
    pub area_mm2: f64,
    pub centroid_mm: [f64; 3],
    pub bounds_mm: [f64; 6],
    pub u_span: [f64; 2],
    pub v_span: [f64; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plane: Option<PlaneGeom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cylinder: Option<CylinderGeom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cone: Option<ConeGeom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sphere: Option<SphereGeom>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub torus: Option<TorusGeom>,
    pub loops: Vec<WireLoop>,
    pub neighbors: Vec<u32>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AagEdge {
    pub id: u32,
    pub occurrence_id: u32,
    pub curve: String,
    pub length_mm: f64,
    pub start_mm: [f64; 3],
    pub mid_mm: [f64; 3],
    pub end_mm: [f64; 3],
    pub faces: Vec<u32>,
    pub sense: EdgeSense,
    pub dihedral_angle_rad: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circle: Option<CircleGeom>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AttributedAdjacencyGraph {
    pub faces: Vec<AagFace>,
    pub edges: Vec<AagEdge>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BindingStatus {
    Semantic,
    GraphicalOnly,
    Unresolved,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepDatumDef {
    pub step_entity_id: u32,
    pub identification: String,
    pub name: String,
    pub description: String,
    pub datum_feature_entity_ids: Vec<u32>,
    pub usage_entity_ids: Vec<u32>,
    pub item_entity_ids: Vec<u32>,
    pub resolution_path: String,
    pub resolved_face_ids: Vec<u32>,
    pub resolved_occurrence_ids: Vec<u32>,
    pub has_graphical_presentation: bool,
    pub binding_status: BindingStatus,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepDatumCompartment {
    pub position: u32,
    pub compartment_entity_id: u32,
    pub datum_entity_id: u32,
    pub datum_id: String,
    pub modifiers: Vec<String>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepDatumSystem {
    pub step_entity_id: u32,
    pub name: String,
    pub compartments: Vec<StepDatumCompartment>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct XdeDimension {
    pub label_entry: String,
    pub dim_type: String,
    pub semantic_name: String,
    pub value: f64,
    pub has_range: bool,
    pub lower_bound: f64,
    pub upper_bound: f64,
    pub has_plus_minus: bool,
    pub lower_tol: f64,
    pub upper_tol: f64,
    pub qualifier: String,
    pub modifiers: Vec<String>,
    pub first_face_ids: Vec<u32>,
    pub second_face_ids: Vec<u32>,
    pub has_ref_shape_label: bool,
    pub has_graphical_presentation: bool,
    pub binding_status: BindingStatus,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct XdeTolDatumRef {
    pub datum_label_entry: String,
    pub datum_name: String,
    pub position: i32,
    pub modifiers: Vec<String>,
    pub modifier_with_value: u32,
    pub modifier_value: f64,
    pub is_datum_target: bool,
    pub xcaf_ref_face_ids: Vec<u32>,
    pub resolved_face_ids: Vec<u32>,
    pub resolved_occurrence_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_datum_entity_id: Option<u32>,
    pub resolution_path: String,
    pub has_graphical_presentation: bool,
    pub binding_status: BindingStatus,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct XdeGeomTolerance {
    pub label_entry: String,
    pub tol_type: String,
    pub value_type: String,
    pub value: f64,
    pub mat_req_modifier: String,
    pub zone_modifier: String,
    pub zone_modifier_value: f64,
    pub modifiers: Vec<String>,
    pub semantic_name: String,
    pub ref_face_ids: Vec<u32>,
    pub has_ref_shape_label: bool,
    pub datum_refs: Vec<XdeTolDatumRef>,
    pub has_graphical_presentation: bool,
    pub binding_status: BindingStatus,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct XdeDatumLabel {
    pub label_entry: String,
    pub name: String,
    pub semantic_name: String,
    pub position: i32,
    pub modifiers: Vec<String>,
    pub is_datum_target: bool,
    pub reached_from_tolerance: bool,
    pub reached_from_shape: bool,
    pub xcaf_ref_face_ids: Vec<u32>,
    pub resolved_face_ids: Vec<u32>,
    pub resolved_occurrence_ids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_datum_entity_id: Option<u32>,
    pub resolution_path: String,
    pub has_graphical_presentation: bool,
    pub binding_status: BindingStatus,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PmiCounts {
    pub dimensions: u32,
    pub geometric_tolerances: u32,
    pub datum_labels: u32,
    pub datums_reached_from_tolerances: u32,
    pub datums_reached_from_shapes: u32,
    pub unique_step_datums: usize,
    pub datum_systems: usize,
    pub semantically_resolved_datums: usize,
    pub graphical_only_datums: usize,
    pub unresolved_datums: usize,
    pub semantically_resolved_datum_labels: usize,
    pub graphical_only_datum_labels: usize,
    pub unresolved_datum_labels: usize,
    pub semantically_resolved_tolerances: usize,
    pub semantically_resolved_dimensions: usize,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct XdePmi {
    pub counts: PmiCounts,
    pub datum_definitions: Vec<StepDatumDef>,
    pub datum_systems: Vec<StepDatumSystem>,
    pub dimensions: Vec<XdeDimension>,
    pub geometric_tolerances: Vec<XdeGeomTolerance>,
    pub datum_labels: Vec<XdeDatumLabel>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BoreClassification {
    FullBore,
    InterruptedBore,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BoreEndCondition {
    Through,
    Blind,
    Stepped,
    Unknown,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RejectedCylinderReason {
    ExternalBossOrRound,
    FilletOrBlend,
    OpenArcOrSlotEnd,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BoreFeature {
    pub id: u32,
    pub occurrence_id: u32,
    pub classification: BoreClassification,
    pub end_condition: BoreEndCondition,
    pub radius_mm: f64,
    pub diameter_mm: f64,
    pub depth_mm: f64,
    pub axis_origin_mm: [f64; 3],
    pub axis_direction: [f64; 3],
    pub z_span_mm: [f64; 2],
    pub angular_coverage_rad: f64,
    pub face_ids: Vec<u32>,
    pub is_split: bool,
    pub entry_faces: Vec<u32>,
    pub bottom_faces: Vec<u32>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RejectedCylinderHypothesis {
    pub occurrence_id: u32,
    pub face_ids: Vec<u32>,
    pub radius_mm: f64,
    pub angular_coverage_rad: f64,
    pub material_side: MaterialSide,
    pub reason: RejectedCylinderReason,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CoaxialBoreGroup {
    pub occurrence_id: u32,
    pub axis_origin_mm: [f64; 3],
    pub axis_direction: [f64; 3],
    pub bore_ids: Vec<u32>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BoreAnalysis {
    pub recognized: Vec<BoreFeature>,
    pub rejected: Vec<RejectedCylinderHypothesis>,
    pub coaxial_groups: Vec<CoaxialBoreGroup>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisV2 {
    pub schema_version: u32,
    pub kind: String,
    pub step_sha256: String,
    pub source_unit: String,
    pub units: String,
    pub occt_version: String,
    pub bridge_fp_flags: String,
    pub occt_fp_flags: String,
    pub summary: SummaryV2,
    pub prototypes: Vec<PrototypeV2>,
    pub assembly_nodes: Vec<AssemblyNodeV2>,
    pub occurrences: Vec<OccurrenceV2>,
    pub aag: AttributedAdjacencyGraph,
    pub bores: BoreAnalysis,
    pub pmi: XdePmi,
    pub requires_review: bool,
}

impl AnalysisV2 {
    /// Separate this `analyze.v2` report into its canonical geometry result + telemetry sidecar.
    #[allow(dead_code)]
    pub fn separate_telemetry(
        &self,
        elapsed_ms: Option<u64>,
        pins: Option<Value>,
    ) -> Result<SeparatedResult> {
        let raw = serde_json::to_value(self).map_err(|_| "invalid_output")?;
        separate_result_and_telemetry(&raw, elapsed_ms, pins)
    }
}

// ===========================================================================
// First Moments: Density-Aware Mass & Center of Mass (FILES)
// ===========================================================================

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
pub enum DensitySpec {
    Uniform {
        density_g_per_mm3: f64,
        source: String,
    },
    PerOccurrence {
        densities_g_per_mm3: BTreeMap<u32, f64>,
        source: String,
    },
}

impl DensitySpec {
    /// Convert a material density in g/cm^3 (e.g. 2.70 for 6061-T6 aluminum) into g/mm^3.
    #[allow(dead_code)]
    pub fn g_per_cm3_to_g_per_mm3(g_per_cm3: f64) -> f64 {
        g_per_cm3 * 1e-3
    }
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OccurrenceMass {
    pub occurrence_id: u32,
    pub volume_mm3: f64,
    pub density_g_per_mm3: f64,
    pub mass_g: f64,
    pub center_of_mass_mm: [f64; 3],
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MassProperties {
    pub schema_version: u32,
    pub kind: String,
    pub units_mass: String,
    pub units_length: String,
    pub density_source: String,
    pub weighting_mode: String,
    pub coincident_policy: String,
    pub total_volume_mm3: f64,
    pub total_mass_g: f64,
    pub geometric_centroid_mm: [f64; 3],
    pub center_of_mass_mm: [f64; 3],
    pub occurrences: Vec<OccurrenceMass>,
}

/// Compute density-weighted mass and center of mass from located OCCT first moments.
/// Rejects missing/nonpositive density, open shells, invalid B-Reps, or unmatched occurrences.
#[allow(dead_code)]
pub fn compute_mass_properties(analysis: &AnalysisV2, spec: &DensitySpec) -> Result<MassProperties> {
    if analysis.occurrences.is_empty()
        || !analysis.summary.all_solids_valid
        || analysis.summary.open_shell_count > 0
        || analysis.summary.standalone_open_shells > 0
    {
        return Err("invalid_geometry");
    }

    let (source, weighting_mode) = match spec {
        DensitySpec::Uniform { source, .. } => (source.as_str(), "uniform"),
        DensitySpec::PerOccurrence { source, densities_g_per_mm3 } => {
            if densities_g_per_mm3.len() != analysis.occurrences.len() {
                return Err("bad_density");
            }
            (source.as_str(), "per_occurrence")
        }
    };
    if source.trim().is_empty() {
        return Err("bad_density");
    }

    let mut total_vol = 0.0;
    let mut total_mass = 0.0;
    let mut geom_moment = [0.0; 3];
    let mut mass_moment = [0.0; 3];
    let mut occ_masses = Vec::with_capacity(analysis.occurrences.len());

    for occ in &analysis.occurrences {
        if !occ.brep_valid || occ.open_shells > 0 || !occ.volume_mm3.is_finite() || occ.volume_mm3 <= 0.0
        {
            return Err("invalid_geometry");
        }
        let rho = match spec {
            DensitySpec::Uniform { density_g_per_mm3, .. } => *density_g_per_mm3,
            DensitySpec::PerOccurrence { densities_g_per_mm3, .. } => {
                *densities_g_per_mm3.get(&occ.occurrence_id).ok_or("bad_density")?
            }
        };
        if !rho.is_finite() || rho <= 0.0 {
            return Err("bad_density");
        }
        let mass = rho * occ.volume_mm3;
        if !mass.is_finite() || mass <= 0.0 {
            return Err("bad_density");
        }
        total_vol += occ.volume_mm3;
        total_mass += mass;
        for i in 0..3 {
            geom_moment[i] += occ.volume_mm3 * occ.center_of_mass_mm[i];
            mass_moment[i] += mass * occ.center_of_mass_mm[i];
        }
        occ_masses.push(OccurrenceMass {
            occurrence_id: occ.occurrence_id,
            volume_mm3: canonical_f64(occ.volume_mm3)?,
            density_g_per_mm3: canonical_f64(rho)?,
            mass_g: canonical_f64(mass)?,
            center_of_mass_mm: occ.center_of_mass_mm,
        });
    }

    if !(total_vol > 0.0 && total_mass > 0.0) {
        return Err("invalid_geometry");
    }
    let geometric_centroid_mm = [
        canonical_f64(geom_moment[0] / total_vol)?,
        canonical_f64(geom_moment[1] / total_vol)?,
        canonical_f64(geom_moment[2] / total_vol)?,
    ];
    let center_of_mass_mm = [
        canonical_f64(mass_moment[0] / total_mass)?,
        canonical_f64(mass_moment[1] / total_mass)?,
        canonical_f64(mass_moment[2] / total_mass)?,
    ];

    Ok(MassProperties {
        schema_version: 1,
        kind: "mass-properties.v1".to_owned(),
        units_mass: "g".to_owned(),
        units_length: "mm".to_owned(),
        density_source: source.to_owned(),
        weighting_mode: weighting_mode.to_owned(),
        coincident_policy: "occurrence_sum".to_owned(),
        total_volume_mm3: canonical_f64(total_vol)?,
        total_mass_g: canonical_f64(total_mass)?,
        geometric_centroid_mm,
        center_of_mass_mm,
        occurrences: occ_masses,
    })
}

// ===========================================================================
// Deterministic Coaxial Split-Bore Clustering over the AAG
// ===========================================================================

#[allow(dead_code)]
fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[allow(dead_code)]
fn sub3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[allow(dead_code)]
fn add3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

#[allow(dead_code)]
fn scale3(a: [f64; 3], s: f64) -> [f64; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}

#[allow(dead_code)]
fn cross3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
}

#[allow(dead_code)]
fn norm3(a: [f64; 3]) -> f64 {
    dot3(a, a).sqrt()
}

#[allow(dead_code)]
fn canonical_axis(origin: [f64; 3], dir: [f64; 3]) -> ([f64; 3], [f64; 3]) {
    let m = norm3(dir);
    let mut d = if m > 1e-12 { scale3(dir, 1.0 / m) } else { [0.0, 0.0, 1.0] };
    // Canonical direction sign: first non-zero component above 1e-7 is positive.
    for c in d {
        if c.abs() > 1e-7 {
            if c < 0.0 {
                d = scale3(d, -1.0);
            }
            break;
        }
    }
    for c in &mut d {
        if *c == 0.0 {
            *c = 0.0;
        }
    }
    let proj = dot3(origin, d);
    let mut o_perp = sub3(origin, scale3(d, proj));
    for c in &mut o_perp {
        if *c == 0.0 {
            *c = 0.0;
        }
    }
    (o_perp, d)
}

#[allow(dead_code)]
fn axis_basis(d: [f64; 3]) -> ([f64; 3], [f64; 3]) {
    let ref_v = if d[0].abs() < 0.9 { [1.0, 0.0, 0.0] } else { [0.0, 1.0, 0.0] };
    let proj = sub3(ref_v, scale3(d, dot3(ref_v, d)));
    let u0 = scale3(proj, 1.0 / norm3(proj).max(1e-12));
    let v0 = cross3(d, u0);
    (u0, v0)
}

#[allow(dead_code)]
fn wrap_2pi(mut angle: f64) -> f64 {
    let tau = std::f64::consts::TAU;
    angle %= tau;
    if angle < 0.0 {
        angle += tau;
    }
    angle
}

#[allow(dead_code)]
fn ccw_delta(from: f64, to: f64) -> f64 {
    wrap_2pi(to - from)
}

#[allow(dead_code)]
fn push_ccw_arc(intervals: &mut Vec<(f64, f64)>, start: f64, end: f64) {
    let tau = std::f64::consts::TAU;
    let s = wrap_2pi(start);
    let e = wrap_2pi(end);
    if (e - s).abs() < 1e-9 {
        return;
    }
    if s < e {
        intervals.push((s, e));
    } else {
        intervals.push((s, tau));
        intervals.push((0.0, e));
    }
}

#[allow(dead_code)]
fn merged_angular_coverage(intervals: &mut [(f64, f64)]) -> f64 {
    if intervals.is_empty() {
        return 0.0;
    }
    intervals.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut total = 0.0;
    let (mut cur_s, mut cur_e) = intervals[0];
    for &(s, e) in &intervals[1..] {
        if s <= cur_e + 1e-4 {
            cur_e = cur_e.max(e);
        } else {
            total += cur_e - cur_s;
            cur_s = s;
            cur_e = e;
        }
    }
    total += cur_e - cur_s;
    total.min(std::f64::consts::TAU)
}

#[allow(dead_code)]
struct CylPatch {
    face_id: u32,
    occurrence_id: u32,
    material_side: MaterialSide,
    axis_origin: [f64; 3],
    axis_dir: [f64; 3],
    radius_mm: f64,
    z_min: f64,
    z_max: f64,
    u_span_rad: f64,
    sample_u_start: [f64; 3],
    sample_u_mid: [f64; 3],
    sample_u_end: [f64; 3],
}

#[allow(dead_code)]
fn dsu_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

#[allow(dead_code)]
fn dsu_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = dsu_find(parent, a);
    let rb = dsu_find(parent, b);
    if ra != rb {
        if ra < rb {
            parent[rb] = ra;
        } else {
            parent[ra] = rb;
        }
    }
}

#[allow(dead_code)]
fn coaxial_same_line(a_orig: [f64; 3], a_dir: [f64; 3], b_orig: [f64; 3], b_dir: [f64; 3]) -> bool {
    const COS_AXIS_TOL: f64 = 0.9999619230641713; // cos(0.5 deg)
    const DIST_TOL_MM: f64 = 1e-3;
    dot3(a_dir, b_dir).abs() >= COS_AXIS_TOL && norm3(sub3(a_orig, b_orig)) <= DIST_TOL_MM
}

#[allow(dead_code)]
fn compute_cluster_angular_coverage(patches: &[&CylPatch], axis_orig: [f64; 3], axis_dir: [f64; 3]) -> f64 {
    let tau = std::f64::consts::TAU;
    let (u0, v0) = axis_basis(axis_dir);
    let angle_of = |pt: [f64; 3]| -> f64 {
        let rel = sub3(pt, axis_orig);
        let radial = sub3(rel, scale3(axis_dir, dot3(rel, axis_dir)));
        wrap_2pi(dot3(radial, v0).atan2(dot3(radial, u0)))
    };

    let mut intervals = Vec::new();
    for p in patches {
        if p.u_span_rad >= tau - 1e-3 {
            return tau;
        }
        let a0 = angle_of(p.sample_u_start);
        let am = angle_of(p.sample_u_mid);
        let a1 = angle_of(p.sample_u_end);
        // Determine whether the face arc traverses CCW from a0->a1 or a1->a0 via am.
        let ccw_01 = ccw_delta(a0, a1);
        let ccw_0m = ccw_delta(a0, am);
        let cw_10 = ccw_delta(a1, a0);
        let cw_1m = ccw_delta(a1, am);
        if ccw_0m <= ccw_01 + 1e-3 && (ccw_01 - p.u_span_rad).abs() <= (cw_10 - p.u_span_rad).abs() + 1e-2 {
            push_ccw_arc(&mut intervals, a0, a1);
        } else if cw_1m <= cw_10 + 1e-3 {
            push_ccw_arc(&mut intervals, a1, a0);
        } else {
            // Fallback centered around am using exact trimmed u_span.
            let half = 0.5 * p.u_span_rad;
            push_ccw_arc(&mut intervals, am - half, am + half);
        }
    }
    merged_angular_coverage(&mut intervals)
}

#[allow(dead_code)]
fn cluster_bores(faces: &[AagFace], edges: &[AagEdge]) -> BoreAnalysis {
    const RADIUS_TOL_MM: f64 = 1e-3;
    const AXIAL_TOUCH_TOL_MM: f64 = 1e-3;

    // Build quick lookup from face_id -> touching edge IDs & inner-loop edge sets.
    let mut face_edges: Vec<Vec<u32>> = vec![Vec::new(); faces.len()];
    for e in edges {
        for &fid in &e.faces {
            if let Some(slot) = face_edges.get_mut(fid as usize) {
                slot.push(e.id);
            }
        }
    }
    let mut inner_loop_edges: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); faces.len()];
    for f in faces {
        for lp in &f.loops {
            if !lp.is_outer {
                inner_loop_edges[f.id as usize].extend(lp.edge_ids.iter().copied());
            }
        }
    }

    let mut internal_patches = Vec::new();
    let mut external_patches = Vec::new();
    for f in faces {
        let Some(cyl) = &f.cylinder else { continue };
        let (o_perp, d_hat) = canonical_axis(cyl.axis_origin_mm, cyl.axis_direction);
        let p_vmin = add3(cyl.axis_origin_mm, scale3(cyl.axis_direction, f.v_span[0]));
        let p_vmax = add3(cyl.axis_origin_mm, scale3(cyl.axis_direction, f.v_span[1]));
        let za = dot3(p_vmin, d_hat);
        let zb = dot3(p_vmax, d_hat);
        let patch = CylPatch {
            face_id: f.id,
            occurrence_id: f.occurrence_id,
            material_side: f.material_side,
            axis_origin: o_perp,
            axis_dir: d_hat,
            radius_mm: cyl.radius_mm,
            z_min: za.min(zb),
            z_max: za.max(zb),
            u_span_rad: (f.u_span[1] - f.u_span[0]).abs(),
            sample_u_start: cyl.sample_u_start_mm,
            sample_u_mid: cyl.sample_u_mid_mm,
            sample_u_end: cyl.sample_u_end_mm,
        };
        match f.material_side {
            MaterialSide::Internal => internal_patches.push(patch),
            MaterialSide::External => external_patches.push(patch),
            _ => {}
        }
    }

    let group_patches = |patches: &[CylPatch]| -> Vec<Vec<usize>> {
        let n = patches.len();
        let mut parent: Vec<usize> = (0..n).collect();
        for i in 0..n {
            for j in (i + 1)..n {
                let (a, b) = (&patches[i], &patches[j]);
                if a.occurrence_id != b.occurrence_id
                    || (a.radius_mm - b.radius_mm).abs() > RADIUS_TOL_MM
                    || !coaxial_same_line(a.axis_origin, a.axis_dir, b.axis_origin, b.axis_dir)
                {
                    continue;
                }
                let share_edge = faces[a.face_id as usize].neighbors.binary_search(&b.face_id).is_ok();
                let axial_overlap =
                    a.z_min <= b.z_max + AXIAL_TOUCH_TOL_MM && b.z_min <= a.z_max + AXIAL_TOUCH_TOL_MM;
                if share_edge || axial_overlap {
                    dsu_union(&mut parent, i, j);
                }
            }
        }
        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in 0..n {
            let root = dsu_find(&mut parent, i);
            groups.entry(root).or_default().push(i);
        }
        groups.into_values().collect()
    };

    let mut recognized = Vec::new();
    let mut rejected = Vec::new();

    // 1. All external cylinder clusters are strictly rejected as bosses/rounds (never bores).
    for group in group_patches(&external_patches) {
        let refs: Vec<&CylPatch> = group.iter().map(|&idx| &external_patches[idx]).collect();
        let first = refs[0];
        let cov = compute_cluster_angular_coverage(&refs, first.axis_origin, first.axis_dir);
        let mut fids: Vec<u32> = refs.iter().map(|p| p.face_id).collect();
        fids.sort_unstable();
        rejected.push(RejectedCylinderHypothesis {
            occurrence_id: first.occurrence_id,
            face_ids: fids,
            radius_mm: first.radius_mm,
            angular_coverage_rad: cov,
            material_side: MaterialSide::External,
            reason: RejectedCylinderReason::ExternalBossOrRound,
        });
    }

    // 2. Evaluate every coaxial internal cylinder cluster.
    let internal_groups = group_patches(&internal_patches);
    for group in internal_groups {
        let refs: Vec<&CylPatch> = group.iter().map(|&idx| &internal_patches[idx]).collect();
        let first = refs[0];
        let occ_id = first.occurrence_id;
        let axis_dir = first.axis_dir;
        let mut avg_orig = [0.0; 3];
        let mut avg_radius = 0.0;
        let mut z_min = f64::INFINITY;
        let mut z_max = f64::NEG_INFINITY;
        let mut face_set = BTreeSet::new();
        for p in &refs {
            avg_orig = add3(avg_orig, p.axis_origin);
            avg_radius += p.radius_mm;
            z_min = z_min.min(p.z_min);
            z_max = z_max.max(p.z_max);
            face_set.insert(p.face_id);
        }
        let inv_n = 1.0 / (refs.len() as f64);
        let axis_orig = scale3(avg_orig, inv_n);
        let radius_mm = avg_radius * inv_n;
        let depth_mm = (z_max - z_min).max(0.0);
        let cov = compute_cluster_angular_coverage(&refs, axis_orig, axis_dir);

        // Inspect boundary edges leaving the cluster.
        let mut smooth_longitudinal_edges = 0usize;
        let mut sharp_longitudinal_edges = 0usize;
        let mut min_end_open = false;
        let mut min_end_closed = false;
        let mut min_end_stepped = false;
        let mut max_end_open = false;
        let mut max_end_closed = false;
        let mut max_end_stepped = false;
        let mut entry_faces = BTreeSet::new();
        let mut bottom_faces = BTreeSet::new();
        let mut visited_edges = BTreeSet::new();

        let end_tol = (0.05 * depth_mm).max(0.05);

        for &fid in &face_set {
            for &eid in &face_edges[fid as usize] {
                if !visited_edges.insert(eid) {
                    continue;
                }
                let e = &edges[eid as usize];
                if e.faces.len() != 2 {
                    continue;
                }
                let other_fid = if e.faces[0] == fid { e.faces[1] } else { e.faces[0] };
                if face_set.contains(&other_fid) {
                    continue; // interior split seam between coaxial patches of this bore
                }
                let other = &faces[other_fid as usize];
                let chord = sub3(e.end_mm, e.start_mm);
                let chord_len = norm3(chord);
                let is_longitudinal = e.curve == "Line"
                    && chord_len > 1e-6
                    && (dot3(chord, axis_dir).abs() / chord_len) > 0.85;

                if is_longitudinal {
                    if e.sense == EdgeSense::Smooth || e.dihedral_angle_rad.abs() <= 0.25 {
                        smooth_longitudinal_edges += 1;
                    } else {
                        sharp_longitudinal_edges += 1;
                    }
                    continue;
                }

                // End-cap / transition edge: assign to z_min or z_max end.
                let ze = dot3(e.mid_mm, axis_dir);
                let at_min = (ze - z_min).abs() <= end_tol && (ze - z_min).abs() <= (ze - z_max).abs();
                let at_max = (ze - z_max).abs() <= end_tol && (ze - z_max).abs() < (ze - z_min).abs();
                if !at_min && !at_max {
                    continue;
                }

                let is_stepped_neighbor = if let Some(ocyl) = &other.cylinder {
                    let (oo, od) = canonical_axis(ocyl.axis_origin_mm, ocyl.axis_direction);
                    other.material_side == MaterialSide::Internal
                        && coaxial_same_line(axis_orig, axis_dir, oo, od)
                        && (ocyl.radius_mm - radius_mm).abs() > RADIUS_TOL_MM
                } else if let Some(opln) = &other.plane {
                    // Planar annular shoulder connecting to another coaxial internal cylinder of different radius.
                    dot3(opln.normal, axis_dir).abs() > 0.9
                        && other.neighbors.iter().any(|&nfid| {
                            let nf = &faces[nfid as usize];
                            if face_set.contains(&nfid) || nf.material_side != MaterialSide::Internal {
                                return false;
                            }
                            if let Some(ncyl) = &nf.cylinder {
                                let (no, nd) = canonical_axis(ncyl.axis_origin_mm, ncyl.axis_direction);
                                coaxial_same_line(axis_orig, axis_dir, no, nd)
                                    && (ncyl.radius_mm - radius_mm).abs() > RADIUS_TOL_MM
                            } else {
                                false
                            }
                        })
                } else {
                    false
                };

                let is_inner_wire_entry = inner_loop_edges[other_fid as usize].contains(&eid);
                let is_blocking_bottom = !is_stepped_neighbor
                    && e.sense == EdgeSense::Concave
                    && (other.plane.as_ref().is_some_and(|p| dot3(p.normal, axis_dir).abs() > 0.9)
                        || other.cone.is_some()
                        || other.sphere.is_some());
                let is_open_entry = !is_stepped_neighbor
                    && !is_blocking_bottom
                    && (e.sense == EdgeSense::Convex || is_inner_wire_entry || other.cone.is_some());

                if at_min {
                    if is_stepped_neighbor {
                        min_end_stepped = true;
                    } else if is_blocking_bottom {
                        min_end_closed = true;
                        bottom_faces.insert(other_fid);
                    } else if is_open_entry {
                        min_end_open = true;
                        entry_faces.insert(other_fid);
                    }
                } else {
                    if is_stepped_neighbor {
                        max_end_stepped = true;
                    } else if is_blocking_bottom {
                        max_end_closed = true;
                        bottom_faces.insert(other_fid);
                    } else if is_open_entry {
                        max_end_open = true;
                        entry_faces.insert(other_fid);
                    }
                }
            }
        }

        let face_ids: Vec<u32> = face_set.into_iter().collect();
        let tau = std::f64::consts::TAU;
        let pi = std::f64::consts::PI;

        let classification = if cov >= tau - 0.05 {
            Some(BoreClassification::FullBore)
        } else if cov > 1.15 * pi && (sharp_longitudinal_edges > 0 || cov >= 1.5 * pi) {
            Some(BoreClassification::InterruptedBore)
        } else {
            None
        };

        if let Some(class) = classification {
            let end_condition = if min_end_stepped || max_end_stepped {
                BoreEndCondition::Stepped
            } else if min_end_open && max_end_open {
                BoreEndCondition::Through
            } else if (min_end_open && max_end_closed) || (max_end_open && min_end_closed) {
                BoreEndCondition::Blind
            } else {
                BoreEndCondition::Unknown
            };
            recognized.push(BoreFeature {
                id: 0,
                occurrence_id: occ_id,
                classification: class,
                end_condition,
                radius_mm,
                diameter_mm: 2.0 * radius_mm,
                depth_mm,
                axis_origin_mm: axis_orig,
                axis_direction: axis_dir,
                z_span_mm: [z_min, z_max],
                angular_coverage_rad: cov,
                is_split: face_ids.len() > 1,
                face_ids,
                entry_faces: entry_faces.into_iter().collect(),
                bottom_faces: bottom_faces.into_iter().collect(),
            });
        } else {
            let reason = if smooth_longitudinal_edges > 0 || cov <= 0.55 * pi {
                RejectedCylinderReason::FilletOrBlend
            } else {
                RejectedCylinderReason::OpenArcOrSlotEnd
            };
            rejected.push(RejectedCylinderHypothesis {
                occurrence_id: occ_id,
                face_ids,
                radius_mm,
                angular_coverage_rad: cov,
                material_side: MaterialSide::Internal,
                reason,
            });
        }
    }

    // Deterministic canonical ordering (independent of OCCT pointer / face traversal order).
    let q = |x: f64| -> i64 { (x * 1e4).round() as i64 };
    recognized.sort_by(|a, b| {
        (
            a.occurrence_id,
            q(a.axis_direction[0]),
            q(a.axis_direction[1]),
            q(a.axis_direction[2]),
            q(a.axis_origin_mm[0]),
            q(a.axis_origin_mm[1]),
            q(a.axis_origin_mm[2]),
            q(a.radius_mm),
            q(a.z_span_mm[0]),
            &a.face_ids,
        )
            .cmp(&(
                b.occurrence_id,
                q(b.axis_direction[0]),
                q(b.axis_direction[1]),
                q(b.axis_direction[2]),
                q(b.axis_origin_mm[0]),
                q(b.axis_origin_mm[1]),
                q(b.axis_origin_mm[2]),
                q(b.radius_mm),
                q(b.z_span_mm[0]),
                &b.face_ids,
            ))
    });
    for (idx, bore) in recognized.iter_mut().enumerate() {
        bore.id = idx as u32;
    }

    rejected.sort_by(|a, b| {
        (a.occurrence_id, q(a.radius_mm), &a.face_ids).cmp(&(b.occurrence_id, q(b.radius_mm), &b.face_ids))
    });

    // Link coaxial multi-bore groups (stepped / counterbored / aligned clevis bores).
    let mut b_parent: Vec<usize> = (0..recognized.len()).collect();
    for i in 0..recognized.len() {
        for j in (i + 1)..recognized.len() {
            let (a, b) = (&recognized[i], &recognized[j]);
            if a.occurrence_id == b.occurrence_id
                && coaxial_same_line(a.axis_origin_mm, a.axis_direction, b.axis_origin_mm, b.axis_direction)
            {
                dsu_union(&mut b_parent, i, j);
            }
        }
    }
    let mut coaxial_map: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    for i in 0..recognized.len() {
        coaxial_map.entry(dsu_find(&mut b_parent, i)).or_default().push(recognized[i].id);
    }
    let mut coaxial_groups = Vec::new();
    for ids in coaxial_map.into_values() {
        if ids.len() >= 2 {
            let first = &recognized[ids[0] as usize];
            coaxial_groups.push(CoaxialBoreGroup {
                occurrence_id: first.occurrence_id,
                axis_origin_mm: first.axis_origin_mm,
                axis_direction: first.axis_direction,
                bore_ids: ids,
            });
        }
    }

    BoreAnalysis { recognized, rejected, coaxial_groups }
}

// ===========================================================================
// Bounded Decoder & Public Entry Points for `analyze.v2`
// ===========================================================================

#[allow(dead_code)]
fn decode_binding_status(code: u8) -> Result<BindingStatus> {
    match code {
        0 => Ok(BindingStatus::Semantic),
        1 => Ok(BindingStatus::GraphicalOnly),
        2 => Ok(BindingStatus::Unresolved),
        _ => Err("invalid_output"),
    }
}

#[allow(dead_code)]
fn lookup_label(table: &[&str], idx: u32) -> String {
    table.get(idx as usize).copied().unwrap_or("Unknown").to_owned()
}

#[allow(dead_code)]
fn decode_v2_stream(path: &Path, step_sha256: String) -> Result<AnalysisV2> {
    const MAX_PROTOTYPES: usize = 10_000;
    const MAX_NODES: usize = 20_000;
    const MAX_OCCURRENCES: usize = 10_000;
    const MAX_FACES: usize = 250_000;
    const MAX_EDGES: usize = 500_000;
    const MAX_PMI_ITEMS: usize = 50_000;
    const MAX_LIST: usize = 100_000;

    let mut g = Geometry(BufReader::new(File::open(path).map_err(|_| "invalid_output")?));
    if &g.bytes::<4>()? != b"HGM2" || g.word()? != 2 {
        return Err("invalid_output");
    }
    let source_unit = match g.word()? {
        1 => "millimetre",
        2 => "metre",
        3 => "inch",
        _ => return Err("invalid_output"),
    }
    .to_owned();
    let total_volume_mm3 = g.canonical_number()?;
    let total_area_mm2 = g.canonical_number()?;
    let centroid_mm = g.vec3()?;
    let bounds_mm = g.bounds6()?;
    let standalone_open_shells = g.word()?;

    // Prototypes
    let proto_n = g.word()? as usize;
    if proto_n > MAX_PROTOTYPES {
        return Err("invalid_output");
    }
    let mut prototypes = Vec::with_capacity(proto_n);
    for _ in 0..proto_n {
        prototypes.push(PrototypeV2 {
            prototype_id: g.word()?,
            label_entry: g.string()?,
            name: g.string()?,
            solid_count: g.word()?,
            open_shell_count: g.word()?,
        });
    }

    // Assembly nodes
    let node_n = g.word()? as usize;
    if node_n > MAX_NODES {
        return Err("invalid_output");
    }
    let mut assembly_nodes = Vec::with_capacity(node_n);
    for _ in 0..node_n {
        let node_id = g.word()?;
        let parent_raw = g.i32_word()?;
        let proto_raw = g.i32_word()?;
        let is_assembly = g.byte()? != 0;
        let label_entry = g.string()?;
        let name = g.string()?;
        let local_transform = g.mat16()?;
        let world_transform = g.mat16()?;
        let determinant = g.canonical_number()?;
        let is_mirrored = g.byte()? != 0;
        assembly_nodes.push(AssemblyNodeV2 {
            node_id,
            parent_node_id: (parent_raw >= 0).then_some(parent_raw as u32),
            prototype_id: (proto_raw >= 0).then_some(proto_raw as u32),
            is_assembly,
            label_entry,
            name,
            local_transform,
            world_transform,
            determinant,
            is_mirrored,
        });
    }

    // Solid occurrences
    let occ_n = g.word()? as usize;
    if occ_n == 0 || occ_n > MAX_OCCURRENCES {
        return Err("invalid_output");
    }
    let mut occurrences = Vec::with_capacity(occ_n);
    for _ in 0..occ_n {
        occurrences.push(OccurrenceV2 {
            occurrence_id: g.word()?,
            prototype_id: g.word()?,
            node_id: g.word()?,
            assembly_path: g.string()?,
            prototype_label: g.string()?,
            prototype_name: g.string()?,
            occurrence_name: g.string()?,
            transform: g.mat16()?,
            determinant: g.canonical_number()?,
            scale: g.canonical_number()?,
            is_mirrored: g.byte()? != 0,
            brep_valid: g.byte()? != 0,
            closed_shells: g.word()?,
            open_shells: g.word()?,
            signed_volume_mm3: g.canonical_number()?,
            volume_mm3: g.canonical_number()?,
            area_mm2: g.canonical_number()?,
            center_of_mass_mm: g.vec3()?,
            bounds_mm: g.bounds6()?,
        });
    }

    // AAG faces
    let face_n = g.word()? as usize;
    if face_n > MAX_FACES {
        return Err("invalid_output");
    }
    let mut faces = Vec::with_capacity(face_n);
    for expected_id in 0..face_n {
        let id = g.word()?;
        if id as usize != expected_id {
            return Err("invalid_output");
        }
        let occurrence_id = g.word()?;
        if occurrence_id as usize >= occ_n {
            return Err("invalid_output");
        }
        let surface = KINDS.get(g.word()? as usize).copied().ok_or("invalid_output")?.to_owned();
        let orientation = match g.byte()? {
            0 => FaceOrientation::Forward,
            1 => FaceOrientation::Reversed,
            _ => return Err("invalid_output"),
        };
        let material_side = match g.byte()? {
            0 => MaterialSide::Planar,
            1 => MaterialSide::Internal,
            2 => MaterialSide::External,
            3 => MaterialSide::Unknown,
            _ => return Err("invalid_output"),
        };
        let area_mm2 = g.canonical_number()?;
        let centroid_mm = g.vec3()?;
        let f_bounds = g.bounds6()?;
        let u_span = [g.canonical_number()?, g.canonical_number()?];
        let v_span = [g.canonical_number()?, g.canonical_number()?];
        let geom_tag = g.byte()?;
        let (mut plane, mut cylinder, mut cone, mut sphere, mut torus) = (None, None, None, None, None);
        match geom_tag {
            0 => {}
            1 => {
                plane = Some(PlaneGeom { origin_mm: g.vec3()?, normal: g.vec3()? });
            }
            2 => {
                cylinder = Some(CylinderGeom {
                    axis_origin_mm: g.vec3()?,
                    axis_direction: g.vec3()?,
                    radius_mm: g.canonical_number()?,
                    sample_u_start_mm: g.vec3()?,
                    sample_u_mid_mm: g.vec3()?,
                    sample_u_end_mm: g.vec3()?,
                });
            }
            3 => {
                cone = Some(ConeGeom {
                    apex_mm: g.vec3()?,
                    axis_origin_mm: g.vec3()?,
                    axis_direction: g.vec3()?,
                    semi_angle_rad: g.canonical_number()?,
                    ref_radius_mm: g.canonical_number()?,
                });
            }
            4 => {
                sphere = Some(SphereGeom { center_mm: g.vec3()?, radius_mm: g.canonical_number()? });
            }
            5 => {
                torus = Some(TorusGeom {
                    axis_origin_mm: g.vec3()?,
                    axis_direction: g.vec3()?,
                    major_radius_mm: g.canonical_number()?,
                    minor_radius_mm: g.canonical_number()?,
                });
            }
            _ => return Err("invalid_output"),
        }
        let loop_n = g.word()? as usize;
        if loop_n > MAX_LIST {
            return Err("invalid_output");
        }
        let mut loops = Vec::with_capacity(loop_n);
        for _ in 0..loop_n {
            let is_outer = g.byte()? != 0;
            let edge_ids = g.u32_vec(MAX_LIST)?;
            loops.push(WireLoop { is_outer, edge_ids });
        }
        faces.push(AagFace {
            id,
            occurrence_id,
            surface,
            orientation,
            material_side,
            area_mm2,
            centroid_mm,
            bounds_mm: f_bounds,
            u_span,
            v_span,
            plane,
            cylinder,
            cone,
            sphere,
            torus,
            loops,
            neighbors: Vec::new(),
        });
    }

    // AAG edges
    let edge_n = g.word()? as usize;
    if edge_n > MAX_EDGES {
        return Err("invalid_output");
    }
    let mut edges = Vec::with_capacity(edge_n);
    let mut neighbor_sets: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); face_n];
    for expected_id in 0..edge_n {
        let id = g.word()?;
        if id as usize != expected_id {
            return Err("invalid_output");
        }
        let occurrence_id = g.word()?;
        if occurrence_id as usize >= occ_n {
            return Err("invalid_output");
        }
        let curve = CURVE_KINDS.get(g.word()? as usize).copied().ok_or("invalid_output")?.to_owned();
        let length_mm = g.canonical_number()?;
        let start_mm = g.vec3()?;
        let mid_mm = g.vec3()?;
        let end_mm = g.vec3()?;
        let e_faces = g.u32_vec(64)?;
        for &fid in &e_faces {
            if fid as usize >= face_n {
                return Err("invalid_output");
            }
        }
        for &a in &e_faces {
            for &b in &e_faces {
                if a != b {
                    neighbor_sets[a as usize].insert(b);
                }
            }
        }
        let sense = match g.byte()? {
            0 => EdgeSense::Smooth,
            1 => EdgeSense::Convex,
            2 => EdgeSense::Concave,
            3 => EdgeSense::Seam,
            4 => EdgeSense::Boundary,
            5 => EdgeSense::NonManifold,
            6 => EdgeSense::Unknown,
            _ => return Err("invalid_output"),
        };
        let dihedral_angle_rad = g.canonical_number()?;
        let circle = if g.byte()? != 0 {
            Some(CircleGeom {
                radius_mm: g.canonical_number()?,
                center_mm: g.vec3()?,
                normal: g.vec3()?,
            })
        } else {
            None
        };
        edges.push(AagEdge {
            id,
            occurrence_id,
            curve,
            length_mm,
            start_mm,
            mid_mm,
            end_mm,
            faces: e_faces,
            sense,
            dihedral_angle_rad,
            circle,
        });
    }
    for (face, nset) in faces.iter_mut().zip(neighbor_sets) {
        face.neighbors = nset.into_iter().collect();
    }

    // XDE PMI section
    let xcaf_dim_count = g.word()?;
    let xcaf_tol_count = g.word()?;
    let xcaf_datum_label_count = g.word()?;
    let xcaf_datums_from_tolerances = g.word()?;
    let xcaf_datums_from_shapes = g.word()?;

    let sdat_n = g.word()? as usize;
    if sdat_n > MAX_PMI_ITEMS {
        return Err("invalid_output");
    }
    let mut datum_definitions = Vec::with_capacity(sdat_n);
    for _ in 0..sdat_n {
        datum_definitions.push(StepDatumDef {
            step_entity_id: g.word()?,
            identification: g.string()?,
            name: g.string()?,
            description: g.string()?,
            datum_feature_entity_ids: g.u32_vec(MAX_LIST)?,
            usage_entity_ids: g.u32_vec(MAX_LIST)?,
            item_entity_ids: g.u32_vec(MAX_LIST)?,
            resolution_path: g.string()?,
            resolved_face_ids: g.u32_vec(MAX_LIST)?,
            resolved_occurrence_ids: g.u32_vec(MAX_LIST)?,
            has_graphical_presentation: g.byte()? != 0,
            binding_status: decode_binding_status(g.byte()?)?,
        });
    }

    // Index unique STEP datum definitions by datum identifier (only unambiguous 1-to-1 letters).
    let mut datum_by_id: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, d) in datum_definitions.iter().enumerate() {
        if !d.identification.is_empty() {
            datum_by_id.entry(d.identification.as_str()).or_default().push(idx);
        }
    }

    let dsys_n = g.word()? as usize;
    if dsys_n > MAX_PMI_ITEMS {
        return Err("invalid_output");
    }
    let mut datum_systems = Vec::with_capacity(dsys_n);
    for _ in 0..dsys_n {
        let step_entity_id = g.word()?;
        let name = g.string()?;
        let comp_n = g.word()? as usize;
        if comp_n > MAX_LIST {
            return Err("invalid_output");
        }
        let mut compartments = Vec::with_capacity(comp_n);
        for _ in 0..comp_n {
            let position = g.word()?;
            let compartment_entity_id = g.word()?;
            let datum_entity_id = g.word()?;
            let datum_id = g.string()?;
            let raw_mods = g.u32_vec(64)?;
            let modifiers = raw_mods.into_iter().map(|m| lookup_label(&DATUM_SINGLE_MODIFS, m)).collect();
            compartments.push(StepDatumCompartment {
                position,
                compartment_entity_id,
                datum_entity_id,
                datum_id,
                modifiers,
            });
        }
        datum_systems.push(StepDatumSystem { step_entity_id, name, compartments });
    }

    let dim_n = g.word()? as usize;
    if dim_n > MAX_PMI_ITEMS {
        return Err("invalid_output");
    }
    let mut dimensions = Vec::with_capacity(dim_n);
    for _ in 0..dim_n {
        let label_entry = g.string()?;
        let dim_type = lookup_label(&DIM_TYPES, g.word()?);
        let semantic_name = g.string()?;
        let value = g.canonical_number()?;
        let has_range = g.byte()? != 0;
        let lower_bound = g.canonical_number()?;
        let upper_bound = g.canonical_number()?;
        let has_plus_minus = g.byte()? != 0;
        let lower_tol = g.canonical_number()?;
        let upper_tol = g.canonical_number()?;
        let qualifier = lookup_label(&DIM_QUALIFIERS, g.word()?);
        let modifiers = g.u32_vec(64)?.into_iter().map(|m| lookup_label(&DIM_MODIFS, m)).collect();
        let first_face_ids = g.u32_vec(MAX_LIST)?;
        let second_face_ids = g.u32_vec(MAX_LIST)?;
        let has_ref_shape_label = g.byte()? != 0;
        let has_graphical_presentation = g.byte()? != 0;
        let binding_status = decode_binding_status(g.byte()?)?;
        dimensions.push(XdeDimension {
            label_entry,
            dim_type,
            semantic_name,
            value,
            has_range,
            lower_bound,
            upper_bound,
            has_plus_minus,
            lower_tol,
            upper_tol,
            qualifier,
            modifiers,
            first_face_ids,
            second_face_ids,
            has_ref_shape_label,
            has_graphical_presentation,
            binding_status,
        });
    }

    let resolve_datum_ref = |name: &str,
                             xcaf_faces: &[u32],
                             has_graphical: bool|
     -> (Vec<u32>, Vec<u32>, Option<u32>, String, BindingStatus) {
        if !xcaf_faces.is_empty() {
            let mut occs: Vec<u32> = xcaf_faces
                .iter()
                .filter_map(|&fid| faces.get(fid as usize).map(|f| f.occurrence_id))
                .collect();
            occs.sort_unstable();
            occs.dedup();
            return (xcaf_faces.to_vec(), occs, None, "xcaf_ref_shape".to_owned(), BindingStatus::Semantic);
        }
        if let Some(indices) = datum_by_id.get(name) {
            if indices.len() == 1 {
                let d = &datum_definitions[indices[0]];
                let status = if d.binding_status == BindingStatus::Semantic {
                    BindingStatus::Semantic
                } else if has_graphical || d.has_graphical_presentation {
                    BindingStatus::GraphicalOnly
                } else {
                    BindingStatus::Unresolved
                };
                let path = if status == BindingStatus::GraphicalOnly && d.resolution_path == "unresolved" {
                    "graphical_only".to_owned()
                } else {
                    d.resolution_path.clone()
                };
                return (
                    d.resolved_face_ids.clone(),
                    d.resolved_occurrence_ids.clone(),
                    Some(d.step_entity_id),
                    path,
                    status,
                );
            } else {
                // Multiple datum definitions share the same identifier: refuse ambiguous auto-binding.
                return (Vec::new(), Vec::new(), None, "ambiguous".to_owned(), BindingStatus::Unresolved);
            }
        }
        if has_graphical {
            (Vec::new(), Vec::new(), None, "graphical_only".to_owned(), BindingStatus::GraphicalOnly)
        } else {
            (Vec::new(), Vec::new(), None, "unresolved".to_owned(), BindingStatus::Unresolved)
        }
    };

    let tol_n = g.word()? as usize;
    if tol_n > MAX_PMI_ITEMS {
        return Err("invalid_output");
    }
    let mut geometric_tolerances = Vec::with_capacity(tol_n);
    for _ in 0..tol_n {
        let label_entry = g.string()?;
        let tol_type = lookup_label(&TOL_TYPES, g.word()?);
        let value_type = lookup_label(&TOL_VALUE_TYPES, g.word()?);
        let value = g.canonical_number()?;
        let mat_req_modifier = lookup_label(&MAT_REQ_MODIFS, g.word()?);
        let zone_modifier = lookup_label(&ZONE_MODIFS, g.word()?);
        let zone_modifier_value = g.canonical_number()?;
        let modifiers = g.u32_vec(64)?.into_iter().map(|m| lookup_label(&TOL_MODIFS, m)).collect();
        let semantic_name = g.string()?;
        let ref_face_ids = g.u32_vec(MAX_LIST)?;
        let has_ref_shape_label = g.byte()? != 0;
        let dref_n = g.word()? as usize;
        if dref_n > MAX_LIST {
            return Err("invalid_output");
        }
        let mut datum_refs = Vec::with_capacity(dref_n);
        for _ in 0..dref_n {
            let datum_label_entry = g.string()?;
            let datum_name = g.string()?;
            let position = g.i32_word()?;
            let dmods = g.u32_vec(64)?.into_iter().map(|m| lookup_label(&DATUM_SINGLE_MODIFS, m)).collect();
            let modifier_with_value = g.word()?;
            let modifier_value = g.canonical_number()?;
            let is_datum_target = g.byte()? != 0;
            let xcaf_ref_face_ids = g.u32_vec(MAX_LIST)?;
            let has_graphical = g.byte()? != 0;
            let (resolved_face_ids, resolved_occurrence_ids, step_datum_entity_id, resolution_path, status) =
                resolve_datum_ref(&datum_name, &xcaf_ref_face_ids, has_graphical);
            datum_refs.push(XdeTolDatumRef {
                datum_label_entry,
                datum_name,
                position,
                modifiers: dmods,
                modifier_with_value,
                modifier_value,
                is_datum_target,
                xcaf_ref_face_ids,
                resolved_face_ids,
                resolved_occurrence_ids,
                step_datum_entity_id,
                resolution_path,
                has_graphical_presentation: has_graphical,
                binding_status: status,
            });
        }
        let has_graphical_presentation = g.byte()? != 0;
        let binding_status = decode_binding_status(g.byte()?)?;
        geometric_tolerances.push(XdeGeomTolerance {
            label_entry,
            tol_type,
            value_type,
            value,
            mat_req_modifier,
            zone_modifier,
            zone_modifier_value,
            modifiers,
            semantic_name,
            ref_face_ids,
            has_ref_shape_label,
            datum_refs,
            has_graphical_presentation,
            binding_status,
        });
    }

    let dlab_n = g.word()? as usize;
    if dlab_n > MAX_PMI_ITEMS {
        return Err("invalid_output");
    }
    let mut datum_labels = Vec::with_capacity(dlab_n);
    for _ in 0..dlab_n {
        let label_entry = g.string()?;
        let name = g.string()?;
        let semantic_name = g.string()?;
        let position = g.i32_word()?;
        let modifiers = g.u32_vec(64)?.into_iter().map(|m| lookup_label(&DATUM_SINGLE_MODIFS, m)).collect();
        let is_datum_target = g.byte()? != 0;
        let reached_from_tolerance = g.byte()? != 0;
        let reached_from_shape = g.byte()? != 0;
        let xcaf_ref_face_ids = g.u32_vec(MAX_LIST)?;
        let has_graphical = g.byte()? != 0;
        let (resolved_face_ids, resolved_occurrence_ids, step_datum_entity_id, resolution_path, status) =
            resolve_datum_ref(&name, &xcaf_ref_face_ids, has_graphical);
        datum_labels.push(XdeDatumLabel {
            label_entry,
            name,
            semantic_name,
            position,
            modifiers,
            is_datum_target,
            reached_from_tolerance,
            reached_from_shape,
            xcaf_ref_face_ids,
            resolved_face_ids,
            resolved_occurrence_ids,
            step_datum_entity_id,
            resolution_path,
            has_graphical_presentation: has_graphical,
            binding_status: status,
        });
    }

    if &g.bytes::<4>()? != b"END2" {
        return Err("invalid_output");
    }
    g.expect_eof()?;

    let bores = cluster_bores(&faces, &edges);
    let open_shell_count: u32 = occurrences.iter().map(|o| o.open_shells).sum();
    let all_solids_valid = occurrences.iter().all(|o| o.brep_valid);
    let has_mirrored_occurrences = occurrences.iter().any(|o| o.is_mirrored);

    let counts = PmiCounts {
        dimensions: xcaf_dim_count,
        geometric_tolerances: xcaf_tol_count,
        datum_labels: xcaf_datum_label_count,
        datums_reached_from_tolerances: xcaf_datums_from_tolerances,
        datums_reached_from_shapes: xcaf_datums_from_shapes,
        unique_step_datums: datum_definitions.len(),
        datum_systems: datum_systems.len(),
        semantically_resolved_datums: datum_definitions
            .iter()
            .filter(|d| d.binding_status == BindingStatus::Semantic)
            .count(),
        graphical_only_datums: datum_definitions
            .iter()
            .filter(|d| d.binding_status == BindingStatus::GraphicalOnly)
            .count(),
        unresolved_datums: datum_definitions
            .iter()
            .filter(|d| d.binding_status == BindingStatus::Unresolved)
            .count(),
        semantically_resolved_datum_labels: datum_labels
            .iter()
            .filter(|d| d.binding_status == BindingStatus::Semantic)
            .count(),
        graphical_only_datum_labels: datum_labels
            .iter()
            .filter(|d| d.binding_status == BindingStatus::GraphicalOnly)
            .count(),
        unresolved_datum_labels: datum_labels
            .iter()
            .filter(|d| d.binding_status == BindingStatus::Unresolved)
            .count(),
        semantically_resolved_tolerances: geometric_tolerances
            .iter()
            .filter(|t| t.binding_status == BindingStatus::Semantic)
            .count(),
        semantically_resolved_dimensions: dimensions
            .iter()
            .filter(|d| d.binding_status == BindingStatus::Semantic)
            .count(),
    };

    Ok(AnalysisV2 {
        schema_version: 2,
        kind: "analyze.v2".to_owned(),
        step_sha256,
        source_unit,
        units: "mm".to_owned(),
        occt_version: "8.0.1".to_owned(),
        bridge_fp_flags: bridge_compiler_flags().to_owned(),
        occt_fp_flags: occt_compiler_flags().to_owned(),
        summary: SummaryV2 {
            volume_mm3: total_volume_mm3,
            area_mm2: total_area_mm2,
            centroid_mm,
            bounds_mm,
            prototype_count: prototypes.len(),
            occurrence_count: occurrences.len(),
            face_count: faces.len(),
            edge_count: edges.len(),
            all_solids_valid,
            open_shell_count,
            standalone_open_shells,
            has_mirrored_occurrences,
        },
        prototypes,
        assembly_nodes,
        occurrences,
        aag: AttributedAdjacencyGraph { faces, edges },
        bores,
        pmi: XdePmi { counts, datum_definitions, datum_systems, dimensions, geometric_tolerances, datum_labels },
        requires_review: true,
    })
}

/// Run the isolated `analyze.v2` OCCT XDE + moments + AAG + PMI pipeline on a STEP file path.
/// Reads the file once and delegates to `analyze_v2_bytes` so `step_sha256` and the bytes parsed
/// by OCCT are guaranteed identical with zero TOCTOU window.
#[allow(dead_code)]
pub fn analyze_v2_file(path: &Path) -> Result<AnalysisV2> {
    let bytes = read_input(path, INPUT)?;
    analyze_v2_bytes(&bytes)
}

/// Run the isolated `analyze.v2` OCCT XDE + moments + AAG + PMI pipeline on in-memory STEP bytes
/// inside a private `0o700` scratch directory (`O_EXCL` input and output files).
#[allow(dead_code)]
pub fn analyze_v2_bytes(step_bytes: &[u8]) -> Result<AnalysisV2> {
    if step_bytes.is_empty() || step_bytes.len() > INPUT {
        return Err("bad_request");
    }
    let hash = sha256(step_bytes);
    let scratch = hiram_runtime::platform::Scratch::new(&std::env::temp_dir())?;
    let in_path = scratch.path().join("input.step");
    let out_path = scratch.path().join("geometry_v2");
    File::create_new(&in_path)
        .and_then(|mut f| f.write_all(step_bytes))
        .map_err(|_| "storage_pressure")?;
    let in_c = CString::new(in_path.to_str().ok_or("bad_request")?).map_err(|_| "bad_request")?;
    let out_c = CString::new(out_path.to_str().ok_or("bad_request")?).map_err(|_| "bad_request")?;
    // SAFETY: valid null-terminated C paths inside private scratch; no C++ objects or exceptions cross ABI.
    let rc = unsafe { hiram_step_v2(in_c.as_ptr(), out_c.as_ptr()) };
    if rc != 0 {
        return Err("analysis_failed");
    }
    decode_v2_stream(&out_path, hash)
}

#[cfg(test)]
mod v2_unit_tests {
    use super::*;

    #[test]
    fn portable_compiler_flags_and_canonical_separation() {
        let flags = bridge_compiler_flags();
        assert!(flags.contains("-ffp-contract=off"), "bridge missing -ffp-contract=off: {flags:?}");

        assert_eq!(canonical_f64(-0.0).unwrap().to_bits(), 0.0f64.to_bits());
        assert_eq!(canonical_f64(f64::NAN), Err("invalid_output"));
        assert_eq!(canonical_f64(f64::INFINITY), Err("invalid_output"));
        assert_eq!(quantize_f64(-0.00000001, 6).unwrap().to_bits(), 0.0f64.to_bits());

        let raw_a = json!({
            "z": 1.0,
            "a": -0.0,
            "elapsedMs": 42,
            "authority": "auth-a",
            "pins": {"workerSha256": "aaa"},
            "nested": {"b": 2, "a": 1, "finishedAt": "2026-12-28T00:00:00Z"}
        });
        let raw_b = json!({
            "nested": {"a": 1, "b": 2, "finishedAt": "2026-12-28T09:00:00Z"},
            "a": 0.0,
            "z": 1.0,
            "elapsedMs": 9999,
            "authority": "auth-b",
            "pins": {"workerSha256": "bbb"}
        });
        let sep_a = separate_result_and_telemetry(&raw_a, Some(42), Some(json!({"p": 1}))).unwrap();
        let sep_b = separate_result_and_telemetry(&raw_b, Some(9999), Some(json!({"p": 2}))).unwrap();
        assert_eq!(sep_a.canonical_sha256, sep_b.canonical_sha256);
        assert_eq!(sep_a.telemetry.elapsed_ms, Some(42));
        assert_eq!(sep_b.telemetry.elapsed_ms, Some(9999));
        assert!(sep_a.telemetry.stripped_provenance.contains_key("/elapsedMs"));
        assert!(sep_a.telemetry.stripped_provenance.contains_key("/nested/finishedAt"));

        let cmp = compare_canonical_results(&sep_a.canonical_result, &sep_b.canonical_result, 1e-9, 1e-9)
            .unwrap();
        assert!(cmp.exact_canonical_match);
        assert!(cmp.within_tolerance);

        // Perturb numeric value slightly within tolerance vs outside tolerance.
        let mut drifted = sep_b.canonical_result.clone();
        drifted["z"] = json!(1.0 + 1e-7);
        let cmp_ok = compare_canonical_results(&sep_a.canonical_result, &drifted, 1e-6, 1e-6).unwrap();
        assert!(!cmp_ok.exact_canonical_match);
        assert!(cmp_ok.within_tolerance);
        let cmp_fail = compare_canonical_results(&sep_a.canonical_result, &drifted, 1e-9, 1e-9).unwrap();
        assert!(!cmp_fail.within_tolerance);
        assert_eq!(cmp_fail.diffs[0].path, "/z");
    }

    #[test]
    fn v2_box_and_pair_moments_and_mass_controls() {
        let box_v2 = analyze_v2_bytes(include_bytes!("../tests/fixtures/box.step")).unwrap();
        assert_eq!(box_v2.source_unit, "millimetre");
        assert_eq!(box_v2.summary.occurrence_count, 1);
        assert_eq!(box_v2.summary.prototype_count, 1);
        assert!(box_v2.summary.all_solids_valid);
        assert_eq!(box_v2.summary.open_shell_count, 0);
        assert!((box_v2.summary.volume_mm3 - 144_000.0).abs() < 1e-6);
        assert!((box_v2.summary.area_mm2 - 22_480.0).abs() < 1e-6);
        assert!((box_v2.summary.centroid_mm[0] - 50.0).abs() < 1e-6);
        assert!((box_v2.summary.centroid_mm[1] - 40.0).abs() < 1e-6);
        assert!((box_v2.summary.centroid_mm[2] - (-11.0)).abs() < 1e-6);
        assert_eq!(box_v2.aag.edges.len(), 12);
        assert!(box_v2.aag.edges.iter().all(|e| e.sense == EdgeSense::Convex));
        assert!(box_v2.bores.recognized.is_empty());

        let pair_v2 = analyze_v2_bytes(include_bytes!("../tests/fixtures/pair.step")).unwrap();
        assert_eq!(pair_v2.summary.prototype_count, 1);
        assert_eq!(pair_v2.summary.occurrence_count, 2);
        assert!((pair_v2.summary.volume_mm3 - 12_000.0).abs() < 1e-6);
        assert!((pair_v2.summary.area_mm2 - 4_400.0).abs() < 1e-6);
        assert!((pair_v2.summary.centroid_mm[0] - 25.0).abs() < 1e-6);
        assert!((pair_v2.summary.centroid_mm[1] - 10.0).abs() < 1e-6);
        assert!((pair_v2.summary.centroid_mm[2] - 15.0).abs() < 1e-6);

        // Weighted density control matching docs/research/probes/moments.cpp:
        // occurrence at X=5 gets 0.001 g/mm^3 (6 g), occurrence at X=45 gets 0.003 g/mm^3 (18 g) -> 24 g, X=35 mm.
        let mut densities = BTreeMap::new();
        for occ in &pair_v2.occurrences {
            let rho = if occ.center_of_mass_mm[0] > 20.0 { 0.003 } else { 0.001 };
            densities.insert(occ.occurrence_id, rho);
        }
        let mp = compute_mass_properties(
            &pair_v2,
            &DensitySpec::PerOccurrence { densities_g_per_mm3: densities, source: "synthetic-control".into() },
        )
        .unwrap();
        assert!((mp.total_mass_g - 24.0).abs() < 1e-6);
        assert!((mp.center_of_mass_mm[0] - 35.0).abs() < 1e-6);
        assert!((mp.center_of_mass_mm[1] - 10.0).abs() < 1e-6);
        assert!((mp.center_of_mass_mm[2] - 15.0).abs() < 1e-6);
        assert!((mp.geometric_centroid_mm[0] - 25.0).abs() < 1e-6);

        // Reject nonpositive or missing density.
        assert_eq!(
            compute_mass_properties(
                &pair_v2,
                &DensitySpec::Uniform { density_g_per_mm3: 0.0, source: "bad".into() }
            )
            .unwrap_err(),
            "bad_density"
        );
        assert_eq!(
            compute_mass_properties(
                &pair_v2,
                &DensitySpec::PerOccurrence { densities_g_per_mm3: BTreeMap::new(), source: "missing".into() }
            )
            .unwrap_err(),
            "bad_density"
        );
    }
}
