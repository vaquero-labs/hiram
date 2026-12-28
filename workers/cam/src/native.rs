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
    fn hiram_step_v2_mesh(
        input_path: *const c_char,
        output_path: *const c_char,
        lin_deflection: f64,
        ang_deflection: f64,
    ) -> i32;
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

#[allow(dead_code)]
pub struct MeshV2Artifacts {
    pub glb: Vec<u8>,
    pub face_map: Vec<u8>,
    pub stl: Vec<u8>,
    pub stl_triangles: u32,
    pub watertight: bool,
    pub signed_volume_mm3: f64,
}

#[allow(dead_code)]
fn quantize_mm_10nm(p: [f64; 3]) -> [i64; 3] {
    [(p[0] * 1e5).round() as i64, (p[1] * 1e5).round() as i64, (p[2] * 1e5).round() as i64]
}

#[allow(dead_code)]
fn f32_canonical(v: f64) -> Result<f32> {
    let f = v as f32;
    if !f.is_finite() {
        return Err("invalid_output");
    }
    Ok(if f == 0.0 { 0.0 } else { f })
}

/// Tessellate a closed STEP solid via XDE (`hiram_step_v2_mesh`) at certified chordal
/// deflection `<= eps_chord_mm` and emit deterministic GLB, `face_map.json`, and
/// binary little-endian STL (in mm) with watertightness & signed-volume verification.
#[allow(dead_code)]
pub fn analyze_v2_mesh_bytes(
    step_bytes: &[u8],
    eps_chord_mm: f64,
    ang_deflection: f64,
) -> Result<MeshV2Artifacts> {
    if step_bytes.is_empty() || step_bytes.len() > INPUT {
        return Err("bad_request");
    }
    if !eps_chord_mm.is_finite() || eps_chord_mm <= 0.0 || eps_chord_mm > 0.005 {
        return Err("bad_policy");
    }
    let step_hash = sha256(step_bytes);
    let scratch = hiram_runtime::platform::Scratch::new(&std::env::temp_dir())?;
    let in_path = scratch.path().join("input.step");
    let out_path = scratch.path().join("mesh_v2");
    File::create_new(&in_path)
        .and_then(|mut f| f.write_all(step_bytes))
        .map_err(|_| "storage_pressure")?;
    let in_c = CString::new(in_path.to_str().ok_or("bad_request")?).map_err(|_| "bad_request")?;
    let out_c = CString::new(out_path.to_str().ok_or("bad_request")?).map_err(|_| "bad_request")?;
    // SAFETY: valid null-terminated C paths inside private scratch; no C++ objects cross ABI.
    let rc = unsafe { hiram_step_v2_mesh(in_c.as_ptr(), out_c.as_ptr(), eps_chord_mm, ang_deflection) };
    if rc == 3 {
        return Err("invalid_geometry");
    }
    if rc != 0 {
        return Err("analysis_failed");
    }

    let mut g = Geometry(BufReader::new(File::open(&out_path).map_err(|_| "invalid_output")?));
    if &g.bytes::<4>()? != b"HGM3" || g.word()? != 1 {
        return Err("invalid_output");
    }
    let occ_n = g.word()? as usize;
    if occ_n == 0 || occ_n > 10_000 {
        return Err("invalid_output");
    }

    let mut mesh = Mesh::default();
    let mut faces_json = Vec::new();
    let mut stl_tris: Vec<([f64; 3], [f64; 3], [f64; 3])> = Vec::new();
    let mut edge_balance: BTreeMap<([i64; 3], [i64; 3]), i32> = BTreeMap::new();
    let mut vol6 = 0.0f64;
    let mut next_face_id = 0usize;

    for _ in 0..occ_n {
        let occ_id = g.word()?;
        let face_n = g.word()? as usize;
        if face_n > 250_000 {
            return Err("invalid_output");
        }
        for _ in 0..face_n {
            let base = (mesh.points.len() / 12) as u32;
            let node_n = g.word()? as usize;
            if node_n == 0 || node_n > 2_000_000 {
                return Err("invalid_output");
            }
            let mut nodes = Vec::with_capacity(node_n);
            for _ in 0..node_n {
                let x = g.canonical_number()?;
                let y = g.canonical_number()?;
                let z = g.canonical_number()?;
                nodes.push([x, y, z]);
                for v in [x, z, -y] {
                    let p = f32_canonical(v / 1000.0)?;
                    mesh.points.extend(p.to_le_bytes());
                }
            }
            let tri_n = g.word()? as usize;
            if tri_n == 0 || stl_tris.len().saturating_add(tri_n) > 2_000_000 {
                return Err("resource_limit");
            }
            let first = mesh.indices.len() / 12;
            let mut kept_tris = 0u32;
            for _ in 0..tri_n {
                let i0 = g.word()?;
                let i1 = g.word()?;
                let i2 = g.word()?;
                if (i0 as usize) >= node_n || (i1 as usize) >= node_n || (i2 as usize) >= node_n {
                    return Err("invalid_output");
                }
                mesh.indices.extend((base + i0).to_le_bytes());
                mesh.indices.extend((base + i1).to_le_bytes());
                mesh.indices.extend((base + i2).to_le_bytes());
                kept_tris += 1;

                let p0 = nodes[i0 as usize];
                let p1 = nodes[i1 as usize];
                let p2 = nodes[i2 as usize];
                let cr = cross3(sub3(p1, p0), sub3(p2, p0));
                vol6 += dot3(p0, cr);
                let k = [quantize_mm_10nm(p0), quantize_mm_10nm(p1), quantize_mm_10nm(p2)];
                if k[0] != k[1] && k[1] != k[2] && k[2] != k[0] {
                    for (u, v) in [(k[0], k[1]), (k[1], k[2]), (k[2], k[0])] {
                        if u < v {
                            *edge_balance.entry((u, v)).or_insert(0) += 1;
                        } else {
                            *edge_balance.entry((v, u)).or_insert(0) -= 1;
                        }
                    }
                }
                stl_tris.push((p0, p1, p2));
            }
            faces_json.push(json!({
                "id": next_face_id,
                "solid": occ_id,
                "firstTriangle": first,
                "triangles": kept_tris,
            }));
            next_face_id += 1;
        }
    }
    if &g.bytes::<4>()? != b"END3" {
        return Err("invalid_output");
    }
    g.expect_eof()?;

    let stl_bytes_len = 84usize
        .checked_add(stl_tris.len().checked_mul(50).ok_or("resource_limit")?)
        .ok_or("resource_limit")?;
    if stl_bytes_len > MAX_CHILD_FILE {
        return Err("resource_limit");
    }
    let mut stl = Vec::with_capacity(stl_bytes_len);
    let mut header = [0u8; 80];
    let banner = format!("Hiram CAM certified binary STL (mm) epsChordMm<={eps_chord_mm:.6}");
    let blen = banner.len().min(80);
    header[..blen].copy_from_slice(&banner.as_bytes()[..blen]);
    stl.extend_from_slice(&header);
    stl.extend_from_slice(&(stl_tris.len() as u32).to_le_bytes());
    for &(p0, p1, p2) in &stl_tris {
        let cr = cross3(sub3(p1, p0), sub3(p2, p0));
        let len = norm3(cr);
        let n = if len > 1e-12 { scale3(cr, 1.0 / len) } else { [0.0, 0.0, 0.0] };
        for c in n {
            stl.extend_from_slice(&f32_canonical(c)?.to_le_bytes());
        }
        for p in [p0, p1, p2] {
            for c in p {
                stl.extend_from_slice(&f32_canonical(c)?.to_le_bytes());
            }
        }
        stl.extend_from_slice(&0u16.to_le_bytes());
    }

    let glb = mesh.encode()?;
    let glb_sha = sha256(&glb);
    let stl_sha = sha256(&stl);
    let face_map_val = json!({
        "stepSha256": step_hash,
        "glbSha256": glb_sha,
        "stlSha256": stl_sha,
        "epsChordMm": eps_chord_mm,
        "faces": faces_json,
    });
    let face_map = canonical_json_bytes(&face_map_val)?;
    if face_map.len() > MAX_CHILD_FILE {
        return Err("resource_limit");
    }

    let signed_volume_mm3 = canonical_f64(vol6 / 6.0)?;
    let watertight = signed_volume_mm3 > 0.0 && edge_balance.values().all(|&bal| bal == 0);

    Ok(MeshV2Artifacts {
        glb,
        face_map,
        stl,
        stl_triangles: stl_tris.len() as u32,
        watertight,
        signed_volume_mm3,
    })
}

#[allow(dead_code)]
pub struct AnalyzeV2Bundle {
    pub report: Vec<u8>,
    pub glb: Vec<u8>,
    pub face_map: Vec<u8>,
    pub stl: Vec<u8>,
}

/// Execute the full `analyze.v2` pipeline inside an isolated `__step_v2` child process:
/// XDE analysis + exact first moments / mass properties + certified binary STL + GLB + `face_map`.
#[allow(dead_code)]
pub fn analyze_v2_bundle(
    step_bytes: &[u8],
    stl_chord_mm: f64,
    require_closed_solid: bool,
    density: Option<&DensitySpec>,
) -> Result<AnalyzeV2Bundle> {
    let analysis = match analyze_v2_bytes(step_bytes) {
        Ok(a) => a,
        Err("analysis_failed") => {
            // Distinguish standalone open shells (`invalid_geometry`) from corrupt STEP (`analysis_failed`).
            return match analyze_v2_mesh_bytes(step_bytes, stl_chord_mm, 0.25) {
                Err("invalid_geometry") => Err("invalid_geometry"),
                _ => Err("analysis_failed"),
            };
        }
        Err(code) => return Err(code),
    };

    let open_shell_total = analysis
        .summary
        .open_shell_count
        .saturating_add(analysis.summary.standalone_open_shells);
    let solid_closed = analysis.summary.all_solids_valid && open_shell_total == 0;
    if (require_closed_solid || density.is_some()) && !solid_closed {
        return Err("invalid_geometry");
    }

    let mass_props = match density {
        Some(spec) => Some(compute_mass_properties(&analysis, spec)?),
        None => None,
    };

    let mesh_art = analyze_v2_mesh_bytes(step_bytes, stl_chord_mm, 0.25)?;
    let glb_sha = sha256(&mesh_art.glb);
    let face_map_sha = sha256(&mesh_art.face_map);
    let stl_sha = sha256(&mesh_art.stl);

    let mass_json = match &mass_props {
        Some(mp) => json!({
            "schemaVersion": mp.schema_version,
            "kind": mp.kind,
            "unitsMass": mp.units_mass,
            "unitsLength": mp.units_length,
            "volumeMm3": mp.total_volume_mm3,
            "surfaceAreaMm2": analysis.summary.area_mm2,
            "geometricCentroidMm": mp.geometric_centroid_mm,
            "massGrams": mp.total_mass_g,
            "centerOfMassMm": mp.center_of_mass_mm,
            "densitySource": mp.density_source,
            "weightingMode": mp.weighting_mode,
            "coincidentPolicy": mp.coincident_policy,
            "solidClosed": solid_closed,
            "openShellCount": open_shell_total,
            "occurrences": mp.occurrences,
        }),
        None => json!({
            "schemaVersion": 1,
            "kind": "mass-properties.v1",
            "unitsMass": "g",
            "unitsLength": "mm",
            "volumeMm3": analysis.summary.volume_mm3,
            "surfaceAreaMm2": analysis.summary.area_mm2,
            "geometricCentroidMm": analysis.summary.centroid_mm,
            "massGrams": Value::Null,
            "centerOfMassMm": Value::Null,
            "densitySource": Value::Null,
            "weightingMode": Value::Null,
            "coincidentPolicy": "occurrence_sum",
            "solidClosed": solid_closed,
            "openShellCount": open_shell_total,
            "occurrences": Value::Null,
        }),
    };

    let report_val = json!({
        "schemaVersion": 2,
        "kind": "analyze.v2",
        "stepSha256": analysis.step_sha256,
        "sourceUnit": analysis.source_unit,
        "units": analysis.units,
        "occtVersion": analysis.occt_version,
        "summary": analysis.summary,
        "prototypes": analysis.prototypes,
        "assemblyNodes": analysis.assembly_nodes,
        "occurrences": analysis.occurrences,
        "massProperties": mass_json,
        "features": {
            "aag": analysis.aag,
            "bores": analysis.bores,
        },
        "pmi": analysis.pmi,
        "glbSha256": glb_sha,
        "faceMapSha256": face_map_sha,
        "stl": {
            "sha256": stl_sha,
            "bytes": mesh_art.stl.len(),
            "triangles": mesh_art.stl_triangles,
            "epsChordMm": stl_chord_mm,
            "watertight": mesh_art.watertight,
            "signedVolumeMm3": mesh_art.signed_volume_mm3,
        },
        "stlSha256": stl_sha,
        "stlChordMm": stl_chord_mm,
        "requiresReview": true,
    });
    let report = canonical_json_bytes(&report_val)?;
    if report.len() > MAX_CHILD_FILE {
        return Err("resource_limit");
    }

    Ok(AnalyzeV2Bundle {
        report,
        glb: mesh_art.glb,
        face_map: mesh_art.face_map,
        stl: mesh_art.stl,
    })
}

// ===========================================================================
// Revision Correspondence Solver (`correspond.v1`, FR-CAM-3, G10)
// ===========================================================================

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceClass {
    ExactMatch,
    GeometricShift,
    Split1ToK,
    MergeKTo1,
    SymmetryAmbiguous,
    Deleted,
    Added,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CorrespondencePolicy {
    pub pos_tol_mm: f64,
    pub area_rel_tol: f64,
    pub radius_tol_mm: f64,
    pub angle_tol_rad: f64,
    pub shift_max_mm: f64,
}

impl Default for CorrespondencePolicy {
    fn default() -> Self {
        Self {
            pos_tol_mm: 1e-3,
            area_rel_tol: 1e-3,
            radius_tol_mm: 1e-3,
            angle_tol_rad: 1e-2,
            shift_max_mm: 50.0,
        }
    }
}

impl CorrespondencePolicy {
    #[allow(dead_code)]
    fn validate(&self) -> Result<()> {
        let vals = [
            self.pos_tol_mm,
            self.area_rel_tol,
            self.radius_tol_mm,
            self.angle_tol_rad,
            self.shift_max_mm,
        ];
        if vals.iter().any(|v| !v.is_finite() || *v <= 0.0) {
            return Err("bad_request");
        }
        Ok(())
    }
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FaceCorrespondence {
    pub classification: CorrespondenceClass,
    pub old_face_ids: Vec<u32>,
    pub new_face_ids: Vec<u32>,
    pub old_occurrence_ids: Vec<u32>,
    pub new_occurrence_ids: Vec<u32>,
    pub surface: String,
    pub automorphism_orbit_size: usize,
    pub cardinality_old: usize,
    pub cardinality_new: usize,
    pub requires_confirmation: bool,
    pub auto_inherit_allowed: bool,
    pub mirror_flipped: bool,
    pub displacement_mm: f64,
    pub area_delta_mm2: f64,
    pub reason: String,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BoreCorrespondence {
    pub classification: CorrespondenceClass,
    pub old_bore_ids: Vec<u32>,
    pub new_bore_ids: Vec<u32>,
    pub old_face_ids: Vec<u32>,
    pub new_face_ids: Vec<u32>,
    pub automorphism_orbit_size: usize,
    pub cardinality_old: usize,
    pub cardinality_new: usize,
    pub requires_confirmation: bool,
    pub auto_inherit_allowed: bool,
    pub mirror_flipped: bool,
    pub axis_displacement_mm: f64,
    pub radius_delta_mm: f64,
    pub depth_delta_mm: f64,
    pub reason: String,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CorrespondenceSummary {
    pub exact_match: usize,
    pub geometric_shift: usize,
    pub split_1_to_k: usize,
    pub merge_k_to_1: usize,
    pub symmetry_ambiguous: usize,
    pub deleted: usize,
    pub added: usize,
    pub requires_confirmation_count: usize,
    pub auto_inheritable_count: usize,
    pub all_auto_inheritable: bool,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CorrespondenceV1 {
    pub schema_version: u32,
    pub kind: String,
    pub old_step_sha256: String,
    pub new_step_sha256: String,
    pub policy: CorrespondencePolicy,
    pub face_summary: CorrespondenceSummary,
    pub bore_summary: CorrespondenceSummary,
    pub faces: Vec<FaceCorrespondence>,
    pub bores: Vec<BoreCorrespondence>,
    pub requires_confirmation: bool,
}

#[allow(dead_code)]
fn q_bucket(val: f64, step: f64) -> i64 {
    (val / step).round() as i64
}

#[allow(dead_code)]
fn rel_diff(a: f64, b: f64) -> f64 {
    let denom = a.abs().max(b.abs()).max(1e-12);
    (a - b).abs() / denom
}

#[allow(dead_code)]
fn bounds_contained(child: &[f64; 6], parent: &[f64; 6], tol: f64) -> bool {
    (0..3).all(|i| child[i] >= parent[i] - tol && child[i + 3] <= parent[i + 3] + tol)
}

#[allow(dead_code)]
fn max_bounds_delta(a: &[f64; 6], b: &[f64; 6]) -> f64 {
    (0..6).map(|i| (a[i] - b[i]).abs()).fold(0.0f64, f64::max)
}

/// Compute 2-hop Weisfeiler-Lehman (WL) rigid-motion-invariant AAG face colors and
/// automorphism orbit multiplicities within a single revision.
/// Indexes faces by `f.id` (not slice position) so output is invariant to face array permutation.
#[allow(dead_code)]
fn compute_face_wl_orbits(analysis: &AnalysisV2) -> (Vec<String>, Vec<usize>, BTreeMap<u32, usize>) {
    let n = analysis.aag.faces.len();
    let mut face_id_to_idx: BTreeMap<u32, usize> = BTreeMap::new();
    for (idx, f) in analysis.aag.faces.iter().enumerate() {
        face_id_to_idx.insert(f.id, idx);
    }
    let mut face_edge_profiles: Vec<Vec<(String, String, i64)>> = vec![Vec::new(); n];
    let mut adj_edges: Vec<Vec<(usize, EdgeSense, i64)>> = vec![Vec::new(); n];

    for e in &analysis.aag.edges {
        let qlen = q_bucket(e.length_mm, 1e-2);
        let sense_str = format!("{:?}", e.sense);
        for &fid in &e.faces {
            if let Some(&idx) = face_id_to_idx.get(&fid) {
                face_edge_profiles[idx].push((e.curve.clone(), sense_str.clone(), qlen));
            }
        }
        if e.faces.len() == 2 {
            if let (Some(&ai), Some(&bi)) =
                (face_id_to_idx.get(&e.faces[0]), face_id_to_idx.get(&e.faces[1]))
            {
                adj_edges[ai].push((bi, e.sense, qlen));
                adj_edges[bi].push((ai, e.sense, qlen));
            }
        }
    }

    // Round 0: intrinsic face geometry + sorted edge-length/sense multiset (rigid-motion invariant).
    let mut colors: Vec<String> = Vec::with_capacity(n);
    for (idx, f) in analysis.aag.faces.iter().enumerate() {
        face_edge_profiles[idx].sort();
        let outer_loops = f.loops.iter().filter(|l| l.is_outer).count();
        let inner_loops = f.loops.iter().filter(|l| !l.is_outer).count();
        let geom_key = if let Some(cyl) = &f.cylinder {
            format!(
                "cyl:{}:{}:{}",
                q_bucket(cyl.radius_mm, 1e-3),
                q_bucket((f.u_span[1] - f.u_span[0]).abs(), 1e-2),
                q_bucket((f.v_span[1] - f.v_span[0]).abs(), 1e-2),
            )
        } else if let Some(cone) = &f.cone {
            format!("cone:{}:{}", q_bucket(cone.semi_angle_rad, 1e-3), q_bucket(cone.ref_radius_mm, 1e-3))
        } else if let Some(sph) = &f.sphere {
            format!("sph:{}", q_bucket(sph.radius_mm, 1e-3))
        } else if let Some(tor) = &f.torus {
            format!(
                "tor:{}:{}",
                q_bucket(tor.major_radius_mm, 1e-3),
                q_bucket(tor.minor_radius_mm, 1e-3)
            )
        } else {
            "gen".to_owned()
        };
        let mut raw = format!(
            "{}|{:?}|{}|{}|{}|{}|",
            f.surface,
            f.material_side,
            q_bucket(f.area_mm2, 1e-2),
            outer_loops,
            inner_loops,
            geom_key
        );
        for (ck, sk, ql) in &face_edge_profiles[idx] {
            raw.push_str(&format!("{ck}:{sk}:{ql};"));
        }
        colors.push(sha256(raw.as_bytes()));
    }

    // 2 rounds of WL neighborhood refinement over the AAG.
    for _ in 0..2 {
        let mut next = Vec::with_capacity(n);
        for idx in 0..n {
            let mut neigh: Vec<(String, i64, &str)> = adj_edges[idx]
                .iter()
                .map(|&(nb_idx, sense, qlen)| (format!("{sense:?}"), qlen, colors[nb_idx].as_str()))
                .collect();
            neigh.sort();
            let mut raw = String::with_capacity(64 + neigh.len() * 80);
            raw.push_str(&colors[idx]);
            raw.push('|');
            for (s, ql, nc) in neigh {
                raw.push_str(&s);
                raw.push(':');
                raw.push_str(&ql.to_string());
                raw.push(':');
                raw.push_str(nc);
                raw.push(';');
            }
            next.push(sha256(raw.as_bytes()));
        }
        colors = next;
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for c in &colors {
        *counts.entry(c.as_str()).or_default() += 1;
    }
    let orbits = colors.iter().map(|c| counts[c.as_str()]).collect();
    (colors, orbits, face_id_to_idx)
}

#[allow(dead_code)]
fn compute_bore_wl_orbits(
    analysis: &AnalysisV2,
    face_colors: &[String],
    face_id_to_idx: &BTreeMap<u32, usize>,
) -> (Vec<String>, Vec<usize>) {
    let color_of = |fid: u32| -> Option<&str> {
        face_id_to_idx.get(&fid).and_then(|&idx| face_colors.get(idx)).map(String::as_str)
    };
    let mut sigs = Vec::with_capacity(analysis.bores.recognized.len());
    for b in &analysis.bores.recognized {
        let mut entry_c: Vec<&str> = b.entry_faces.iter().filter_map(|&fid| color_of(fid)).collect();
        entry_c.sort_unstable();
        let mut bottom_c: Vec<&str> = b.bottom_faces.iter().filter_map(|&fid| color_of(fid)).collect();
        bottom_c.sort_unstable();
        let mut member_c: Vec<&str> = b.face_ids.iter().filter_map(|&fid| color_of(fid)).collect();
        member_c.sort_unstable();
        let raw = format!(
            "{:?}|{:?}|{}|{}|{}|{}|E:{}|B:{}|M:{}",
            b.classification,
            b.end_condition,
            q_bucket(b.radius_mm, 1e-3),
            q_bucket(b.depth_mm, 1e-2),
            q_bucket(b.angular_coverage_rad, 1e-2),
            b.face_ids.len(),
            entry_c.join(","),
            bottom_c.join(","),
            member_c.join(","),
        );
        sigs.push(sha256(raw.as_bytes()));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &sigs {
        *counts.entry(s.as_str()).or_default() += 1;
    }
    let orbits = sigs.iter().map(|s| counts[s.as_str()]).collect();
    (sigs, orbits)
}

#[allow(dead_code)]
fn same_carrier_surface(a: &AagFace, b: &AagFace, policy: &CorrespondencePolicy) -> bool {
    if a.surface != b.surface || a.material_side != b.material_side {
        return false;
    }
    let cos_tol = policy.angle_tol_rad.cos();
    match (&a.plane, &b.plane, &a.cylinder, &b.cylinder) {
        (Some(pa), Some(pb), _, _) => {
            if dot3(pa.normal, pb.normal) < cos_tol {
                return false;
            }
            let offset = dot3(sub3(pb.origin_mm, pa.origin_mm), pa.normal).abs();
            offset <= policy.pos_tol_mm
        }
        (_, _, Some(ca), Some(cb)) => {
            let (oa, da) = canonical_axis(ca.axis_origin_mm, ca.axis_direction);
            let (ob, db) = canonical_axis(cb.axis_origin_mm, cb.axis_direction);
            dot3(da, db).abs() >= cos_tol
                && norm3(sub3(oa, ob)) <= policy.pos_tol_mm
                && (ca.radius_mm - cb.radius_mm).abs() <= policy.radius_tol_mm
        }
        _ => match (&a.cone, &b.cone, &a.sphere, &b.sphere, &a.torus, &b.torus) {
            (Some(ca), Some(cb), _, _, _, _) => {
                let (oa, da) = canonical_axis(ca.axis_origin_mm, ca.axis_direction);
                let (ob, db) = canonical_axis(cb.axis_origin_mm, cb.axis_direction);
                dot3(da, db).abs() >= cos_tol
                    && norm3(sub3(oa, ob)) <= policy.pos_tol_mm
                    && (ca.semi_angle_rad - cb.semi_angle_rad).abs() <= policy.angle_tol_rad
                    && norm3(sub3(ca.apex_mm, cb.apex_mm)) <= policy.pos_tol_mm
            }
            (_, _, Some(sa), Some(sb), _, _) => {
                norm3(sub3(sa.center_mm, sb.center_mm)) <= policy.pos_tol_mm
                    && (sa.radius_mm - sb.radius_mm).abs() <= policy.radius_tol_mm
            }
            (_, _, _, _, Some(ta), Some(tb)) => {
                let (oa, da) = canonical_axis(ta.axis_origin_mm, ta.axis_direction);
                let (ob, db) = canonical_axis(tb.axis_origin_mm, tb.axis_direction);
                dot3(da, db).abs() >= cos_tol
                    && norm3(sub3(oa, ob)) <= policy.pos_tol_mm
                    && (ta.major_radius_mm - tb.major_radius_mm).abs() <= policy.radius_tol_mm
                    && (ta.minor_radius_mm - tb.minor_radius_mm).abs() <= policy.radius_tol_mm
            }
            _ => max_bounds_delta(&a.bounds_mm, &b.bounds_mm) <= policy.pos_tol_mm * 10.0,
        },
    }
}

#[allow(dead_code)]
fn summarize_correspondence<T>(
    items: &[T],
    class_of: impl Fn(&T) -> CorrespondenceClass,
    confirm_of: impl Fn(&T) -> bool,
) -> CorrespondenceSummary {
    let mut s = CorrespondenceSummary {
        exact_match: 0,
        geometric_shift: 0,
        split_1_to_k: 0,
        merge_k_to_1: 0,
        symmetry_ambiguous: 0,
        deleted: 0,
        added: 0,
        requires_confirmation_count: 0,
        auto_inheritable_count: 0,
        all_auto_inheritable: true,
    };
    for item in items {
        match class_of(item) {
            CorrespondenceClass::ExactMatch => s.exact_match += 1,
            CorrespondenceClass::GeometricShift => s.geometric_shift += 1,
            CorrespondenceClass::Split1ToK => s.split_1_to_k += 1,
            CorrespondenceClass::MergeKTo1 => s.merge_k_to_1 += 1,
            CorrespondenceClass::SymmetryAmbiguous => s.symmetry_ambiguous += 1,
            CorrespondenceClass::Deleted => s.deleted += 1,
            CorrespondenceClass::Added => s.added += 1,
        }
        if confirm_of(item) {
            s.requires_confirmation_count += 1;
            s.all_auto_inheritable = false;
        } else {
            s.auto_inheritable_count += 1;
        }
    }
    s
}

/// Deterministic revision correspondence solver (`correspond.v1`) over faces and recognized bores.
/// Enforces fail-closed confirmation whenever `cardinality != (1, 1)`, `automorphism_orbit_size > 1`,
/// mirror handedness changes, or geometry shifts/splits/merges/deletes/adds.
#[allow(dead_code)]
pub fn correspond_v1(
    old: &AnalysisV2,
    new: &AnalysisV2,
    policy: &CorrespondencePolicy,
) -> Result<CorrespondenceV1> {
    policy.validate()?;

    let (old_f_colors, old_f_orbits, old_face_id_to_idx) = compute_face_wl_orbits(old);
    let (new_f_colors, new_f_orbits, new_face_id_to_idx) = compute_face_wl_orbits(new);
    let (old_b_sigs, old_b_orbits) = compute_bore_wl_orbits(old, &old_f_colors, &old_face_id_to_idx);
    let (new_b_sigs, new_b_orbits) = compute_bore_wl_orbits(new, &new_f_colors, &new_face_id_to_idx);

    let old_occ_mirrored_map: BTreeMap<u32, bool> =
        old.occurrences.iter().map(|o| (o.occurrence_id, o.is_mirrored)).collect();
    let new_occ_mirrored_map: BTreeMap<u32, bool> =
        new.occurrences.iter().map(|o| (o.occurrence_id, o.is_mirrored)).collect();
    let old_occ_mirrored = |occ_id: u32| -> bool { old_occ_mirrored_map.get(&occ_id).copied().unwrap_or(false) };
    let new_occ_mirrored = |occ_id: u32| -> bool { new_occ_mirrored_map.get(&occ_id).copied().unwrap_or(false) };

    // -----------------------------------------------------------------------
    // 1. Face Correspondence
    // -----------------------------------------------------------------------
    let old_fn = old.aag.faces.len();
    let new_fn = new.aag.faces.len();
    let mut old_f_matched = vec![false; old_fn];
    let mut new_f_matched = vec![false; new_fn];
    let mut face_results: Vec<FaceCorrespondence> = Vec::new();

    // Stage 1: Exact positional + carrier surface matches.
    let mut exact_old_to_new: Vec<Vec<usize>> = vec![Vec::new(); old_fn];
    let mut exact_new_to_old: Vec<Vec<usize>> = vec![Vec::new(); new_fn];
    for (oi, of) in old.aag.faces.iter().enumerate() {
        for (ni, nf) in new.aag.faces.iter().enumerate() {
            if same_carrier_surface(of, nf, policy)
                && norm3(sub3(of.centroid_mm, nf.centroid_mm)) <= policy.pos_tol_mm
                && rel_diff(of.area_mm2, nf.area_mm2) <= policy.area_rel_tol
                && max_bounds_delta(&of.bounds_mm, &nf.bounds_mm) <= policy.pos_tol_mm * 10.0
            {
                exact_old_to_new[oi].push(ni);
                exact_new_to_old[ni].push(oi);
            }
        }
    }

    for oi in 0..old_fn {
        if exact_old_to_new[oi].len() == 1 {
            let ni = exact_old_to_new[oi][0];
            if exact_new_to_old[ni].len() == 1 {
                old_f_matched[oi] = true;
                new_f_matched[ni] = true;
                let of = &old.aag.faces[oi];
                let nf = &new.aag.faces[ni];
                let orbit = old_f_orbits[oi].max(new_f_orbits[ni]);
                let mirror_flipped = old_occ_mirrored(of.occurrence_id) != new_occ_mirrored(nf.occurrence_id);
                let (classification, auto_ok, reason) = if mirror_flipped {
                    (CorrespondenceClass::SymmetryAmbiguous, false, "mirror_handedness_changed".to_owned())
                } else if orbit > 1 {
                    (
                        CorrespondenceClass::SymmetryAmbiguous,
                        false,
                        format!("automorphism_orbit_gt_1(orbit={orbit})"),
                    )
                } else {
                    (CorrespondenceClass::ExactMatch, true, "unique_exact_geometry_and_aag".to_owned())
                };
                face_results.push(FaceCorrespondence {
                    classification,
                    old_face_ids: vec![of.id],
                    new_face_ids: vec![nf.id],
                    old_occurrence_ids: vec![of.occurrence_id],
                    new_occurrence_ids: vec![nf.occurrence_id],
                    surface: of.surface.clone(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: 1,
                    cardinality_new: 1,
                    requires_confirmation: !auto_ok,
                    auto_inherit_allowed: auto_ok,
                    mirror_flipped,
                    displacement_mm: canonical_f64(norm3(sub3(of.centroid_mm, nf.centroid_mm)))?,
                    area_delta_mm2: canonical_f64(nf.area_mm2 - of.area_mm2)?,
                    reason,
                });
            }
        }
    }

    // Any multi-candidate exact collisions (1-to-N, N-to-1, or N-to-M) are grouped into
    // bipartite connected components and fail closed as SymmetryAmbiguous.
    for start_oi in 0..old_fn {
        if old_f_matched[start_oi] || exact_old_to_new[start_oi].is_empty() {
            continue;
        }
        let mut old_comp: Vec<usize> = Vec::new();
        let mut new_comp: Vec<usize> = Vec::new();
        let mut q_old = vec![start_oi];
        old_f_matched[start_oi] = true;
        while let Some(oi) = q_old.pop() {
            old_comp.push(oi);
            for &ni in &exact_old_to_new[oi] {
                if !new_f_matched[ni] {
                    new_f_matched[ni] = true;
                    new_comp.push(ni);
                    for &oi2 in &exact_new_to_old[ni] {
                        if !old_f_matched[oi2] {
                            old_f_matched[oi2] = true;
                            q_old.push(oi2);
                        }
                    }
                }
            }
        }
        if new_comp.is_empty() {
            old_f_matched[start_oi] = false;
            continue;
        }
        let mut old_ids: Vec<u32> = old_comp.iter().map(|&oi| old.aag.faces[oi].id).collect();
        let mut new_ids: Vec<u32> = new_comp.iter().map(|&ni| new.aag.faces[ni].id).collect();
        old_ids.sort_unstable();
        new_ids.sort_unstable();
        let old_occs: BTreeSet<u32> = old_comp.iter().map(|&oi| old.aag.faces[oi].occurrence_id).collect();
        let new_occs: BTreeSet<u32> = new_comp.iter().map(|&ni| new.aag.faces[ni].occurrence_id).collect();
        let mut orbit = old_comp.len().max(new_comp.len());
        for &oi in &old_comp {
            orbit = orbit.max(old_f_orbits[oi]);
        }
        for &ni in &new_comp {
            orbit = orbit.max(new_f_orbits[ni]);
        }
        let mirror_flipped = old_comp.iter().any(|&oi| {
            new_comp.iter().any(|&ni| {
                old_occ_mirrored(old.aag.faces[oi].occurrence_id)
                    != new_occ_mirrored(new.aag.faces[ni].occurrence_id)
            })
        });
        let surface = old.aag.faces[old_comp[0]].surface.clone();
        face_results.push(FaceCorrespondence {
            classification: CorrespondenceClass::SymmetryAmbiguous,
            old_face_ids: old_ids.clone(),
            new_face_ids: new_ids.clone(),
            old_occurrence_ids: old_occs.into_iter().collect(),
            new_occurrence_ids: new_occs.into_iter().collect(),
            surface,
            automorphism_orbit_size: orbit,
            cardinality_old: old_ids.len(),
            cardinality_new: new_ids.len(),
            requires_confirmation: true,
            auto_inherit_allowed: false,
            mirror_flipped,
            displacement_mm: 0.0,
            area_delta_mm2: 0.0,
            reason: "multiple_exact_candidates".to_owned(),
        });
    }

    // Stage 2a: Split 1 -> k (one unmatched old face covered by >=2 unmatched new faces on same carrier).
    for oi in 0..old_fn {
        if old_f_matched[oi] {
            continue;
        }
        let of = &old.aag.faces[oi];
        let mut pieces = Vec::new();
        for ni in 0..new_fn {
            if new_f_matched[ni] {
                continue;
            }
            let nf = &new.aag.faces[ni];
            if same_carrier_surface(of, nf, policy)
                && bounds_contained(&nf.bounds_mm, &of.bounds_mm, policy.pos_tol_mm * 10.0)
            {
                pieces.push(ni);
            }
        }
        if pieces.len() >= 2 {
            let sum_area: f64 = pieces.iter().map(|&ni| new.aag.faces[ni].area_mm2).sum();
            if rel_diff(sum_area, of.area_mm2) <= policy.area_rel_tol {
                old_f_matched[oi] = true;
                let mut new_ids = Vec::with_capacity(pieces.len());
                let mut new_occs = BTreeSet::new();
                let mut orbit = old_f_orbits[oi];
                let mut mirror_flipped = false;
                for ni in pieces {
                    new_f_matched[ni] = true;
                    new_ids.push(new.aag.faces[ni].id);
                    new_occs.insert(new.aag.faces[ni].occurrence_id);
                    orbit = orbit.max(new_f_orbits[ni]);
                    if old_occ_mirrored(of.occurrence_id) != new_occ_mirrored(new.aag.faces[ni].occurrence_id) {
                        mirror_flipped = true;
                    }
                }
                new_ids.sort_unstable();
                face_results.push(FaceCorrespondence {
                    classification: CorrespondenceClass::Split1ToK,
                    old_face_ids: vec![of.id],
                    new_face_ids: new_ids.clone(),
                    old_occurrence_ids: vec![of.occurrence_id],
                    new_occurrence_ids: new_occs.into_iter().collect(),
                    surface: of.surface.clone(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: 1,
                    cardinality_new: new_ids.len(),
                    requires_confirmation: true,
                    auto_inherit_allowed: false,
                    mirror_flipped,
                    displacement_mm: 0.0,
                    area_delta_mm2: canonical_f64(sum_area - of.area_mm2)?,
                    reason: format!("carrier_surface_split_1_to_{}", new_ids.len()),
                });
            }
        }
    }

    // Stage 2b: Merge k -> 1 (>=2 unmatched old faces merged into one unmatched new face on same carrier).
    for ni in 0..new_fn {
        if new_f_matched[ni] {
            continue;
        }
        let nf = &new.aag.faces[ni];
        let mut pieces = Vec::new();
        for oi in 0..old_fn {
            if old_f_matched[oi] {
                continue;
            }
            let of = &old.aag.faces[oi];
            if same_carrier_surface(of, nf, policy)
                && bounds_contained(&of.bounds_mm, &nf.bounds_mm, policy.pos_tol_mm * 10.0)
            {
                pieces.push(oi);
            }
        }
        if pieces.len() >= 2 {
            let sum_area: f64 = pieces.iter().map(|&oi| old.aag.faces[oi].area_mm2).sum();
            if rel_diff(sum_area, nf.area_mm2) <= policy.area_rel_tol {
                new_f_matched[ni] = true;
                let mut old_ids = Vec::with_capacity(pieces.len());
                let mut old_occs = BTreeSet::new();
                let mut orbit = new_f_orbits[ni];
                let mut mirror_flipped = false;
                for oi in pieces {
                    old_f_matched[oi] = true;
                    old_ids.push(old.aag.faces[oi].id);
                    old_occs.insert(old.aag.faces[oi].occurrence_id);
                    orbit = orbit.max(old_f_orbits[oi]);
                    if old_occ_mirrored(old.aag.faces[oi].occurrence_id) != new_occ_mirrored(nf.occurrence_id) {
                        mirror_flipped = true;
                    }
                }
                old_ids.sort_unstable();
                face_results.push(FaceCorrespondence {
                    classification: CorrespondenceClass::MergeKTo1,
                    old_face_ids: old_ids.clone(),
                    new_face_ids: vec![nf.id],
                    old_occurrence_ids: old_occs.into_iter().collect(),
                    new_occurrence_ids: vec![nf.occurrence_id],
                    surface: nf.surface.clone(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: old_ids.len(),
                    cardinality_new: 1,
                    requires_confirmation: true,
                    auto_inherit_allowed: false,
                    mirror_flipped,
                    displacement_mm: 0.0,
                    area_delta_mm2: canonical_f64(nf.area_mm2 - sum_area)?,
                    reason: format!("carrier_surface_merge_{}_to_1", old_ids.len()),
                });
            }
        }
    }

    // Stage 3: GeometricShift vs SymmetryAmbiguous for remaining unmatched faces.
    let mut shift_candidates: Vec<(f64, usize, usize, bool)> = Vec::new(); // (score, oi, ni, tied)
    let mut best_for_old: BTreeMap<usize, Vec<(f64, usize)>> = BTreeMap::new();
    let cos_tol = policy.angle_tol_rad.cos();
    for oi in 0..old_fn {
        if old_f_matched[oi] {
            continue;
        }
        let of = &old.aag.faces[oi];
        let mut cands = Vec::new();
        for ni in 0..new_fn {
            if new_f_matched[ni] {
                continue;
            }
            let nf = &new.aag.faces[ni];
            if of.surface != nf.surface || of.material_side != nf.material_side {
                continue;
            }
            let dist = norm3(sub3(of.centroid_mm, nf.centroid_mm));
            if dist > policy.shift_max_mm {
                continue;
            }
            let oriented_ok = match (&of.plane, &nf.plane, &of.cylinder, &nf.cylinder) {
                (Some(pa), Some(pb), _, _) => dot3(pa.normal, pb.normal) >= cos_tol,
                (_, _, Some(ca), Some(cb)) => {
                    dot3(ca.axis_direction, cb.axis_direction).abs() >= cos_tol
                }
                _ => true,
            };
            let wl_exact = old_f_colors[oi] == new_f_colors[ni];
            let area_rd = rel_diff(of.area_mm2, nf.area_mm2);
            if !wl_exact && (!oriented_ok || area_rd > 0.35) {
                continue;
            }
            let score = (if wl_exact { 0.0 } else { 10.0 }) + area_rd * 5.0 + dist / policy.shift_max_mm;
            cands.push((score, ni));
        }
        cands.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if !cands.is_empty() {
            best_for_old.insert(oi, cands);
        }
    }
    for (oi, cands) in &best_for_old {
        let best_score = cands[0].0;
        let tied = cands.len() >= 2 && (cands[1].0 - best_score).abs() <= 1e-4;
        shift_candidates.push((best_score, *oi, cands[0].1, tied));
    }
    shift_candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));

    // Detect contention when multiple old faces prefer the same new face at equal score.
    let mut new_claims: BTreeMap<usize, Vec<(f64, usize)>> = BTreeMap::new();
    for &(score, oi, ni, _) in &shift_candidates {
        new_claims.entry(ni).or_default().push((score, oi));
    }

    for (score, oi, ni, tied_old) in shift_candidates {
        if old_f_matched[oi] || new_f_matched[ni] {
            continue;
        }
        let tied_new = new_claims
            .get(&ni)
            .is_some_and(|v| v.len() >= 2 && (v[1].0 - score).abs() <= 1e-4);
        old_f_matched[oi] = true;
        new_f_matched[ni] = true;
        let of = &old.aag.faces[oi];
        let nf = &new.aag.faces[ni];
        let orbit = old_f_orbits[oi].max(new_f_orbits[ni]);
        let mirror_flipped = old_occ_mirrored(of.occurrence_id) != new_occ_mirrored(nf.occurrence_id);
        let (classification, reason) = if tied_old || tied_new {
            (CorrespondenceClass::SymmetryAmbiguous, "ambiguous_shift_tie".to_owned())
        } else if mirror_flipped {
            (CorrespondenceClass::SymmetryAmbiguous, "mirror_handedness_changed".to_owned())
        } else if orbit > 1 {
            (
                CorrespondenceClass::SymmetryAmbiguous,
                format!("shifted_with_automorphism_orbit_gt_1(orbit={orbit})"),
            )
        } else {
            (CorrespondenceClass::GeometricShift, "unique_geometric_shift".to_owned())
        };
        face_results.push(FaceCorrespondence {
            classification,
            old_face_ids: vec![of.id],
            new_face_ids: vec![nf.id],
            old_occurrence_ids: vec![of.occurrence_id],
            new_occurrence_ids: vec![nf.occurrence_id],
            surface: of.surface.clone(),
            automorphism_orbit_size: orbit,
            cardinality_old: 1,
            cardinality_new: 1,
            requires_confirmation: true,
            auto_inherit_allowed: false,
            mirror_flipped,
            displacement_mm: canonical_f64(norm3(sub3(of.centroid_mm, nf.centroid_mm)))?,
            area_delta_mm2: canonical_f64(nf.area_mm2 - of.area_mm2)?,
            reason,
        });
    }

    // Stage 4: Remaining unmatched faces -> Deleted / Added.
    for oi in 0..old_fn {
        if !old_f_matched[oi] {
            let of = &old.aag.faces[oi];
            face_results.push(FaceCorrespondence {
                classification: CorrespondenceClass::Deleted,
                old_face_ids: vec![of.id],
                new_face_ids: Vec::new(),
                old_occurrence_ids: vec![of.occurrence_id],
                new_occurrence_ids: Vec::new(),
                surface: of.surface.clone(),
                automorphism_orbit_size: old_f_orbits[oi],
                cardinality_old: 1,
                cardinality_new: 0,
                requires_confirmation: true,
                auto_inherit_allowed: false,
                mirror_flipped: false,
                displacement_mm: 0.0,
                area_delta_mm2: canonical_f64(-of.area_mm2)?,
                reason: "face_deleted_in_new_revision".to_owned(),
            });
        }
    }
    for ni in 0..new_fn {
        if !new_f_matched[ni] {
            let nf = &new.aag.faces[ni];
            face_results.push(FaceCorrespondence {
                classification: CorrespondenceClass::Added,
                old_face_ids: Vec::new(),
                new_face_ids: vec![nf.id],
                old_occurrence_ids: Vec::new(),
                new_occurrence_ids: vec![nf.occurrence_id],
                surface: nf.surface.clone(),
                automorphism_orbit_size: new_f_orbits[ni],
                cardinality_old: 0,
                cardinality_new: 1,
                requires_confirmation: true,
                auto_inherit_allowed: false,
                mirror_flipped: false,
                displacement_mm: 0.0,
                area_delta_mm2: canonical_f64(nf.area_mm2)?,
                reason: "face_added_in_new_revision".to_owned(),
            });
        }
    }

    face_results.sort_by(|a, b| {
        (a.classification, &a.old_face_ids, &a.new_face_ids).cmp(&(
            b.classification,
            &b.old_face_ids,
            &b.new_face_ids,
        ))
    });

    // -----------------------------------------------------------------------
    // 2. Bore Feature Correspondence
    // -----------------------------------------------------------------------
    let old_bn = old.bores.recognized.len();
    let new_bn = new.bores.recognized.len();
    let mut old_b_matched = vec![false; old_bn];
    let mut new_b_matched = vec![false; new_bn];
    let mut bore_results: Vec<BoreCorrespondence> = Vec::new();

    let bore_coaxial = |a: &BoreFeature, b: &BoreFeature| -> bool {
        dot3(a.axis_direction, b.axis_direction).abs() >= cos_tol
            && norm3(sub3(a.axis_origin_mm, b.axis_origin_mm)) <= policy.pos_tol_mm
    };
    let aligned_z_span = |ref_bore: &BoreFeature, other: &BoreFeature| -> [f64; 2] {
        if dot3(ref_bore.axis_direction, other.axis_direction) < 0.0 {
            [-other.z_span_mm[1], -other.z_span_mm[0]]
        } else {
            other.z_span_mm
        }
    };

    // Stage 1: Exact coaxial + radius + axial-span bore matches.
    let mut b_exact_o2n: Vec<Vec<usize>> = vec![Vec::new(); old_bn];
    let mut b_exact_n2o: Vec<Vec<usize>> = vec![Vec::new(); new_bn];
    for (oi, ob) in old.bores.recognized.iter().enumerate() {
        for (ni, nb) in new.bores.recognized.iter().enumerate() {
            let nb_z = aligned_z_span(ob, nb);
            if ob.classification == nb.classification
                && bore_coaxial(ob, nb)
                && (ob.radius_mm - nb.radius_mm).abs() <= policy.radius_tol_mm
                && (ob.z_span_mm[0] - nb_z[0]).abs() <= policy.pos_tol_mm * 10.0
                && (ob.z_span_mm[1] - nb_z[1]).abs() <= policy.pos_tol_mm * 10.0
            {
                b_exact_o2n[oi].push(ni);
                b_exact_n2o[ni].push(oi);
            }
        }
    }

    for oi in 0..old_bn {
        if b_exact_o2n[oi].len() == 1 {
            let ni = b_exact_o2n[oi][0];
            if b_exact_n2o[ni].len() == 1 {
                old_b_matched[oi] = true;
                new_b_matched[ni] = true;
                let ob = &old.bores.recognized[oi];
                let nb = &new.bores.recognized[ni];
                let orbit = old_b_orbits[oi].max(new_b_orbits[ni]);
                let mirror_flipped = old_occ_mirrored(ob.occurrence_id) != new_occ_mirrored(nb.occurrence_id);
                let (classification, auto_ok, reason) = if mirror_flipped {
                    (CorrespondenceClass::SymmetryAmbiguous, false, "mirror_handedness_changed".to_owned())
                } else if orbit > 1 {
                    (
                        CorrespondenceClass::SymmetryAmbiguous,
                        false,
                        format!("symmetric_bore_pattern(orbit={orbit})"),
                    )
                } else {
                    (CorrespondenceClass::ExactMatch, true, "unique_exact_bore_match".to_owned())
                };
                bore_results.push(BoreCorrespondence {
                    classification,
                    old_bore_ids: vec![ob.id],
                    new_bore_ids: vec![nb.id],
                    old_face_ids: ob.face_ids.clone(),
                    new_face_ids: nb.face_ids.clone(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: 1,
                    cardinality_new: 1,
                    requires_confirmation: !auto_ok,
                    auto_inherit_allowed: auto_ok,
                    mirror_flipped,
                    axis_displacement_mm: canonical_f64(norm3(sub3(ob.axis_origin_mm, nb.axis_origin_mm)))?,
                    radius_delta_mm: canonical_f64(nb.radius_mm - ob.radius_mm)?,
                    depth_delta_mm: canonical_f64(nb.depth_mm - ob.depth_mm)?,
                    reason,
                });
            }
        }
    }

    // Multi-candidate exact bore collisions (1-to-N, N-to-1, or N-to-M) grouped via
    // bipartite connected components fail closed as SymmetryAmbiguous.
    for start_oi in 0..old_bn {
        if old_b_matched[start_oi] || b_exact_o2n[start_oi].is_empty() {
            continue;
        }
        let mut old_comp: Vec<usize> = Vec::new();
        let mut new_comp: Vec<usize> = Vec::new();
        let mut q_old = vec![start_oi];
        old_b_matched[start_oi] = true;
        while let Some(oi) = q_old.pop() {
            old_comp.push(oi);
            for &ni in &b_exact_o2n[oi] {
                if !new_b_matched[ni] {
                    new_b_matched[ni] = true;
                    new_comp.push(ni);
                    for &oi2 in &b_exact_n2o[ni] {
                        if !old_b_matched[oi2] {
                            old_b_matched[oi2] = true;
                            q_old.push(oi2);
                        }
                    }
                }
            }
        }
        if new_comp.is_empty() {
            old_b_matched[start_oi] = false;
            continue;
        }
        let mut old_bids: Vec<u32> = old_comp.iter().map(|&oi| old.bores.recognized[oi].id).collect();
        let mut new_bids: Vec<u32> = new_comp.iter().map(|&ni| new.bores.recognized[ni].id).collect();
        old_bids.sort_unstable();
        new_bids.sort_unstable();
        let mut old_fids = BTreeSet::new();
        let mut new_fids = BTreeSet::new();
        let mut orbit = old_comp.len().max(new_comp.len());
        for &oi in &old_comp {
            old_fids.extend(old.bores.recognized[oi].face_ids.iter().copied());
            orbit = orbit.max(old_b_orbits[oi]);
        }
        for &ni in &new_comp {
            new_fids.extend(new.bores.recognized[ni].face_ids.iter().copied());
            orbit = orbit.max(new_b_orbits[ni]);
        }
        let mirror_flipped = old_comp.iter().any(|&oi| {
            new_comp.iter().any(|&ni| {
                old_occ_mirrored(old.bores.recognized[oi].occurrence_id)
                    != new_occ_mirrored(new.bores.recognized[ni].occurrence_id)
            })
        });
        bore_results.push(BoreCorrespondence {
            classification: CorrespondenceClass::SymmetryAmbiguous,
            old_bore_ids: old_bids.clone(),
            new_bore_ids: new_bids.clone(),
            old_face_ids: old_fids.into_iter().collect(),
            new_face_ids: new_fids.into_iter().collect(),
            automorphism_orbit_size: orbit,
            cardinality_old: old_bids.len(),
            cardinality_new: new_bids.len(),
            requires_confirmation: true,
            auto_inherit_allowed: false,
            mirror_flipped,
            axis_displacement_mm: 0.0,
            radius_delta_mm: 0.0,
            depth_delta_mm: 0.0,
            reason: "multiple_exact_bore_candidates".to_owned(),
        });
    }

    // Stage 2a: Bore Split 1 -> k (coaxial equal-radius segments partitioning old bore's z-span).
    for oi in 0..old_bn {
        if old_b_matched[oi] {
            continue;
        }
        let ob = &old.bores.recognized[oi];
        let mut segs = Vec::new();
        for ni in 0..new_bn {
            if new_b_matched[ni] {
                continue;
            }
            let nb = &new.bores.recognized[ni];
            let nb_z = aligned_z_span(ob, nb);
            if bore_coaxial(ob, nb)
                && (ob.radius_mm - nb.radius_mm).abs() <= policy.radius_tol_mm
                && nb_z[0] >= ob.z_span_mm[0] - policy.pos_tol_mm * 10.0
                && nb_z[1] <= ob.z_span_mm[1] + policy.pos_tol_mm * 10.0
            {
                segs.push(ni);
            }
        }
        if segs.len() >= 2 {
            let sum_depth: f64 = segs.iter().map(|&ni| new.bores.recognized[ni].depth_mm).sum();
            let depth_tol = policy.pos_tol_mm * 10.0 * (segs.len() as f64);
            if sum_depth > 0.0 && sum_depth <= ob.depth_mm + depth_tol {
                old_b_matched[oi] = true;
                let mut new_bids = Vec::new();
                let mut new_fids = BTreeSet::new();
                let mut orbit = old_b_orbits[oi];
                let mut mirror_flipped = false;
                for ni in segs {
                    new_b_matched[ni] = true;
                    let nb = &new.bores.recognized[ni];
                    new_bids.push(nb.id);
                    new_fids.extend(nb.face_ids.iter().copied());
                    orbit = orbit.max(new_b_orbits[ni]);
                    if old_occ_mirrored(ob.occurrence_id) != new_occ_mirrored(nb.occurrence_id) {
                        mirror_flipped = true;
                    }
                }
                new_bids.sort_unstable();
                bore_results.push(BoreCorrespondence {
                    classification: CorrespondenceClass::Split1ToK,
                    old_bore_ids: vec![ob.id],
                    new_bore_ids: new_bids.clone(),
                    old_face_ids: ob.face_ids.clone(),
                    new_face_ids: new_fids.into_iter().collect(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: 1,
                    cardinality_new: new_bids.len(),
                    requires_confirmation: true,
                    auto_inherit_allowed: false,
                    mirror_flipped,
                    axis_displacement_mm: 0.0,
                    radius_delta_mm: 0.0,
                    depth_delta_mm: canonical_f64(sum_depth - ob.depth_mm)?,
                    reason: format!("coaxial_bore_split_1_to_{}", new_bids.len()),
                });
            }
        }
    }

    // Stage 2b: Bore Merge k -> 1.
    for ni in 0..new_bn {
        if new_b_matched[ni] {
            continue;
        }
        let nb = &new.bores.recognized[ni];
        let mut segs = Vec::new();
        for oi in 0..old_bn {
            if old_b_matched[oi] {
                continue;
            }
            let ob = &old.bores.recognized[oi];
            let ob_z = aligned_z_span(nb, ob);
            if bore_coaxial(ob, nb)
                && (ob.radius_mm - nb.radius_mm).abs() <= policy.radius_tol_mm
                && ob_z[0] >= nb.z_span_mm[0] - policy.pos_tol_mm * 10.0
                && ob_z[1] <= nb.z_span_mm[1] + policy.pos_tol_mm * 10.0
            {
                segs.push(oi);
            }
        }
        if segs.len() >= 2 {
            let sum_depth: f64 = segs.iter().map(|&oi| old.bores.recognized[oi].depth_mm).sum();
            let depth_tol = policy.pos_tol_mm * 10.0 * (segs.len() as f64);
            if sum_depth > 0.0 && sum_depth <= nb.depth_mm + depth_tol {
                new_b_matched[ni] = true;
                let mut old_bids = Vec::new();
                let mut old_fids = BTreeSet::new();
                let mut orbit = new_b_orbits[ni];
                let mut mirror_flipped = false;
                for oi in segs {
                    old_b_matched[oi] = true;
                    let ob = &old.bores.recognized[oi];
                    old_bids.push(ob.id);
                    old_fids.extend(ob.face_ids.iter().copied());
                    orbit = orbit.max(old_b_orbits[oi]);
                    if old_occ_mirrored(ob.occurrence_id) != new_occ_mirrored(nb.occurrence_id) {
                        mirror_flipped = true;
                    }
                }
                old_bids.sort_unstable();
                bore_results.push(BoreCorrespondence {
                    classification: CorrespondenceClass::MergeKTo1,
                    old_bore_ids: old_bids.clone(),
                    new_bore_ids: vec![nb.id],
                    old_face_ids: old_fids.into_iter().collect(),
                    new_face_ids: nb.face_ids.clone(),
                    automorphism_orbit_size: orbit,
                    cardinality_old: old_bids.len(),
                    cardinality_new: 1,
                    requires_confirmation: true,
                    auto_inherit_allowed: false,
                    mirror_flipped,
                    axis_displacement_mm: 0.0,
                    radius_delta_mm: 0.0,
                    depth_delta_mm: canonical_f64(nb.depth_mm - sum_depth)?,
                    reason: format!("coaxial_bore_merge_{}_to_1", old_bids.len()),
                });
            }
        }
    }

    // Stage 3: Bore GeometricShift vs SymmetryAmbiguous.
    let mut b_shifts: Vec<(f64, usize, usize, bool)> = Vec::new();
    for oi in 0..old_bn {
        if old_b_matched[oi] {
            continue;
        }
        let ob = &old.bores.recognized[oi];
        let mut cands = Vec::new();
        for ni in 0..new_bn {
            if new_b_matched[ni] {
                continue;
            }
            let nb = &new.bores.recognized[ni];
            if ob.classification != nb.classification
                || dot3(ob.axis_direction, nb.axis_direction).abs() < cos_tol
            {
                continue;
            }
            let axis_disp = norm3(sub3(ob.axis_origin_mm, nb.axis_origin_mm));
            let r_delta = (nb.radius_mm - ob.radius_mm).abs();
            let d_delta = (nb.depth_mm - ob.depth_mm).abs();
            if axis_disp > policy.shift_max_mm || r_delta > ob.radius_mm * 0.5 + 1.0 {
                continue;
            }
            let sig_same = old_b_sigs[oi] == new_b_sigs[ni];
            let score = (if sig_same { 0.0 } else { 5.0 })
                + (r_delta / ob.radius_mm.max(1.0)) * 4.0
                + (d_delta / ob.depth_mm.max(1.0)) * 2.0
                + axis_disp / policy.shift_max_mm;
            cands.push((score, ni));
        }
        cands.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if !cands.is_empty() {
            let tied = cands.len() >= 2 && (cands[1].0 - cands[0].0).abs() <= 1e-4;
            b_shifts.push((cands[0].0, oi, cands[0].1, tied));
        }
    }
    b_shifts.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    let mut b_claims: BTreeMap<usize, Vec<(f64, usize)>> = BTreeMap::new();
    for &(score, oi, ni, _) in &b_shifts {
        b_claims.entry(ni).or_default().push((score, oi));
    }
    for (score, oi, ni, tied_old) in b_shifts {
        if old_b_matched[oi] || new_b_matched[ni] {
            continue;
        }
        let tied_new = b_claims
            .get(&ni)
            .is_some_and(|v| v.len() >= 2 && (v[1].0 - score).abs() <= 1e-4);
        old_b_matched[oi] = true;
        new_b_matched[ni] = true;
        let ob = &old.bores.recognized[oi];
        let nb = &new.bores.recognized[ni];
        let orbit = old_b_orbits[oi].max(new_b_orbits[ni]);
        let mirror_flipped = old_occ_mirrored(ob.occurrence_id) != new_occ_mirrored(nb.occurrence_id);
        let (classification, reason) = if tied_old || tied_new {
            (CorrespondenceClass::SymmetryAmbiguous, "ambiguous_bore_shift_tie".to_owned())
        } else if mirror_flipped {
            (CorrespondenceClass::SymmetryAmbiguous, "mirror_handedness_changed".to_owned())
        } else if orbit > 1 {
            (
                CorrespondenceClass::SymmetryAmbiguous,
                format!("shifted_symmetric_bore_pattern(orbit={orbit})"),
            )
        } else {
            (CorrespondenceClass::GeometricShift, "unique_bore_geometric_shift".to_owned())
        };
        bore_results.push(BoreCorrespondence {
            classification,
            old_bore_ids: vec![ob.id],
            new_bore_ids: vec![nb.id],
            old_face_ids: ob.face_ids.clone(),
            new_face_ids: nb.face_ids.clone(),
            automorphism_orbit_size: orbit,
            cardinality_old: 1,
            cardinality_new: 1,
            requires_confirmation: true,
            auto_inherit_allowed: false,
            mirror_flipped,
            axis_displacement_mm: canonical_f64(norm3(sub3(ob.axis_origin_mm, nb.axis_origin_mm)))?,
            radius_delta_mm: canonical_f64(nb.radius_mm - ob.radius_mm)?,
            depth_delta_mm: canonical_f64(nb.depth_mm - ob.depth_mm)?,
            reason,
        });
    }

    // Stage 4: Deleted / Added bores.
    for oi in 0..old_bn {
        if !old_b_matched[oi] {
            let ob = &old.bores.recognized[oi];
            bore_results.push(BoreCorrespondence {
                classification: CorrespondenceClass::Deleted,
                old_bore_ids: vec![ob.id],
                new_bore_ids: Vec::new(),
                old_face_ids: ob.face_ids.clone(),
                new_face_ids: Vec::new(),
                automorphism_orbit_size: old_b_orbits[oi],
                cardinality_old: 1,
                cardinality_new: 0,
                requires_confirmation: true,
                auto_inherit_allowed: false,
                mirror_flipped: false,
                axis_displacement_mm: 0.0,
                radius_delta_mm: 0.0,
                depth_delta_mm: canonical_f64(-ob.depth_mm)?,
                reason: "bore_deleted_in_new_revision".to_owned(),
            });
        }
    }
    for ni in 0..new_bn {
        if !new_b_matched[ni] {
            let nb = &new.bores.recognized[ni];
            bore_results.push(BoreCorrespondence {
                classification: CorrespondenceClass::Added,
                old_bore_ids: Vec::new(),
                new_bore_ids: vec![nb.id],
                old_face_ids: Vec::new(),
                new_face_ids: nb.face_ids.clone(),
                automorphism_orbit_size: new_b_orbits[ni],
                cardinality_old: 0,
                cardinality_new: 1,
                requires_confirmation: true,
                auto_inherit_allowed: false,
                mirror_flipped: false,
                axis_displacement_mm: 0.0,
                radius_delta_mm: 0.0,
                depth_delta_mm: canonical_f64(nb.depth_mm)?,
                reason: "bore_added_in_new_revision".to_owned(),
            });
        }
    }

    bore_results.sort_by(|a, b| {
        (a.classification, &a.old_bore_ids, &a.new_bore_ids).cmp(&(
            b.classification,
            &b.old_bore_ids,
            &b.new_bore_ids,
        ))
    });

    // Enforce global fail-closed invariants on every emitted correspondence record.
    for f in &face_results {
        let should_auto = f.classification == CorrespondenceClass::ExactMatch
            && f.cardinality_old == 1
            && f.cardinality_new == 1
            && f.automorphism_orbit_size == 1
            && !f.mirror_flipped;
        if f.auto_inherit_allowed != should_auto || f.requires_confirmation == should_auto {
            return Err("invalid_output");
        }
    }
    for b in &bore_results {
        let should_auto = b.classification == CorrespondenceClass::ExactMatch
            && b.cardinality_old == 1
            && b.cardinality_new == 1
            && b.automorphism_orbit_size == 1
            && !b.mirror_flipped;
        if b.auto_inherit_allowed != should_auto || b.requires_confirmation == should_auto {
            return Err("invalid_output");
        }
    }

    let face_summary = summarize_correspondence(&face_results, |f| f.classification, |f| f.requires_confirmation);
    let bore_summary = summarize_correspondence(&bore_results, |b| b.classification, |b| b.requires_confirmation);
    let requires_confirmation = !face_summary.all_auto_inheritable || !bore_summary.all_auto_inheritable;

    Ok(CorrespondenceV1 {
        schema_version: 1,
        kind: "correspond.v1".to_owned(),
        old_step_sha256: old.step_sha256.clone(),
        new_step_sha256: new.step_sha256.clone(),
        policy: policy.clone(),
        face_summary,
        bore_summary,
        faces: face_results,
        bores: bore_results,
        requires_confirmation,
    })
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
