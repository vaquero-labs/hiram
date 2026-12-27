//! The only native call runs in an isolated re-exec. Rust owns all public formats.
use super::*;
use std::collections::{BTreeSet, HashMap};
use std::io::{BufReader, Read};
unsafe extern "C" {
    fn hiram_step() -> i32;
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
struct Geometry(BufReader<File>);
impl Geometry {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut b = [0; N];
        self.0.read_exact(&mut b).map_err(|_| "invalid_output")?;
        Ok(b)
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_ne_bytes(self.bytes()?))
    }
    fn number(&mut self) -> Result<f64> {
        let x = f64::from_ne_bytes(self.bytes()?);
        if !x.is_finite() {
            return Err("invalid_output");
        }
        Ok(x)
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
