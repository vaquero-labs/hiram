//! Deterministic, single-body 3MF models with headless preview images.
mod encoding;

use super::{Result, model_notices, new_dir, save};
use crate::{archive, project, protocol::MAX_PROJECT, sha256};
use encoding::{WIDTH, png, zip};
use serde_json::json;
use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;

#[derive(Default)]
struct Mesh {
    points: Vec<[f64; 3]>,
    faces: Vec<[usize; 3]>,
}

fn boss() -> Mesh {
    let mut mesh = Mesh::default();
    for i in 0..64 {
        let angle = std::f64::consts::TAU * i as f64 / 64.;
        for (r, z) in [(14., 0.), (14., 6.), (4., 6.), (4., 0.)] {
            mesh.points.push([r * angle.cos(), r * angle.sin(), z]);
        }
        for j in 0..4 {
            let (a, b) = (4 * i + j, 4 * i + (j + 1) % 4);
            let (c, d) = ((b + 4) % 256, (a + 4) % 256);
            mesh.faces.extend([[a, d, c], [a, c, b]]);
        }
    }
    mesh
}

fn modifier() -> Mesh {
    let mut mesh = Mesh::default();
    for z in [1., 5.] {
        for (x, y) in [(5., -4.), (13., -4.), (13., 4.), (5., 4.)] {
            mesh.points.push([x, y, z]);
        }
    }
    mesh.faces.extend([[0, 2, 1], [0, 3, 2], [4, 5, 6], [4, 6, 7]]);
    for a in 0..4 {
        let b = (a + 1) % 4;
        mesh.faces.extend([[a, b, b + 4], [a, b + 4, a + 4]]);
    }
    mesh
}

fn box_model(bytes: &[u8]) -> Result<Mesh> {
    let files = archive::unpack(bytes, 1 << 20)?;
    let model = files.get("3d/3dmodel.model").ok_or("Missing box geometry")?;
    let xml = roxmltree::Document::parse(std::str::from_utf8(model)?)?;
    let mut mesh = Mesh::default();
    for node in xml.descendants().filter(|n| n.is_element()) {
        let attr = |key| node.attribute(key).ok_or("Missing coordinate");
        match node.tag_name().name() {
            "vertex" => mesh.points.push([attr("x")?.parse()?, attr("y")?.parse()?, attr("z")?.parse()?]),
            "triangle" => mesh.faces.push([attr("v1")?.parse()?, attr("v2")?.parse()?, attr("v3")?.parse()?]),
            _ => (),
        }
    }
    Ok(mesh)
}

fn stl(bytes: &[u8], roof_down: bool) -> Result<Mesh> {
    let err = "Expected a nonempty binary STL";
    let count = u32::from_le_bytes(bytes.get(80..84).ok_or(err)?.try_into()?) as usize;
    if count == 0 || count > MAX_PROJECT / 50 || bytes.len() != 84 + count * 50 {
        return Err(err.into());
    }
    let mut indices = HashMap::new();
    let mut mesh = Mesh::default();
    for record in bytes[84..].chunks_exact(50) {
        let mut face = [0; 3];
        for (index, point) in face.iter_mut().zip(record[12..48].chunks_exact(12)) {
            let mut xyz = [0.; 3];
            for (axis, v) in xyz.iter_mut().zip(point.chunks_exact(4)) {
                *axis = f64::from(f32::from_le_bytes(v.try_into()?));
                if !axis.is_finite() {
                    return Err("Invalid coordinate".into());
                }
            }
            let key = xyz.map(|v| if v == 0. { 0 } else { v.to_bits() });
            *index = *indices.entry(key).or_insert_with(|| {
                let [x, y, z] = xyz;
                mesh.points.push(if roof_down { [x, -y, -z] } else { xyz });
                mesh.points.len() - 1
            });
        }
        mesh.faces.push(face);
    }
    Ok(mesh)
}

fn bounds(values: impl Iterator<Item = f64>) -> (f64, f64) {
    values.fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), v| (a.min(v), b.max(v)))
}

impl Mesh {
    fn center(&mut self) {
        for axis in 0..3 {
            let (lo, hi) = bounds(self.points.iter().map(|p| p[axis]));
            let offset = if axis == 2 { lo } else { (lo + hi) / 2. };
            for point in &mut self.points {
                point[axis] -= offset;
            }
        }
    }

    fn object(&self, id: u8) -> String {
        let mut s = format!(r#"<object id="{id}" type="model"><mesh><vertices>"#);
        for [x, y, z] in &self.points {
            write!(s, r#"<vertex x="{x:.6}" y="{y:.6}" z="{z:.6}"/>"#).unwrap();
        }
        s.push_str("</vertices><triangles>");
        for [a, b, c] in &self.faces {
            write!(s, r#"<triangle v1="{a}" v2="{b}" v3="{c}"/>"#).unwrap();
        }
        s.push_str("</triangles></mesh></object>");
        s
    }

    // Project the exact rounded vertices written to XML. These four previews
    // keep the slicer from initializing a display during export.
    fn preview(&self) -> Vec<bool> {
        let round = |v: f64| format!("{v:.6}").parse::<f64>().unwrap();
        let xy: Vec<_> = self.points.iter().map(|[x, y, _]| [round(*x) + 90., 90. - round(*y)]).collect();
        let mut mask = vec![false; WIDTH * WIDTH];
        let cross = |u: [f64; 2], v: [f64; 2], p: [f64; 2]| {
            (v[0] - u[0]) * (p[1] - u[1]) - (v[1] - u[1]) * (p[0] - u[0])
        };
        for face in &self.faces {
            let [a, b, c] = face.map(|i| xy[i]);
            if cross(a, b, c).abs() < 1e-9 {
                continue;
            }
            let range = |axis: usize| {
                let (lo, hi) = bounds([a[axis], b[axis], c[axis]].into_iter());
                lo as usize..(hi.ceil() as usize).min(WIDTH)
            };
            for i in range(1) {
                for j in range(0) {
                    let p = [j as f64 + 0.5, i as f64 + 0.5];
                    let edges = [cross(a, b, p), cross(b, c, p), cross(c, a, p)];
                    if edges.iter().all(|&v| v >= 0.) || edges.iter().all(|&v| v <= 0.) {
                        mask[i * WIDTH + j] = true;
                    }
                }
            }
        }
        mask
    }
}

const TYPES: &str = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="png" ContentType="image/png"/>
<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>
<Default Extension="config" ContentType="application/octet-stream"/></Types>"#;
const RELS: &str = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>"#;
const IDENTITY: &str = "1 0 0 0 1 0 0 0 1 0 0 0";

fn build(body: &Mesh, changed: bool) -> Vec<u8> {
    let mut objects = body.object(1);
    let mut component = String::new();
    let mut settings = "";
    if changed {
        objects.push_str(&modifier().object(2));
        component = format!(r#"<component objectid="2" transform="{IDENTITY}"/>"#);
        settings = r#"<part id="2" subtype="modifier_part"><metadata key="name" value="local"/><metadata key="sparse_infill_density" value="80%"/></part>"#;
    }
    let model = format!(
        r#"<model unit="millimeter" xml:lang="en-US" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
<metadata name="OrcaSlicer">2.5.3</metadata>
<resources>{objects}<object id="3" type="model"><components>
<component objectid="1" transform="{IDENTITY}"/>{component}</components></object></resources>
<build><item objectid="3" transform="1 0 0 0 1 0 0 0 1 90 90 0" printable="1"/></build></model>"#
    );
    let config = format!(
        r#"<config>
<object id="3"><metadata key="name" value="boss"/><metadata key="extruder" value="1"/>
<part id="1" subtype="normal_part"><metadata key="name" value="boss"/></part>{settings}</object>
<plate><metadata key="plater_id" value="1"/><metadata key="locked" value="false"/>
<metadata key="thumbnail_file" value="Metadata/plate_1.png"/><metadata key="thumbnail_no_light_file" value="Metadata/plate_no_light_1.png"/><metadata key="top_file" value="Metadata/top_1.png"/><metadata key="pick_file" value="Metadata/pick_1.png"/><model_instance><metadata key="object_id" value="3"/><metadata key="instance_id" value="0"/>
<metadata key="identify_id" value="1"/></model_instance></plate></config>"#
    );
    let xml = |s: &str| format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{s}\n");
    let mask = body.preview();
    let view = png(&mask, [40, 129, 156, 255]);
    zip(&[
        ("[Content_Types].xml", xml(TYPES).as_bytes()),
        ("_rels/.rels", xml(RELS).as_bytes()),
        ("3D/3dmodel.model", xml(&model).as_bytes()),
        ("Metadata/model_settings.config", xml(&config).as_bytes()),
        ("Metadata/plate_1.png", &view),
        ("Metadata/plate_no_light_1.png", &view),
        ("Metadata/top_1.png", &view),
        ("Metadata/pick_1.png", &png(&mask, [1, 0, 0, 255])),
    ])
}

pub(super) type Parts = [(&'static str, Vec<u8>); 2];

pub(super) fn parts(examples: bool) -> Result<Parts> {
    if !examples {
        return Ok([("baseline", project::BASELINE.to_vec()), ("reinforced", project::REINFORCED.to_vec())]);
    }
    let box_bytes = include_bytes!("../../examples/source/box.3mf");
    let lid_bytes = include_bytes!("../../examples/source/lid.stl");
    if sha256(box_bytes) != "d45d18cbbc4f189c2951b5c8c400333c0de633c4b88608dc6f5416b8f7677524"
        || sha256(lid_bytes) != "65c7bdb83c40de266cb1e523a1a49a4f487cf3c1656d86e702465091f46aba74"
    {
        return Err("Unexpected upstream model bytes".into());
    }
    let mut model = box_model(box_bytes)?;
    let mut lid = stl(lid_bytes, true)?;
    model.center();
    lid.center();
    let parts = [("box", build(&model, false)), ("lid", build(&lid, false))];
    if sha256(&parts[0].1) != "306f29a5ffbd90b5a4851cb8ee9f0049c3464a8e5a5b50b019db519cf5c3674e"
        || sha256(&parts[1].1) != "f592a54dc41c45ca4d50a6371df177f8198061aab93bb33e43f7bbab851b55d5"
    {
        return Err("Unexpected generated project bytes".into());
    }
    Ok(parts)
}

pub(super) fn prepare(args: &[String]) -> Result<()> {
    let dir = match args {
        [] => Path::new("examples/projects"),
        [path] if !path.starts_with('-') => Path::new(path),
        [flag, input, out, file] if flag == "--stl" && out == "--out" => {
            if fs::metadata(input)?.len() > MAX_PROJECT as u64 {
                return Err("STL too large".into());
            }
            let mut mesh = stl(&fs::read(input)?, false)?;
            mesh.center();
            let bytes = build(&mesh, false);
            let hash = sha256(&bytes);
            if bytes.len() > MAX_PROJECT || !project::approved(&bytes, std::slice::from_ref(&hash)) {
                return Err("Model exceeds project limits or has invalid geometry".into());
            }
            save(Path::new(file), bytes)?;
            println!("{hash}  {file}");
            return Ok(());
        }
        _ => return Err("Usage: prepare [NEW_DIR] or prepare --stl FILE --out NEW_FILE".into()),
    };
    let models = parts(true)?;
    new_dir(dir)?;
    let approved: Vec<_> = models.iter().map(|(_, data)| sha256(data)).collect();
    for (name, data) in models {
        save(&dir.join(format!("{name}.3mf")), data)?;
    }
    save(&dir.join("NOTICES.txt"), model_notices())?;
    let config = json!({"approvedProjects":approved});
    save(&dir.join("worker.json"), format!("{config:#}\n"))?;
    println!("{config}");
    Ok(())
}

pub(super) fn fixtures(args: &[String]) -> Result<()> {
    let dest = match args {
        [flag] if flag == "--check" => None,
        [dir] if !dir.starts_with('-') => Some(Path::new(dir)),
        _ => return Err("Usage: fixtures --check or fixtures NEW_DIR".into()),
    };
    if let Some(dir) = dest {
        new_dir(dir)?;
    }
    let mesh = boss();
    for (name, expected) in parts(false)? {
        let data = build(&mesh, name == "reinforced");
        if data != expected {
            return Err(format!("{name} differs from its generator").into());
        }
        if let Some(dir) = dest {
            save(&dir.join(format!("{name}.3mf")), &data)?;
        }
        println!("{}  {name}.3mf", sha256(&data));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_bytes_are_reproducible() {
        fixtures(&["--check".into()]).unwrap();
        for ((_, data), count) in parts(true).unwrap().into_iter().zip([12, 1754]) {
            assert!(project::approved(&data, &[sha256(&data)]));
            let files = archive::unpack(&data, MAX_PROJECT).unwrap();
            let xml = std::str::from_utf8(&files["3d/3dmodel.model"]).unwrap();
            assert_eq!(xml.matches("<triangle ").count(), count);
            assert!(!files.keys().any(|p| p.ends_with(".gcode")));
        }
        assert!(stl(&[0; 84], false).is_err());
    }
}
