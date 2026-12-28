//! `MODEL` (FR-GPU-1, G4): Bounded triangle-mesh BVH, exact swept-vertical-cylinder
//! distance and penetration with explicit chordal error budget (`eps_chord_mm`),
//! independently rechecked CPU witnesses, and conservative dual-bound 2.5D Z-dexel
//! stock removal for time-ordered shank/holder clearance.
use super::*;
use crate::{BoundsMm, ContextTool, VerifyContext, valid_rigid_transform};
use hiram_runtime::{Result, sha256};
use hiram_verify_math::{cr_atan2, cr_hypot, cr_sin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_MODEL_VERTICES: usize = 2_000_000;
const MAX_MODEL_TRIANGLES: usize = 2_000_000;
const MAX_BVH_LEAF: usize = 4;
const MAX_MESH_SWEEP_DEPTH: u32 = 22;
const MAX_MESH_SWEEP_STEPS: usize = 1024;
const MAX_GJK_ITERS: usize = 32;
const MAX_DEXEL_CELLS: usize = 512 * 512;

/// Surface representation fidelity class. Preview-only meshes are rejected for verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceFidelity {
    PreviewOnly,
    CertifiedMesh,
}

/// One transformed setup-space motion query passed to a `BroadPhaseAccelerator`.
#[derive(Clone, Debug, PartialEq)]
pub struct BroadPhaseOpQuery {
    pub task_id: usize,
    pub op_index: usize,
    pub line: u32,
    pub start_setup_mm: [f64; 3],
    pub end_setup_mm: [f64; 3],
    pub arc_setup: Option<ArcGeometry>,
    pub is_dog_leg: bool,
    pub is_cutting: bool,
    pub tool_radius_mm: f64,
    pub flute_length_mm: f64,
    pub stickout_mm: f64,
    pub holder_radius_mm: f64,
    pub holder_length_mm: f64,
}

/// Exhaustive per-task broad-phase decision returned by a `BroadPhaseAccelerator`.
#[derive(Clone, Debug, PartialEq)]
pub enum BroadPhaseDecision {
    /// Candidate requires exact CPU `f64` narrow-phase sweep (with optional triangle hints).
    Candidate { hint_triangles: Vec<u32> },
    /// Claimed separating normal `n` proving the full tool sweep is disjoint from `mesh`.
    /// Rechecked on CPU in `f64`; invalid/forged normals fall back to exact CPU narrow-phase.
    Excluded { separating_normal: [f64; 3] },
    /// Split-trust CPU-verified safe proof (`interval_mm.hi <= max_gouge_mm`).
    /// Non-finite or out-of-budget intervals automatically fall back to exact CPU narrow-phase.
    VerifiedSafe { interval_mm: CertifiedInterval },
    /// Accelerator hit overflow, ring pressure, or device error -> fall back to exact CPU sweep.
    Fallback,
}

/// Zero-dependency broad-phase / split-trust acceleration hook for 3D mesh & stock verification.
/// Wave 2B GPU backends (`crates/gpu-exec` + `verifier/gpu_proof.rs`) implement this trait
/// without modifying `verifier/dialect.rs`.
pub trait BroadPhaseAccelerator: Send + Sync {
    /// Human-readable backend identifier (e.g. `"cpu-bvh"`, `"metal-tridexel-v1"`).
    fn backend_name(&self) -> &str;

    /// Screen a dense batch of setup-space motion queries (`task_id == index`) against `mesh`.
    /// Must return `Ok(decisions)` with `decisions.len() == queries.len()` in `task_id` order,
    /// or `Err(_)` to fall back cleanly to exact CPU narrow-phase verification.
    fn screen_mesh_ops(
        &self,
        mesh: &VerifiedMesh,
        queries: &[BroadPhaseOpQuery],
        max_gouge_mm: f64,
    ) -> Result<Vec<BroadPhaseDecision>>;

    /// Optional batch stock-clearance pre-check hook for Wave 2B 64-bit atomic tri-dexel stock.
    fn screen_stock_ops(
        &self,
        _stock_bounds: &BoundsMm,
        _queries: &[BroadPhaseOpQuery],
    ) -> Option<Result<Vec<BroadPhaseDecision>>> {
        None
    }
}

/// O(1) CPU `f64` separating-plane certificate verifier for a single broad-phase op query
/// against `mesh.bounds_mm` (widened conservatively by `mesh.reference.eps_chord_mm`).
/// Returns `true` ONLY when a rigorous dual separating plane proves the entire swept tool
/// assembly (shaft + holder, including dog-leg box or analytic arc bounds) is strictly
/// disjoint from `mesh`.
pub fn verify_op_separating_plane(
    query: &BroadPhaseOpQuery,
    mesh: &VerifiedMesh,
    raw_n: [f64; 3],
) -> bool {
    if !raw_n.iter().all(|c| c.is_finite()) {
        return false;
    }
    let len = norm3(raw_n);
    if !len.is_finite() || len <= 1e-15 {
        return false;
    }
    let n = scale3(raw_n, 1.0 / len);
    let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
    let eps_c = mesh.reference.eps_chord_mm;
    if !eps_c.is_finite() || eps_c < 0.0 {
        return false;
    }
    let (p_min, p_max) = if let Some(a) = &query.arc_setup {
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for axis in 0..3 {
            let ext =
                arc_machine_axis_bounds(a, query.start_setup_mm, query.end_setup_mm, &IDENTITY_4X4, axis);
            lo[axis] = ext.min_mm.lo;
            hi[axis] = ext.max_mm.hi;
        }
        (lo, hi)
    } else {
        (
            [
                query.start_setup_mm[0].min(query.end_setup_mm[0]),
                query.start_setup_mm[1].min(query.end_setup_mm[1]),
                query.start_setup_mm[2].min(query.end_setup_mm[2]),
            ],
            [
                query.start_setup_mm[0].max(query.end_setup_mm[0]),
                query.start_setup_mm[1].max(query.end_setup_mm[1]),
                query.start_setup_mm[2].max(query.end_setup_mm[2]),
            ],
        )
    };
    let check_oriented = |dir: [f64; 3]| -> bool {
        let s_mesh = [
            if dir[0] >= 0.0 { mesh.bounds_mm.min[0] } else { mesh.bounds_mm.max[0] },
            if dir[1] >= 0.0 { mesh.bounds_mm.min[1] } else { mesh.bounds_mm.max[1] },
            if dir[2] >= 0.0 { mesh.bounds_mm.min[2] } else { mesh.bounds_mm.max[2] },
        ];
        let s_shaft = if query.is_dog_leg || query.arc_setup.is_some() {
            support_box_cyl(p_min, p_max, query.tool_radius_mm, 0.0, query.stickout_mm, dir)
        } else {
            support_swept_cyl(
                query.start_setup_mm,
                query.end_setup_mm,
                query.tool_radius_mm,
                0.0,
                query.stickout_mm,
                dir,
            )
        };
        let s_holder = if query.is_dog_leg || query.arc_setup.is_some() {
            support_box_cyl(
                p_min,
                p_max,
                query.holder_radius_mm,
                query.stickout_mm,
                query.stickout_mm + query.holder_length_mm,
                dir,
            )
        } else {
            support_swept_cyl(
                query.start_setup_mm,
                query.end_setup_mm,
                query.holder_radius_mm,
                query.stickout_mm,
                query.stickout_mm + query.holder_length_mm,
                dir,
            )
        };
        let max_tool = dot3(dir, s_shaft).max(dot3(dir, s_holder));
        let min_mesh = dot3(dir, s_mesh);
        let scale = norm3(s_mesh).max(norm3(s_shaft)).max(norm3(s_holder)).max(1.0);
        let arc_dr = query.arc_setup.as_ref().map_or(0.0, |a| a.radius_mismatch_mm);
        let dual_lo = (min_mesh - max_tool) / n_norm_hi - eps_c - arc_dr - 64.0 * f64::EPSILON * scale;
        dual_lo > 0.0
    };
    check_oriented(n) || check_oriented([-n[0], -n[1], -n[2]])
}

/// Immutable lineage and error-budget descriptor for a verification target solid.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelReference {
    pub step_sha256: String,
    pub step_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glb_sha256: Option<String>,
    pub fidelity: SurfaceFidelity,
    /// Certified upper bound on Hausdorff/chordal deviation between the triangle mesh
    /// and the source B-Rep solid in millimetres (`>= 0.0`, finite).
    pub eps_chord_mm: f64,
    pub model_to_setup: [f64; 16],
}

/// One triangle in setup coordinates with cached outward normal and AABB.
#[derive(Clone, Debug)]
pub struct MeshTriangle {
    pub v: [[f64; 3]; 3],
    pub normal: [f64; 3],
    pub face_id: u32,
    pub tri_id: u32,
    pub aabb: BoundsMm,
}

#[derive(Clone, Debug)]
struct BvhNode {
    aabb: BoundsMm,
    left: u32,
    right: u32,
    first_tri: u32,
    tri_count: u32,
}

/// Validated watertight triangle mesh in setup coordinates indexed by a deterministic BVH.
#[derive(Clone, Debug)]
pub struct VerifiedMesh {
    pub reference: ModelReference,
    pub bounds_mm: BoundsMm,
    pub signed_volume_mm3: f64,
    pub surface_area_mm2: f64,
    pub face_count: u32,
    triangles: Vec<MeshTriangle>,
    tri_order: Vec<u32>,
    nodes: Vec<BvhNode>,
}

/// Rechecked witness for a mesh penetration or clearance query.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshContactWitness {
    pub t: f64,
    pub tip_setup_mm: [f64; 3],
    pub contact_setup_mm: [f64; 3],
    pub interior_point_setup_mm: [f64; 3],
    pub face_id: u32,
    pub tri_id: u32,
    pub lo_mm: f64,
    pub hi_mm: f64,
    pub eps_chord_mm: f64,
    pub component: String,
}

/// Certified continuous sweep verdict against a `VerifiedMesh`.
#[derive(Clone, Debug, PartialEq)]
pub struct MeshSweepReport {
    pub verdict: BoundVerdict,
    pub interval_mm: CertifiedInterval,
    pub witness: Option<MeshContactWitness>,
}

#[inline]
fn sub3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[inline]
fn add3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
}

#[inline]
fn scale3(a: [f64; 3], s: f64) -> [f64; 3] {
    [a[0] * s, a[1] * s, a[2] * s]
}

#[inline]
fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[inline]
fn cross3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
}

#[inline]
fn norm3(a: [f64; 3]) -> f64 {
    cr_hypot(cr_hypot(a[0], a[1]), a[2])
}

#[inline]
fn aabb_union(a: &BoundsMm, b: &BoundsMm) -> BoundsMm {
    BoundsMm {
        min: [a.min[0].min(b.min[0]), a.min[1].min(b.min[1]), a.min[2].min(b.min[2])],
        max: [a.max[0].max(b.max[0]), a.max[1].max(b.max[1]), a.max[2].max(b.max[2])],
    }
}

#[inline]
fn aabb_overlaps(a: &BoundsMm, b: &BoundsMm) -> bool {
    a.min[0] <= b.max[0]
        && a.max[0] >= b.min[0]
        && a.min[1] <= b.max[1]
        && a.max[1] >= b.min[1]
        && a.min[2] <= b.max[2]
        && a.max[2] >= b.min[2]
}

fn aabb_from_tri(v: &[[f64; 3]; 3]) -> BoundsMm {
    BoundsMm {
        min: [
            v[0][0].min(v[1][0]).min(v[2][0]),
            v[0][1].min(v[1][1]).min(v[2][1]),
            v[0][2].min(v[1][2]).min(v[2][2]),
        ],
        max: [
            v[0][0].max(v[1][0]).max(v[2][0]),
            v[0][1].max(v[1][1]).max(v[2][1]),
            v[0][2].max(v[1][2]).max(v[2][2]),
        ],
    }
}

fn quantize_vertex_key(p: [f64; 3]) -> [i64; 3] {
    // 1e-5 mm (10 nm) welding absorbs f32-metre decode and rigid-transform rounding
    // without collapsing fine CAD fillet triangles.
    [(p[0] * 1e5).round() as i64, (p[1] * 1e5).round() as i64, (p[2] * 1e5).round() as i64]
}

impl VerifiedMesh {
    /// Construct and validate a watertight, outward-oriented verification mesh in setup space.
    /// Rejects `PreviewOnly` fidelity, invalid transforms/error budgets, open boundary gaps,
    /// degenerate triangles, and non-positive signed volume.
    pub fn from_triangles(
        vertices_model_mm: &[[f64; 3]],
        triangles: &[[u32; 3]],
        face_ids: &[u32],
        reference: ModelReference,
    ) -> Result<Self> {
        if reference.fidelity != SurfaceFidelity::CertifiedMesh {
            return Err("preview_only_model");
        }
        if !hiram_runtime::protocol::digest(&reference.step_sha256)
            || reference.step_bytes == 0
            || !reference.eps_chord_mm.is_finite()
            || reference.eps_chord_mm < 0.0
            || !valid_rigid_transform(&reference.model_to_setup)
        {
            return Err("invalid_model_reference");
        }
        if vertices_model_mm.is_empty()
            || triangles.is_empty()
            || vertices_model_mm.len() > MAX_MODEL_VERTICES
            || triangles.len() > MAX_MODEL_TRIANGLES
            || face_ids.len() != triangles.len()
        {
            return Err("invalid_mesh");
        }
        let mut verts_setup = Vec::with_capacity(vertices_model_mm.len());
        for &v in vertices_model_mm {
            if !v.iter().all(|c| c.is_finite()) {
                return Err("invalid_mesh");
            }
            verts_setup.push(transform_point(&reference.model_to_setup, v));
        }

        // Validate triangle geometry, signed volume, and closed-manifold edge pairing.
        let mut mesh_tris = Vec::with_capacity(triangles.len());
        let mut edge_balance: BTreeMap<([i64; 3], [i64; 3]), i32> = BTreeMap::new();
        let mut vol6 = 0.0f64;
        let mut area2 = 0.0f64;
        let mut max_face = 0u32;
        let mut bounds = BoundsMm { min: [f64::INFINITY; 3], max: [f64::NEG_INFINITY; 3] };

        for (idx, &[i0, i1, i2]) in triangles.iter().enumerate() {
            let (Some(&p0), Some(&p1), Some(&p2)) =
                (verts_setup.get(i0 as usize), verts_setup.get(i1 as usize), verts_setup.get(i2 as usize))
            else {
                return Err("invalid_mesh");
            };
            let e1 = sub3(p1, p0);
            let e2 = sub3(p2, p0);
            let cr = cross3(e1, e2);
            let len = norm3(cr);
            if !len.is_finite() || len <= 1e-12 {
                return Err("degenerate_triangle");
            }
            let normal = scale3(cr, 1.0 / len);
            area2 += len;
            vol6 += dot3(p0, cr);

            let k = [quantize_vertex_key(p0), quantize_vertex_key(p1), quantize_vertex_key(p2)];
            for (u, v) in [(k[0], k[1]), (k[1], k[2]), (k[2], k[0])] {
                if u == v {
                    return Err("degenerate_triangle");
                }
                if u < v {
                    *edge_balance.entry((u, v)).or_insert(0) += 1;
                } else {
                    *edge_balance.entry((v, u)).or_insert(0) -= 1;
                }
            }

            let tri_aabb = aabb_from_tri(&[p0, p1, p2]);
            bounds = aabb_union(&bounds, &tri_aabb);
            let fid = face_ids[idx];
            max_face = max_face.max(fid);
            mesh_tris.push(MeshTriangle {
                v: [p0, p1, p2],
                normal,
                face_id: fid,
                tri_id: idx as u32,
                aabb: tri_aabb,
            });
        }

        // Every undirected edge must have balanced opposite half-edges (0 open boundary gaps).
        if edge_balance.values().any(|&bal| bal != 0) {
            return Err("open_mesh_gap");
        }
        if !vol6.is_finite() || vol6 <= 0.0 {
            return Err("invalid_mesh_orientation");
        }

        let mut tri_order: Vec<u32> = (0..mesh_tris.len() as u32).collect();
        let mut nodes = Vec::with_capacity(mesh_tris.len());
        build_bvh(&mesh_tris, &mut tri_order, 0, mesh_tris.len(), &mut nodes);

        Ok(Self {
            reference,
            bounds_mm: bounds,
            signed_volume_mm3: vol6 / 6.0,
            surface_area_mm2: area2 * 0.5,
            face_count: max_face + 1,
            triangles: mesh_tris,
            tri_order,
            nodes,
        })
    }

    /// Decode Hiram's single-indexed glTF 2.0 `.glb` binary layout (glTF Y-up metres -> STEP mm)
    /// and optional `face_map.json` into a validated `VerifiedMesh`.
    pub fn from_glb(
        glb_bytes: &[u8],
        face_map_bytes: Option<&[u8]>,
        mut reference: ModelReference,
    ) -> Result<Self> {
        let invalid = "invalid_glb";
        let word = |offset: usize| -> Result<usize> {
            let b = glb_bytes.get(offset..offset + 4).ok_or(invalid)?;
            Ok(u32::from_le_bytes(b.try_into().unwrap()) as usize)
        };
        if !glb_bytes.starts_with(b"glTF\x02\0\0\0")
            || word(8)? != glb_bytes.len()
            || glb_bytes.get(16..20) != Some(b"JSON")
        {
            return Err(invalid);
        }
        let json_end = 20 + word(12)?;
        let doc: Value = serde_json::from_slice(glb_bytes.get(20..json_end).ok_or(invalid)?)
            .map_err(|_| invalid)?;
        let bin_len = word(json_end)?;
        let bin_start = json_end + 8;
        if glb_bytes.get(json_end + 4..bin_start) != Some(b"BIN\0")
            || bin_start + bin_len != glb_bytes.len()
            || doc["buffers"][0]["byteLength"].as_u64() != Some(bin_len as u64)
        {
            return Err(invalid);
        }
        let pos_acc = &doc["accessors"][0];
        let idx_acc = &doc["accessors"][1];
        if pos_acc["componentType"].as_u64() != Some(5126)
            || idx_acc["componentType"].as_u64() != Some(5125)
        {
            return Err(invalid);
        }
        let v_count = pos_acc["count"].as_u64().ok_or(invalid)? as usize;
        let i_count = idx_acc["count"].as_u64().ok_or(invalid)? as usize;
        let split = doc["bufferViews"][1]["byteOffset"].as_u64().ok_or(invalid)? as usize;
        if v_count == 0
            || v_count > MAX_MODEL_VERTICES
            || i_count == 0
            || i_count % 3 != 0
            || i_count / 3 > MAX_MODEL_TRIANGLES
            || split != v_count * 12
            || split + i_count * 4 != bin_len
        {
            return Err(invalid);
        }

        let actual_glb_sha = sha256(glb_bytes);
        if let Some(expected_glb) = &reference.glb_sha256
            && expected_glb != &actual_glb_sha
        {
            return Err("stale_geometry");
        }
        reference.glb_sha256 = Some(actual_glb_sha.clone());

        let bin = &glb_bytes[bin_start..];
        let mut vertices = Vec::with_capacity(v_count);
        for chunk in bin[..split].chunks_exact(12) {
            let gx = f32::from_le_bytes(chunk[0..4].try_into().unwrap()) as f64;
            let gy = f32::from_le_bytes(chunk[4..8].try_into().unwrap()) as f64;
            let gz = f32::from_le_bytes(chunk[8..12].try_into().unwrap()) as f64;
            // Invert native.rs glTF Y-up metres `(x, z, -y) / 1000` back to STEP mm.
            vertices.push([1000.0 * gx, -1000.0 * gz, 1000.0 * gy]);
        }

        let tri_count = i_count / 3;
        let mut triangles = Vec::with_capacity(tri_count);
        for chunk in bin[split..].chunks_exact(12) {
            let a = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let b = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            let c = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
            if a as usize >= v_count || b as usize >= v_count || c as usize >= v_count {
                return Err(invalid);
            }
            triangles.push([a, b, c]);
        }

        let mut face_ids = vec![0u32; tri_count];
        if let Some(fm_bytes) = face_map_bytes {
            let fm: Value = serde_json::from_slice(fm_bytes).map_err(|_| invalid)?;
            if fm["glbSha256"].as_str() != Some(actual_glb_sha.as_str())
                || fm["stepSha256"].as_str() != Some(reference.step_sha256.as_str())
            {
                return Err("stale_geometry");
            }
            let faces = fm["faces"].as_array().ok_or(invalid)?;
            let mut cursor = 0usize;
            for f in faces {
                let fid = f["id"].as_u64().ok_or(invalid)? as u32;
                let first = f["firstTriangle"].as_u64().ok_or(invalid)? as usize;
                let count = f["triangles"].as_u64().ok_or(invalid)? as usize;
                if first != cursor || count == 0 || cursor + count > tri_count {
                    return Err(invalid);
                }
                for slot in &mut face_ids[cursor..cursor + count] {
                    *slot = fid;
                }
                cursor += count;
            }
            if cursor != tri_count {
                return Err(invalid);
            }
        }

        Self::from_triangles(&vertices, &triangles, &face_ids, reference)
    }

    /// Decode a binary little-endian STL payload (80-byte header + u32 triangle count +
    /// 50 bytes/triangle in millimetres) and validate closed-manifold orientation & watertightness.
    pub fn from_stl_bytes(stl_bytes: &[u8], reference: ModelReference) -> Result<Self> {
        if let Some(expected) = reference.glb_sha256.as_deref()
            && expected != sha256(stl_bytes)
        {
            return Err("stale_geometry");
        }
        if stl_bytes.len() < 84 {
            return Err("invalid_mesh");
        }
        let tri_count = u32::from_le_bytes(stl_bytes[80..84].try_into().unwrap()) as usize;
        let expected_len = 84usize.checked_add(tri_count.checked_mul(50).ok_or("invalid_mesh")?).ok_or("invalid_mesh")?;
        if tri_count == 0 || tri_count > MAX_MODEL_TRIANGLES || stl_bytes.len() != expected_len {
            return Err("invalid_mesh");
        }
        let mut vertices = Vec::with_capacity(tri_count * 3);
        let mut triangles = Vec::with_capacity(tri_count);
        let mut face_ids = vec![0u32; tri_count];
        let mut vert_map: BTreeMap<[i64; 3], u32> = BTreeMap::new();
        for (i, face_slot) in face_ids.iter_mut().enumerate() {
            let rec = &stl_bytes[84 + i * 50..84 + (i + 1) * 50];
            let mut idx = [0u32; 3];
            for (k, slot) in idx.iter_mut().enumerate() {
                let off = 12 + k * 12;
                let x = f32::from_le_bytes(rec[off..off + 4].try_into().unwrap()) as f64;
                let y = f32::from_le_bytes(rec[off + 4..off + 8].try_into().unwrap()) as f64;
                let z = f32::from_le_bytes(rec[off + 8..off + 12].try_into().unwrap()) as f64;
                if !x.is_finite() || !y.is_finite() || !z.is_finite() {
                    return Err("invalid_mesh");
                }
                let p = [x, y, z];
                let qk = quantize_vertex_key(p);
                let vid = match vert_map.get(&qk) {
                    Some(&v) => v,
                    None => {
                        let v = vertices.len() as u32;
                        vertices.push(p);
                        vert_map.insert(qk, v);
                        v
                    }
                };
                *slot = vid;
            }
            triangles.push(idx);
            *face_slot = u16::from_le_bytes(rec[48..50].try_into().unwrap()) as u32;
        }
        Self::from_triangles(&vertices, &triangles, &face_ids, reference)
    }

    /// Verify that this mesh's lineage matches the frozen `VerifyContext` part digest and size.
    pub fn check_lineage_against(&self, ctx: &VerifyContext) -> Result<()> {
        if self.reference.step_sha256 != ctx.part.step_sha256
            || self.reference.step_bytes != ctx.part.step_bytes
        {
            return Err("stale_geometry");
        }
        Ok(())
    }

    pub fn triangle_count(&self) -> usize {
        self.triangles.len()
    }

    pub fn triangle(&self, tri_id: u32) -> &MeshTriangle {
        &self.triangles[tri_id as usize]
    }

    /// Exact point-in-solid containment test via BVH +Z ray-parity with exact solid-angle
    /// generalized winding-number fallback near edges/vertices (immune to grazing degeneracies).
    pub fn contains_point(&self, p: [f64; 3]) -> bool {
        if p[0] < self.bounds_mm.min[0]
            || p[0] > self.bounds_mm.max[0]
            || p[1] < self.bounds_mm.min[1]
            || p[1] > self.bounds_mm.max[1]
            || p[2] < self.bounds_mm.min[2]
            || p[2] > self.bounds_mm.max[2]
        {
            return false;
        }
        // Traverse BVH along vertical +Z ray at (p[0], p[1]).
        let mut stack = [0u32; 64];
        let mut sp = 1usize;
        let mut hits = 0u32;
        let mut near_edge = false;
        while sp > 0 {
            sp -= 1;
            let node = &self.nodes[stack[sp] as usize];
            if p[0] < node.aabb.min[0]
                || p[0] > node.aabb.max[0]
                || p[1] < node.aabb.min[1]
                || p[1] > node.aabb.max[1]
                || p[2] > node.aabb.max[2]
            {
                continue;
            }
            if node.tri_count > 0 {
                let start = node.first_tri as usize;
                let end = start + node.tri_count as usize;
                for &ti in &self.tri_order[start..end] {
                    let tri = &self.triangles[ti as usize];
                    let a = tri.v[0];
                    let b = tri.v[1];
                    let c = tri.v[2];
                    // 2D barycentric test in XY.
                    let v0x = b[0] - a[0];
                    let v0y = b[1] - a[1];
                    let v1x = c[0] - a[0];
                    let v1y = c[1] - a[1];
                    let det = v0x * v1y - v0y * v1x;
                    if det.abs() <= 1e-12 {
                        // Vertical triangle: check if ray lies near its XY segment.
                        let d_seg = point_to_segment_2d_sq(p[0], p[1], a[0], a[1], b[0], b[1])
                            .min(point_to_segment_2d_sq(p[0], p[1], b[0], b[1], c[0], c[1]))
                            .min(point_to_segment_2d_sq(p[0], p[1], c[0], c[1], a[0], a[1]));
                        if d_seg <= 1e-12 {
                            near_edge = true;
                        }
                        continue;
                    }
                    let px = p[0] - a[0];
                    let py = p[1] - a[1];
                    let u = (px * v1y - py * v1x) / det;
                    let v = (v0x * py - v0y * px) / det;
                    let w = 1.0 - u - v;
                    let eps = 1e-9;
                    if u < -eps || v < -eps || w < -eps {
                        continue;
                    }
                    if u.abs() <= eps || v.abs() <= eps || w.abs() <= eps {
                        near_edge = true;
                        continue;
                    }
                    let z_hit = a[2] + u * (b[2] - a[2]) + v * (c[2] - a[2]);
                    if (z_hit - p[2]).abs() <= 1e-9 {
                        near_edge = true;
                    } else if z_hit > p[2] {
                        hits += 1;
                    }
                }
            } else {
                stack[sp] = node.left;
                sp += 1;
                stack[sp] = node.right;
                sp += 1;
            }
        }
        if !near_edge {
            return (hits & 1) == 1;
        }
        // Fallback: exact van Oosterom–Strackee generalized solid-angle winding number.
        self.winding_number(p) > 0.5
    }

    fn winding_number(&self, p: [f64; 3]) -> f64 {
        let mut omega = 0.0f64;
        for tri in &self.triangles {
            let a = sub3(tri.v[0], p);
            let b = sub3(tri.v[1], p);
            let c = sub3(tri.v[2], p);
            let la = norm3(a);
            let lb = norm3(b);
            let lc = norm3(c);
            if la <= 1e-12 || lb <= 1e-12 || lc <= 1e-12 {
                return 0.5;
            }
            let num = dot3(a, cross3(b, c));
            let den = la * lb * lc + dot3(a, b) * lc + dot3(b, c) * la + dot3(c, a) * lb;
            omega += 2.0 * cr_atan2(num, den);
        }
        omega / (4.0 * PI)
    }

    /// Collect all triangle IDs whose AABBs overlap `query`.
    fn query_aabb(&self, query: &BoundsMm, out: &mut Vec<u32>) {
        out.clear();
        if self.nodes.is_empty() || !aabb_overlaps(&self.nodes[0].aabb, query) {
            return;
        }
        let mut stack = [0u32; 64];
        let mut sp = 1usize;
        while sp > 0 {
            sp -= 1;
            let node = &self.nodes[stack[sp] as usize];
            if !aabb_overlaps(&node.aabb, query) {
                continue;
            }
            if node.tri_count > 0 {
                let start = node.first_tri as usize;
                let end = start + node.tri_count as usize;
                for &ti in &self.tri_order[start..end] {
                    if aabb_overlaps(&self.triangles[ti as usize].aabb, query) {
                        out.push(ti);
                    }
                }
            } else {
                stack[sp] = node.left;
                sp += 1;
                stack[sp] = node.right;
                sp += 1;
            }
        }
    }
}

fn build_bvh(
    tris: &[MeshTriangle],
    order: &mut [u32],
    start: usize,
    end: usize,
    nodes: &mut Vec<BvhNode>,
) -> u32 {
    let mut aabb = tris[order[start] as usize].aabb.clone();
    for &ti in &order[start + 1..end] {
        aabb = aabb_union(&aabb, &tris[ti as usize].aabb);
    }
    let idx = nodes.len() as u32;
    let count = end - start;
    if count <= MAX_BVH_LEAF {
        nodes.push(BvhNode { aabb, left: 0, right: 0, first_tri: start as u32, tri_count: count as u32 });
        return idx;
    }
    let ext = [aabb.max[0] - aabb.min[0], aabb.max[1] - aabb.min[1], aabb.max[2] - aabb.min[2]];
    let axis = if ext[0] >= ext[1] && ext[0] >= ext[2] {
        0
    } else if ext[1] >= ext[2] {
        1
    } else {
        2
    };
    let mid = start + count / 2;
    order[start..end].sort_by(|&a, &b| {
        let ta = &tris[a as usize].aabb;
        let tb = &tris[b as usize].aabb;
        let ca = ta.min[axis] + ta.max[axis];
        let cb = tb.min[axis] + tb.max[axis];
        ca.total_cmp(&cb).then_with(|| a.cmp(&b))
    });
    nodes.push(BvhNode { aabb, left: 0, right: 0, first_tri: 0, tri_count: 0 });
    let left = build_bvh(tris, order, start, mid, nodes);
    let right = build_bvh(tris, order, mid, end, nodes);
    nodes[idx as usize].left = left;
    nodes[idx as usize].right = right;
    idx
}

// ===========================================================================
// Exact vertical-cylinder vs triangle distance & GJK dual separating bound
// ===========================================================================

#[inline]
fn point_to_segment_2d_sq(px: f64, py: f64, ax: f64, ay: f64, bx: f64, by: f64) -> f64 {
    let vx = bx - ax;
    let vy = by - ay;
    let vv = vx * vx + vy * vy;
    if vv <= 0.0 {
        let dx = px - ax;
        let dy = py - ay;
        return dx * dx + dy * dy;
    }
    let t = (((px - ax) * vx + (py - ay) * vy) / vv).clamp(0.0, 1.0);
    let dx = px - (ax + t * vx);
    let dy = py - (ay + t * vy);
    dx * dx + dy * dy
}

fn clip_poly_z(poly: &[[f64; 3]], z_plane: f64, keep_above: bool) -> Vec<[f64; 3]> {
    if poly.is_empty() {
        return Vec::new();
    }
    let inside = |p: [f64; 3]| if keep_above { p[2] >= z_plane } else { p[2] <= z_plane };
    let mut out = Vec::with_capacity(poly.len() + 1);
    let mut prev = *poly.last().unwrap();
    let mut prev_in = inside(prev);
    for &cur in poly {
        let cur_in = inside(cur);
        if cur_in != prev_in {
            let dz = cur[2] - prev[2];
            if dz.abs() > 0.0 {
                let t = ((z_plane - prev[2]) / dz).clamp(0.0, 1.0);
                out.push([prev[0] + t * (cur[0] - prev[0]), prev[1] + t * (cur[1] - prev[1]), z_plane]);
            }
        }
        if cur_in {
            out.push(cur);
        }
        prev = cur;
        prev_in = cur_in;
    }
    out
}

/// Test whether vertical cylinder `(xy, r, z_lo, z_hi)` intersects triangle `tri`.
/// `tol_mm >= 0.0` inflates the intersection predicate conservatively outward (sound for proving
/// separation / `Safe` upper bounds); `tol_mm < 0.0` shrinks strictly inward (sound for proving
/// strict penetration lower bounds).
fn cylinder_intersects_triangle(
    xy: [f64; 2],
    radius: f64,
    z_lo: f64,
    z_hi: f64,
    tri: &MeshTriangle,
    tol_mm: f64,
) -> Option<[f64; 3]> {
    let r_eff = radius + tol_mm;
    let zl_eff = z_lo - tol_mm;
    let zh_eff = z_hi + tol_mm;
    if r_eff < 0.0 || zh_eff < zl_eff {
        return None;
    }
    if tri.aabb.max[2] < zl_eff || tri.aabb.min[2] > zh_eff {
        return None;
    }
    if tri.aabb.max[0] < xy[0] - r_eff
        || tri.aabb.min[0] > xy[0] + r_eff
        || tri.aabb.max[1] < xy[1] - r_eff
        || tri.aabb.min[1] > xy[1] + r_eff
    {
        return None;
    }
    let clipped = clip_poly_z(&clip_poly_z(&tri.v, zl_eff, true), zh_eff, false);
    if clipped.is_empty() {
        return None;
    }
    // Find closest point in the 2D convex polygon `clipped` to disk center `xy`.
    if clipped.len() >= 3 {
        let p0 = clipped[0];
        for i in 1..clipped.len() - 1 {
            let p1 = clipped[i];
            let p2 = clipped[i + 1];
            let v0x = p1[0] - p0[0];
            let v0y = p1[1] - p0[1];
            let v1x = p2[0] - p0[0];
            let v1y = p2[1] - p0[1];
            let det = v0x * v1y - v0y * v1x;
            if det.abs() > 1e-14 {
                let qx = xy[0] - p0[0];
                let qy = xy[1] - p0[1];
                let u = (qx * v1y - qy * v1x) / det;
                let v = (v0x * qy - v0y * qx) / det;
                if u >= -1e-12 && v >= -1e-12 && u + v <= 1.0 + 1e-12 {
                    let uc = u.clamp(0.0, 1.0);
                    let vc = v.clamp(0.0, 1.0 - uc);
                    let z = p0[2] + uc * (p1[2] - p0[2]) + vc * (p2[2] - p0[2]);
                    return Some([xy[0], xy[1], z.clamp(zl_eff, zh_eff)]);
                }
            }
        }
    }
    let mut best_d2 = f64::INFINITY;
    let mut best_pt = clipped[0];
    let n = clipped.len();
    for i in 0..n {
        let a = clipped[i];
        let b = clipped[(i + 1) % n];
        let vx = b[0] - a[0];
        let vy = b[1] - a[1];
        let vv = vx * vx + vy * vy;
        let t = if vv > 0.0 { (((xy[0] - a[0]) * vx + (xy[1] - a[1]) * vy) / vv).clamp(0.0, 1.0) } else { 0.0 };
        let q = [a[0] + t * vx, a[1] + t * vy, a[2] + t * (b[2] - a[2])];
        let dx = xy[0] - q[0];
        let dy = xy[1] - q[1];
        let d2 = dx * dx + dy * dy;
        if d2 < best_d2 {
            best_d2 = d2;
            best_pt = q;
        }
    }
    if best_d2 <= r_eff * r_eff {
        Some(best_pt)
    } else {
        None
    }
}

#[inline]
fn support_cylinder(xy: [f64; 2], r: f64, z_lo: f64, z_hi: f64, dir: [f64; 3]) -> [f64; 3] {
    let h = cr_hypot(dir[0], dir[1]);
    let (rx, ry) = if h > 0.0 { (r * dir[0] / h, r * dir[1] / h) } else { (r, 0.0) };
    let z = if dir[2] >= 0.0 { z_hi } else { z_lo };
    [xy[0] + rx, xy[1] + ry, z]
}

#[inline]
fn support_triangle(tri: &MeshTriangle, dir: [f64; 3]) -> [f64; 3] {
    let d0 = dot3(tri.v[0], dir);
    let d1 = dot3(tri.v[1], dir);
    let d2 = dot3(tri.v[2], dir);
    if d0 >= d1 && d0 >= d2 {
        tri.v[0]
    } else if d1 >= d2 {
        tri.v[1]
    } else {
        tri.v[2]
    }
}

#[inline]
fn closest_point_on_cylinder(xy: [f64; 2], r: f64, z_lo: f64, z_hi: f64, q: [f64; 3]) -> [f64; 3] {
    let dx = q[0] - xy[0];
    let dy = q[1] - xy[1];
    let d = cr_hypot(dx, dy);
    let (cx, cy) = if d > r { (xy[0] + dx * (r / d), xy[1] + dy * (r / d)) } else { (q[0], q[1]) };
    [cx, cy, q[2].clamp(z_lo, z_hi)]
}

/// Exact closest point on triangle `tri` to query point `p` (Ericson, Real-Time Collision Detection §5.1.5).
fn closest_point_on_triangle(p: [f64; 3], tri: &MeshTriangle) -> [f64; 3] {
    let a = tri.v[0];
    let b = tri.v[1];
    let c = tri.v[2];
    let ab = sub3(b, a);
    let ac = sub3(c, a);
    let ap = sub3(p, a);
    let d1 = dot3(ab, ap);
    let d2 = dot3(ac, ap);
    if d1 <= 0.0 && d2 <= 0.0 {
        return a;
    }
    let bp = sub3(p, b);
    let d3 = dot3(ab, bp);
    let d4 = dot3(ac, bp);
    if d3 >= 0.0 && d4 <= d3 {
        return b;
    }
    let vc = d1 * d4 - d3 * d2;
    if vc <= 0.0 && d1 >= 0.0 && d3 <= 0.0 {
        let v = d1 / (d1 - d3);
        return add3(a, scale3(ab, v));
    }
    let cp = sub3(p, c);
    let d5 = dot3(ab, cp);
    let d6 = dot3(ac, cp);
    if d6 >= 0.0 && d5 <= d6 {
        return c;
    }
    let vb = d5 * d2 - d1 * d6;
    if vb <= 0.0 && d2 >= 0.0 && d6 <= 0.0 {
        let w = d2 / (d2 - d6);
        return add3(a, scale3(ac, w));
    }
    let va = d3 * d6 - d5 * d4;
    if va <= 0.0 && (d4 - d3) >= 0.0 && (d5 - d6) >= 0.0 {
        let w = (d4 - d3) / ((d4 - d3) + (d5 - d6));
        return add3(b, scale3(sub3(c, b), w));
    }
    let denom = 1.0 / (va + vb + vc);
    let v = vb * denom;
    let w = vc * denom;
    add3(a, add3(scale3(ab, v), scale3(ac, w)))
}

/// Certified Euclidean separation distance `[d_lo, d_hi]` and closest triangle point
/// between vertical cylinder `(xy, r, z_lo, z_hi)` and triangle `tri`.
/// Uses exact slab-clipped intersection first, then alternating/Frank-Wolfe projection
/// with a rigorous dual separating-plane lower bound `d_lo = min_{q in T}(n.q) - max_{c in C}(n.c)`.
fn cylinder_triangle_distance(
    xy: [f64; 2],
    r: f64,
    z_lo: f64,
    z_hi: f64,
    tri: &MeshTriangle,
) -> (CertifiedInterval, [f64; 3]) {
    if let Some(hit) = cylinder_intersects_triangle(xy, r, z_lo, z_hi, tri, 1e-12) {
        return (CertifiedInterval::exact(0.0), hit);
    }
    // Initialize with triangle centroid -> cylinder -> triangle alternating projection + Frank-Wolfe step.
    let c0 = scale3(add3(add3(tri.v[0], tri.v[1]), tri.v[2]), 1.0 / 3.0);
    let mut q_cyl = closest_point_on_cylinder(xy, r, z_lo, z_hi, c0);
    let mut q_tri = closest_point_on_triangle(q_cyl, tri);
    q_cyl = closest_point_on_cylinder(xy, r, z_lo, z_hi, q_tri);
    let mut best_lo = 0.0f64;
    let mut best_hi = norm3(sub3(q_tri, q_cyl));
    let mut best_q = q_tri;

    for _ in 0..MAX_GJK_ITERS {
        let w = sub3(q_tri, q_cyl);
        let d = norm3(w);
        if d < best_hi {
            best_hi = d;
            best_q = q_tri;
        }
        if d <= 1e-14 {
            return (CertifiedInterval { lo: 0.0, hi: d }, best_q);
        }
        let n = scale3(w, 1.0 / d);
        let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
        // Dual separating-plane certificate: for ALL q in T, c in C: ||q - c|| >= n.(q - c) / ||n||.
        let s_t = support_triangle(tri, [-n[0], -n[1], -n[2]]);
        let s_c = support_cylinder(xy, r, z_lo, z_hi, n);
        let scale = norm3(s_t).max(norm3(s_c)).max(1.0);
        let raw_dual = dot3(n, sub3(s_t, s_c)) / n_norm_hi;
        let dual_lo = (raw_dual - 32.0 * f64::EPSILON * scale).max(0.0);
        if dual_lo > best_lo {
            best_lo = dual_lo;
        }
        if best_hi - best_lo <= 1e-11 {
            break;
        }
        // Take the tighter of Frank-Wolfe step and alternating projection step.
        let ap_tri = closest_point_on_triangle(q_cyl, tri);
        let ap_cyl = closest_point_on_cylinder(xy, r, z_lo, z_hi, ap_tri);
        let ap_d = norm3(sub3(ap_tri, ap_cyl));

        let dw = sub3(sub3(s_t, s_c), w);
        let denom = dot3(dw, dw);
        let (fw_tri, fw_cyl, fw_d) = if denom > 1e-24 {
            let alpha = (-dot3(w, dw) / denom).clamp(0.0, 1.0);
            let ft = add3(q_tri, scale3(sub3(s_t, q_tri), alpha));
            let fc = add3(q_cyl, scale3(sub3(s_c, q_cyl), alpha));
            (ft, fc, norm3(sub3(ft, fc)))
        } else {
            (ap_tri, ap_cyl, f64::INFINITY)
        };
        if fw_d < ap_d {
            q_tri = fw_tri;
            q_cyl = fw_cyl;
        } else {
            q_tri = ap_tri;
            q_cyl = ap_cyl;
        }
    }
    let hi_safe = best_hi + 8.0 * f64::EPSILON * best_hi.max(1.0);
    (CertifiedInterval { lo: best_lo.min(hi_safe), hi: hi_safe }, best_q)
}

#[inline]
fn point_aabb_dist_lo(p: [f64; 3], b: &BoundsMm) -> f64 {
    let dx = (b.min[0] - p[0]).max(p[0] - b.max[0]).max(0.0);
    let dy = (b.min[1] - p[1]).max(p[1] - b.max[1]).max(0.0);
    let dz = (b.min[2] - p[2]).max(p[2] - b.max[2]).max(0.0);
    let d = cr_hypot(cr_hypot(dx, dy), dz);
    (d - 8.0 * f64::EPSILON * d.max(1.0)).max(0.0)
}

/// Certified Euclidean distance `[lo, hi]` from a query point `p` to the mesh boundary `dM`,
/// along with the closest boundary point, `face_id`, and `tri_id`.
pub fn point_mesh_distance(p: [f64; 3], mesh: &VerifiedMesh) -> (CertifiedInterval, [f64; 3], u32, u32) {
    let mut best_hi = f64::INFINITY;
    let mut best_pt = [0.0; 3];
    let mut best_face = 0u32;
    let mut best_tri = 0u32;

    let mut stack: Vec<(f64, u32)> = Vec::with_capacity(64);
    stack.push((point_aabb_dist_lo(p, &mesh.nodes[0].aabb), 0));
    while let Some((lb, ni)) = stack.pop() {
        if lb >= best_hi {
            continue;
        }
        let node = &mesh.nodes[ni as usize];
        if node.tri_count > 0 {
            let start = node.first_tri as usize;
            let end = start + node.tri_count as usize;
            for &ti in &mesh.tri_order[start..end] {
                let tri = &mesh.triangles[ti as usize];
                if point_aabb_dist_lo(p, &tri.aabb) >= best_hi {
                    continue;
                }
                let q = closest_point_on_triangle(p, tri);
                let d = norm3(sub3(q, p));
                if d < best_hi {
                    best_hi = d;
                    best_pt = q;
                    best_face = tri.face_id;
                    best_tri = tri.tri_id;
                }
            }
        } else {
            let l_lb = point_aabb_dist_lo(p, &mesh.nodes[node.left as usize].aabb);
            let r_lb = point_aabb_dist_lo(p, &mesh.nodes[node.right as usize].aabb);
            if l_lb < r_lb {
                if r_lb < best_hi {
                    stack.push((r_lb, node.right));
                }
                if l_lb < best_hi {
                    stack.push((l_lb, node.left));
                }
            } else {
                if l_lb < best_hi {
                    stack.push((l_lb, node.left));
                }
                if r_lb < best_hi {
                    stack.push((r_lb, node.right));
                }
            }
        }
    }
    let scale = norm3(p).max(best_hi).max(1.0);
    let guard = 32.0 * f64::EPSILON * scale;
    (
        CertifiedInterval { lo: (best_hi - guard).max(0.0), hi: best_hi + guard },
        best_pt,
        best_face,
        best_tri,
    )
}

/// Static exact signed distance of vertical cylinder `(tip, r, z_off_lo, z_off_hi)` to `VerifiedMesh`:
/// - Positive `[lo, hi]` when strictly separated from the closed solid (Euclidean distance to boundary).
/// - Negative `[-pen_hi, -pen_lo]` when intersecting or contained inside the solid, where true gouge
///   depth is `max_{p in C cap M} dist(p, dM)` (exact for flat faces, vertical walls, arbitrary
///   slopes, concave corners, and deep total containment).
/// Returns `(signed_dist_iv, boundary_contact_pt, interior_witness_pt, face_id, tri_id)`.
/// Does NOT include `eps_chord_mm`; callers widen by `eps_chord_mm`.
pub fn cylinder_mesh_signed_distance(
    tip: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
) -> (CertifiedInterval, [f64; 3], [f64; 3], u32, u32) {
    let xy = [tip[0], tip[1]];
    let z_lo = tip[2] + z_off_lo;
    let z_hi = tip[2] + z_off_hi;
    let h = z_off_hi - z_off_lo;
    let center = [xy[0], xy[1], 0.5 * (z_lo + z_hi)];

    // Conservative outer test (`tol = +1e-12`) for proving separation upper bounds `pen_hi`.
    let intersects_cyl_outer = |r_s: f64, zl_s: f64, zh_s: f64, buf: &mut Vec<u32>| -> Option<([f64; 3], u32, u32)> {
        if r_s < 0.0 || zh_s < zl_s {
            return None;
        }
        let query = BoundsMm {
            min: [xy[0] - r_s - 1e-9, xy[1] - r_s - 1e-9, zl_s - 1e-9],
            max: [xy[0] + r_s + 1e-9, xy[1] + r_s + 1e-9, zh_s + 1e-9],
        };
        mesh.query_aabb(&query, buf);
        for &ti in buf.iter() {
            let tri = &mesh.triangles[ti as usize];
            if let Some(hit) = cylinder_intersects_triangle(xy, r_s, zl_s, zh_s, tri, 1e-12) {
                return Some((hit, tri.face_id, tri.tri_id));
            }
        }
        let c = [xy[0], xy[1], 0.5 * (zl_s + zh_s)];
        if mesh.contains_point(c) {
            return Some((c, 0, 0));
        }
        None
    };

    let mut cand = Vec::with_capacity(32);
    if let Some((mut hit_pt, mut hit_face, mut hit_tri)) = intersects_cyl_outer(radius, z_lo, z_hi, &mut cand) {
        // 1. Certified lower bound `pen_lo`: exhibit a concrete point `p_w in C cap M` and
        //    compute its exact BVH Euclidean distance to `dM`.
        let mut best_pen_lo = 0.0f64;
        let mut best_interior = hit_pt;
        let mut eval_witness_pt = |p: [f64; 3]| {
            // Clamp strictly inside the cylinder so `p in C` is unconditionally guaranteed.
            let dx = p[0] - xy[0];
            let dy = p[1] - xy[1];
            let d_xy = cr_hypot(dx, dy);
            let (px, py) = if d_xy > radius {
                (xy[0] + dx * (radius / d_xy), xy[1] + dy * (radius / d_xy))
            } else {
                (p[0], p[1])
            };
            let q = [px, py, p[2].clamp(z_lo, z_hi)];
            if mesh.contains_point(q) {
                let (d_iv, b_pt, fid, tid) = point_mesh_distance(q, mesh);
                if d_iv.lo > best_pen_lo {
                    best_pen_lo = d_iv.lo;
                    best_interior = q;
                    hit_pt = b_pt;
                    hit_face = fid;
                    hit_tri = tid;
                }
            }
        };

        // Test cylinder center (exact for total containment) plus bottom/top axis points.
        eval_witness_pt(center);
        eval_witness_pt([xy[0], xy[1], z_lo]);
        eval_witness_pt([xy[0], xy[1], z_hi]);

        // Test deepest support point of `C` opposite every overlapping triangle's outward normal.
        let query = BoundsMm {
            min: [xy[0] - radius - 1e-9, xy[1] - radius - 1e-9, z_lo - 1e-9],
            max: [xy[0] + radius + 1e-9, xy[1] + radius + 1e-9, z_hi + 1e-9],
        };
        mesh.query_aabb(&query, &mut cand);
        for &ti in &cand {
            let tri = &mesh.triangles[ti as usize];
            let Some(tri_hit) = cylinder_intersects_triangle(xy, radius, z_lo, z_hi, tri, 1e-12) else {
                continue;
            };
            let neg_n = [-tri.normal[0], -tri.normal[1], -tri.normal[2]];
            let mut sup = support_cylinder(xy, radius, z_lo, z_hi, neg_n);
            // For nearly vertical walls (|nz| < 1e-6), keep Z at the clipped contact Z so the
            // support point stays vertically aligned with the wall face.
            if tri.normal[2].abs() < 1e-6 {
                sup[2] = tri_hit[2].clamp(z_lo, z_hi);
            }
            eval_witness_pt(sup);
            // Probe midpoint between contact and support (catches thin walls / concave corners).
            eval_witness_pt(scale3(add3(tri_hit, sup), 0.5));
            // Probe inward along -n from contact.
            let depth_est = dot3(sub3(tri_hit, sup), tri.normal).max(0.0);
            if depth_est > 0.0 {
                eval_witness_pt(add3(tri_hit, scale3(neg_n, 0.999 * depth_est)));
            }
            // Probe cylinder rim toward triangle centroid & through `tri_hit` (exact for
            // overhanging edges and 3D corners where cylinder center lies outside solid XY).
            let tri_centroid = scale3(add3(add3(tri.v[0], tri.v[1]), tri.v[2]), 1.0 / 3.0);
            for target_xy in [[tri_centroid[0], tri_centroid[1]], [tri_hit[0], tri_hit[1]]] {
                let dx = target_xy[0] - xy[0];
                let dy = target_xy[1] - xy[1];
                let d_xy = cr_hypot(dx, dy);
                let rim = if d_xy > 1e-12 {
                    [xy[0] + radius * dx / d_xy, xy[1] + radius * dy / d_xy]
                } else {
                    xy
                };
                for z_cand in [z_lo, z_hi, tri_hit[2].clamp(z_lo, z_hi)] {
                    eval_witness_pt([rim[0], rim[1], z_cand]);
                    eval_witness_pt([0.5 * (tri_hit[0] + rim[0]), 0.5 * (tri_hit[1] + rim[1]), z_cand]);
                }
            }
        }

        // 2. Certified upper bound `pen_hi`: combine pure axial, pure radial, and combined
        //    shrunk-cylinder bisection (`min(d_z, d_r, sqrt(2)*d_both)`), which is exact (1.0x)
        //    on flat faces (0 deg), vertical walls (90 deg), and 45 deg slopes, and strictly sound
        //    at every angle and under deep containment.
        let bisect_disjoint = |max_d: f64, mode: u8, buf: &mut Vec<u32>| -> Option<f64> {
            if max_d <= 0.0 {
                return None;
            }
            let test = |d: f64, buf: &mut Vec<u32>| -> bool {
                let (r_s, zl_s, zh_s) = match mode {
                    0 => (radius, z_lo + d, z_hi - d),     // pure axial
                    1 => (radius - d, z_lo, z_hi),         // pure radial
                    _ => (radius - d, z_lo + d, z_hi - d), // combined
                };
                intersects_cyl_outer(r_s, zl_s, zh_s, buf).is_some()
            };
            if test(max_d, buf) {
                return None;
            }
            let mut lo = 0.0f64;
            let mut hi = max_d;
            for _ in 0..44 {
                if hi - lo <= 1e-12 {
                    break;
                }
                let mid = 0.5 * (lo + hi);
                if test(mid, buf) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            Some(hi)
        };

        let mut best_pen_hi = f64::INFINITY;
        if let Some(dz) = bisect_disjoint(0.5 * h, 0, &mut cand) {
            best_pen_hi = best_pen_hi.min(dz);
        }
        if let Some(dr) = bisect_disjoint(radius, 1, &mut cand) {
            best_pen_hi = best_pen_hi.min(dr);
        }
        if let Some(db) = bisect_disjoint(radius.min(0.5 * h), 2, &mut cand) {
            best_pen_hi = best_pen_hi.min(std::f64::consts::SQRT_2 * db);
        }
        if !best_pen_hi.is_finite() {
            // Cylinder is buried so deeply that its center is still inside M.
            // Every point of C is within `hypot(r, h/2)` of `center`.
            let (cd, b_pt, fid, tid) = point_mesh_distance(center, mesh);
            if mesh.contains_point(center) && cd.lo > best_pen_lo {
                best_pen_lo = cd.lo;
                best_interior = center;
                hit_pt = b_pt;
                hit_face = fid;
                hit_tri = tid;
            }
            best_pen_hi = cd.hi + cr_hypot(radius, 0.5 * h);
        }
        best_pen_hi = best_pen_hi.max(best_pen_lo);
        return (
            CertifiedInterval { lo: -best_pen_hi, hi: -best_pen_lo },
            hit_pt,
            best_interior,
            hit_face,
            hit_tri,
        );
    }

    // Separated: BVH best-first distance search using cylinder-vs-AABB lower bound pruning.
    let cyl = CylinderSpec {
        radius,
        z_off_lo,
        z_off_hi,
        component: ToolComponent::CuttingFlute,
        flute_length_for_label: None,
    };
    let tip_iv = [Iv::point(tip[0]), Iv::point(tip[1]), Iv::point(tip[2])];
    let mut best_hi = f64::INFINITY;
    let mut best_lo = f64::INFINITY;
    let mut best_pt = [0.0; 3];
    let mut best_face = 0u32;
    let mut best_tri = 0u32;

    let mut stack: Vec<(f64, u32)> = Vec::with_capacity(64);
    let root_lb = cylinder_box_signed_clearance_iv(tip_iv, cyl, &mesh.nodes[0].aabb).lo.max(0.0);
    stack.push((root_lb, 0));

    while let Some((lb, ni)) = stack.pop() {
        if lb >= best_hi {
            continue;
        }
        let node = &mesh.nodes[ni as usize];
        if node.tri_count > 0 {
            let start = node.first_tri as usize;
            let end = start + node.tri_count as usize;
            for &ti in &mesh.tri_order[start..end] {
                let tri = &mesh.triangles[ti as usize];
                let t_lb = cylinder_box_signed_clearance_iv(tip_iv, cyl, &tri.aabb).lo.max(0.0);
                if t_lb >= best_hi {
                    continue;
                }
                let (d_iv, pt) = cylinder_triangle_distance(xy, radius, z_lo, z_hi, tri);
                if d_iv.hi < best_hi {
                    best_hi = d_iv.hi;
                    best_pt = pt;
                    best_face = tri.face_id;
                    best_tri = tri.tri_id;
                }
                best_lo = best_lo.min(d_iv.lo);
            }
        } else {
            let l_lb = cylinder_box_signed_clearance_iv(tip_iv, cyl, &mesh.nodes[node.left as usize].aabb)
                .lo
                .max(0.0);
            let r_lb = cylinder_box_signed_clearance_iv(tip_iv, cyl, &mesh.nodes[node.right as usize].aabb)
                .lo
                .max(0.0);
            // Push farther child first so closer child is popped first.
            if l_lb < r_lb {
                if r_lb < best_hi {
                    stack.push((r_lb, node.right));
                }
                if l_lb < best_hi {
                    stack.push((l_lb, node.left));
                }
            } else {
                if l_lb < best_hi {
                    stack.push((l_lb, node.left));
                }
                if r_lb < best_hi {
                    stack.push((r_lb, node.right));
                }
            }
        }
    }
    let lo_final = best_lo.min(best_hi).max(0.0);
    (CertifiedInterval { lo: lo_final, hi: best_hi }, best_pt, center, best_face, best_tri)
}

#[inline]
fn support_swept_cyl(
    a: [f64; 3],
    b: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    dir: [f64; 3],
) -> [f64; 3] {
    let p = if dot3(a, dir) >= dot3(b, dir) { a } else { b };
    support_cylinder([p[0], p[1]], r, p[2] + z_off_lo, p[2] + z_off_hi, dir)
}

/// Certified separating-plane test between convex linear-swept vertical cylinder
/// `S = [a, b] (+) (D(0, r) x [z_off_lo, z_off_hi])` and triangle `tri`.
/// Returns `true` ONLY when a rigorous dual separating plane proves `S cap tri = empty`.
fn swept_linear_cylinder_triangle_separated(
    a: [f64; 3],
    b: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    tri: &MeshTriangle,
) -> bool {
    let check_dir = |raw_n: [f64; 3]| -> bool {
        let len = norm3(raw_n);
        if !len.is_finite() || len <= 1e-15 {
            return false;
        }
        let n = scale3(raw_n, 1.0 / len);
        let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
        let s_t = support_triangle(tri, [-n[0], -n[1], -n[2]]);
        let s_s = support_swept_cyl(a, b, r, z_off_lo, z_off_hi, n);
        let scale = norm3(s_t).max(norm3(s_s)).max(1.0);
        let dual_lo = dot3(n, sub3(s_t, s_s)) / n_norm_hi - 32.0 * f64::EPSILON * scale;
        dual_lo > 0.0
    };

    // Fast path: triangle face normal (certifies flat faces, vertical walls, and slopes in 1 step).
    if check_dir([-tri.normal[0], -tri.normal[1], -tri.normal[2]]) || check_dir(tri.normal) {
        return true;
    }

    // Frank-Wolfe dual separating-plane search on convex `T x S`.
    let mut q_t = scale3(add3(add3(tri.v[0], tri.v[1]), tri.v[2]), 1.0 / 3.0);
    let mid = scale3(add3(a, b), 0.5);
    let mut q_s = [mid[0], mid[1], mid[2] + 0.5 * (z_off_lo + z_off_hi)];
    for _ in 0..MAX_GJK_ITERS {
        let w = sub3(q_t, q_s);
        let d = norm3(w);
        if d <= 1e-14 {
            return false;
        }
        let n = scale3(w, 1.0 / d);
        let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
        let s_t = support_triangle(tri, [-n[0], -n[1], -n[2]]);
        let s_s = support_swept_cyl(a, b, r, z_off_lo, z_off_hi, n);
        let scale = norm3(s_t).max(norm3(s_s)).max(1.0);
        let dual_lo = dot3(n, sub3(s_t, s_s)) / n_norm_hi - 32.0 * f64::EPSILON * scale;
        if dual_lo > 0.0 {
            return true;
        }
        let dw = sub3(sub3(s_t, s_s), w);
        let denom = dot3(dw, dw);
        if denom <= 1e-24 {
            break;
        }
        let alpha = (-dot3(w, dw) / denom).clamp(0.0, 1.0);
        if alpha <= 1e-12 {
            break;
        }
        q_t = add3(q_t, scale3(sub3(s_t, q_t), alpha));
        q_s = add3(q_s, scale3(sub3(s_s, q_s), alpha));
    }
    false
}

/// Certified proof that the entire connected convex swept cylinder
/// `S = [a, b] (+) (D(0, r) x [z_off_lo, z_off_hi])` is strictly disjoint from closed solid `mesh`.
fn swept_linear_cylinder_mesh_separated(
    a: [f64; 3],
    b: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
    cand_buf: &mut Vec<u32>,
) -> bool {
    if r < 0.0 || z_off_hi < z_off_lo {
        return false;
    }
    let query = BoundsMm {
        min: [
            a[0].min(b[0]) - r - 1e-9,
            a[1].min(b[1]) - r - 1e-9,
            a[2].min(b[2]) + z_off_lo - 1e-9,
        ],
        max: [
            a[0].max(b[0]) + r + 1e-9,
            a[1].max(b[1]) + r + 1e-9,
            a[2].max(b[2]) + z_off_hi + 1e-9,
        ],
    };
    if !aabb_overlaps(&query, &mesh.bounds_mm) {
        return true;
    }
    mesh.query_aabb(&query, cand_buf);
    for &ti in cand_buf.iter() {
        let tri = &mesh.triangles[ti as usize];
        if !swept_linear_cylinder_triangle_separated(a, b, r, z_off_lo, z_off_hi, tri) {
            return false;
        }
    }
    // Since S is connected and S cap dM = empty, testing one point of S settles total containment.
    let probe = [a[0], a[1], a[2] + 0.5 * (z_off_lo + z_off_hi)];
    !mesh.contains_point(probe)
}

/// Certified upper bound on `sup_{t in [0,1]} gouge(C(t), mesh)` along linear segment `[a, b]`
/// when the swept penetration stays within `budget >= 0.0`, returning `Some(pen_hi <= budget)`.
fn swept_linear_penetration_upper_bound(
    a: [f64; 3],
    b: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
    budget: f64,
    cand_buf: &mut Vec<u32>,
) -> Option<f64> {
    if !budget.is_finite() || budget <= 0.0 {
        return None;
    }
    let h = z_off_hi - z_off_lo;
    let test_mode = |mode: u8, d: f64, buf: &mut Vec<u32>| -> bool {
        match mode {
            0 => {
                if d >= 0.5 * h {
                    return false;
                }
                swept_linear_cylinder_mesh_separated(a, b, radius, z_off_lo + d, z_off_hi - d, mesh, buf)
            }
            1 => {
                if d >= radius {
                    return false;
                }
                swept_linear_cylinder_mesh_separated(a, b, radius - d, z_off_lo, z_off_hi, mesh, buf)
            }
            _ => {
                let ds = d / std::f64::consts::SQRT_2;
                if ds >= radius || ds >= 0.5 * h {
                    return false;
                }
                swept_linear_cylinder_mesh_separated(a, b, radius - ds, z_off_lo + ds, z_off_hi - ds, mesh, buf)
            }
        }
    };
    for mode in [0u8, 1u8, 2u8] {
        if test_mode(mode, budget, cand_buf) {
            // Tighten the reported upper bound with a few fast bisection steps.
            let mut lo = 0.0f64;
            let mut hi = budget;
            for _ in 0..14 {
                let mid = 0.5 * (lo + hi);
                if hi - lo <= 1e-4 {
                    break;
                }
                if test_mode(mode, mid, cand_buf) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            return Some(hi);
        }
    }
    None
}

/// Independently recheck a `MeshContactWitness` directly against `mesh` + `eps_chord_mm`:
/// verifies (1) `interior_point_setup_mm` lies inside the tool cylinder at `tip_setup_mm`,
/// (2) exact solid-angle winding number places `interior_point_setup_mm` strictly inside `mesh`,
/// and (3) exact BVH Euclidean distance from `interior_point_setup_mm` to `dM` minus `eps_chord_mm`
/// strictly exceeds `max_gouge_mm`.
pub fn recheck_mesh_witness(
    witness: &MeshContactWitness,
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
    max_gouge_mm: f64,
) -> bool {
    let p = witness.interior_point_setup_mm;
    let tip = witness.tip_setup_mm;
    if !p.iter().all(|c| c.is_finite()) || !tip.iter().all(|c| c.is_finite()) {
        return false;
    }
    let d_xy = cr_hypot(p[0] - tip[0], p[1] - tip[1]);
    let z_lo = tip[2] + z_off_lo;
    let z_hi = tip[2] + z_off_hi;
    let geom_guard = 1e-9 * radius.max(1.0);
    if d_xy > radius + geom_guard || p[2] < z_lo - geom_guard || p[2] > z_hi + geom_guard {
        return false;
    }
    if mesh.winding_number(p) <= 0.75 {
        return false;
    }
    let (d_iv, _, _, _) = point_mesh_distance(p, mesh);
    let pen_lo = (d_iv.lo - mesh.reference.eps_chord_mm).max(0.0);
    pen_lo > max_gouge_mm
}

/// Continuous analytical branch-and-bound swept-vertical-cylinder penetration verifier
/// against a `VerifiedMesh` (with explicit `eps_chord_mm` budget and witness recheck).
/// Works for both linear moves (`arc == None`) and analytic helical arcs (`arc == Some(...)`).
pub fn swept_cylinder_mesh_penetration(
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    arc: Option<&ArcGeometry>,
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    component: ToolComponent,
    mesh: &VerifiedMesh,
    max_gouge_mm: f64,
) -> MeshSweepReport {
    let eps_c = mesh.reference.eps_chord_mm;
    let point_at_u = |u: f64| -> [f64; 3] {
        if let Some(a) = arc {
            if u == 0.0 {
                start_mm
            } else if u == 1.0 {
                end_mm
            } else {
                a.point_at(u)
            }
        } else {
            tip_at(start_mm, end_mm, u)
        }
    };
    let half_disp = |u0: f64, u1: f64| -> f64 {
        if let Some(a) = arc {
            let dtheta = (a.sweep_rad * (u1 - u0)).abs();
            let dz = ((a.z1_mm - a.z0_mm) * (u1 - u0)).abs();
            let xy = 2.0 * a.radius_mm * cr_sin(0.25 * dtheta);
            cr_hypot(xy, 0.5 * dz) + a.radius_mismatch_mm + 16.0 * f64::EPSILON * a.radius_mm.max(1.0)
        } else {
            let p0 = tip_at(start_mm, end_mm, u0);
            let p1 = tip_at(start_mm, end_mm, u1);
            let d = norm3(sub3(p1, p0));
            0.5 * d + 16.0 * f64::EPSILON * d.max(1.0)
        }
    };

    // Fast swept-AABB broad-phase against mesh root AABB.
    let (seg_min, seg_max) = if let Some(a) = arc {
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for axis in 0..3 {
            let ext = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, axis);
            lo[axis] = ext.min_mm.lo;
            hi[axis] = ext.max_mm.hi;
        }
        (lo, hi)
    } else {
        (
            [start_mm[0].min(end_mm[0]), start_mm[1].min(end_mm[1]), start_mm[2].min(end_mm[2])],
            [start_mm[0].max(end_mm[0]), start_mm[1].max(end_mm[1]), start_mm[2].max(end_mm[2])],
        )
    };
    let swept_aabb = BoundsMm {
        min: [seg_min[0] - radius - eps_c, seg_min[1] - radius - eps_c, seg_min[2] + z_off_lo - eps_c],
        max: [seg_max[0] + radius + eps_c, seg_max[1] + radius + eps_c, seg_max[2] + z_off_hi + eps_c],
    };
    if !aabb_overlaps(&swept_aabb, &mesh.bounds_mm) {
        return MeshSweepReport {
            verdict: BoundVerdict::Safe,
            interval_mm: CertifiedInterval::exact(0.0),
            witness: None,
        };
    }

    struct BestMeshPen {
        pen_lo: f64,
        pen_hi_at_w: f64,
        u: f64,
        tip: [f64; 3],
        contact: [f64; 3],
        interior: [f64; 3],
        face_id: u32,
        tri_id: u32,
    }
    let mut best = BestMeshPen {
        pen_lo: 0.0,
        pen_hi_at_w: 0.0,
        u: 0.0,
        tip: start_mm,
        contact: [0.0; 3],
        interior: start_mm,
        face_id: 0,
        tri_id: 0,
    };

    let arc_dr = arc.map_or(0.0, |a| a.radius_mismatch_mm);
    let eval_at = |u: f64, best: &mut BestMeshPen| -> CertifiedInterval {
        let tip = point_at_u(u);
        let (s_iv, contact, interior, fid, tid) =
            cylinder_mesh_signed_distance(tip, radius, z_off_lo, z_off_hi, mesh);
        let pt_dr = if u > 0.0 && u < 1.0 { arc_dr } else { 0.0 };
        let p_lo = (-s_iv.hi - eps_c - pt_dr).max(0.0);
        let p_hi = (-s_iv.lo + eps_c + pt_dr).max(0.0);
        if p_lo > best.pen_lo || (p_lo == best.pen_lo && p_hi > best.pen_hi_at_w) {
            best.pen_lo = p_lo;
            best.pen_hi_at_w = p_hi;
            best.u = u;
            best.tip = tip;
            best.contact = contact;
            best.interior = interior;
            best.face_id = fid;
            best.tri_id = tid;
        }
        s_iv
    };

    // Initial pieces (<= PI/2 per arc piece, or 1 piece for linear).
    let init_n = match arc {
        Some(a) => ((a.sweep_rad.abs() / FRAC_PI_2).ceil() as usize).max(1),
        None => 1,
    };
    eval_at(0.0, &mut best);
    eval_at(1.0, &mut best);

    let mut cand_buf = Vec::with_capacity(64);
    let chord_err_of = |u0: f64, u1: f64| -> f64 {
        if let Some(a) = arc {
            let dtheta = (a.sweep_rad * (u1 - u0)).abs();
            0.125 * a.radius_mm * dtheta * dtheta
                + a.radius_mismatch_mm
                + 16.0 * f64::EPSILON * a.radius_mm.max(1.0)
        } else {
            0.0
        }
    };

    let bound_subsegment_hi = |u0: f64, u1: f64, best: &mut BestMeshPen, cand_buf: &mut Vec<u32>| -> f64 {
        let um = 0.5 * (u0 + u1);
        let s_iv = eval_at(um, best);
        let rho = half_disp(u0, u1);
        let mut pen_hi = (-s_iv.lo + eps_c + rho).max(0.0);
        // Exact convex swept-linear separating-plane bound: certifies long grazing linear passes
        // in O(1) and accelerates curved arcs quadratically via chord error `R*dtheta^2/8`.
        // When `best.pen_hi_at_w > max_gouge_mm`, `Safe` is already impossible; testing the
        // straddle ceiling `max_gouge_mm + eps_c - c_err` also certifies `Unknown` in O(1) whenever
        // no point on the segment can achieve `pen_lo > max_gouge_mm`.
        if pen_hi > max_gouge_mm {
            let c_err = chord_err_of(u0, u1);
            let target_budget = if best.pen_hi_at_w > max_gouge_mm {
                (max_gouge_mm + eps_c - c_err - 1e-6).max(0.0)
            } else {
                (max_gouge_mm - eps_c - c_err).max(0.0)
            };
            if target_budget > 0.0 {
                let p0 = point_at_u(u0);
                let p1 = point_at_u(u1);
                if let Some(lin_hi) = swept_linear_penetration_upper_bound(
                    p0, p1, radius, z_off_lo, z_off_hi, mesh, target_budget, cand_buf,
                ) {
                    pen_hi = pen_hi.min((lin_hi + eps_c + c_err).max(0.0));
                }
            }
        }
        pen_hi
    };

    let mut stack: Vec<(f64, f64, f64, u32)> = Vec::with_capacity(64);
    for i in 0..init_n {
        let u0 = i as f64 / init_n as f64;
        let u1 = (i + 1) as f64 / init_n as f64;
        let pen_hi = bound_subsegment_hi(u0, u1, &mut best, &mut cand_buf);
        stack.push((pen_hi, u0, u1, 0));
    }

    let mut unrefined_hi = best.pen_lo;
    let mut steps = 0usize;
    while steps < MAX_MESH_SWEEP_STEPS {
        if best.pen_lo > max_gouge_mm {
            break;
        }
        let Some((idx, &(top_hi, u0, u1, depth))) =
            stack.iter().enumerate().max_by(|(_, a), (_, b)| a.0.total_cmp(&b.0))
        else {
            break;
        };
        let current_hi = top_hi.max(unrefined_hi);
        if current_hi <= max_gouge_mm && (current_hi - best.pen_lo <= 1e-3 || steps >= 32) {
            break;
        }
        // Safe is already ruled out (`best.pen_hi_at_w > max_gouge_mm`) and no point can reach
        // `pen_lo > max_gouge_mm` (`current_hi < max_gouge_mm + 2*eps_c`) -> certified Unknown.
        if best.pen_hi_at_w > max_gouge_mm && current_hi < max_gouge_mm + 2.0 * eps_c - 1e-9 {
            break;
        }
        if top_hi <= best.pen_lo {
            break;
        }
        stack.swap_remove(idx);
        let um = 0.5 * (u0 + u1);
        if depth >= MAX_MESH_SWEEP_DEPTH || um <= u0 || um >= u1 {
            unrefined_hi = unrefined_hi.max(top_hi);
            continue;
        }
        steps += 1;
        for (a_u, b_u) in [(u0, um), (um, u1)] {
            let sub_hi = bound_subsegment_hi(a_u, b_u, &mut best, &mut cand_buf);
            if sub_hi > best.pen_lo && sub_hi > max_gouge_mm * 0.5 {
                stack.push((sub_hi, a_u, b_u, depth + 1));
            } else {
                unrefined_hi = unrefined_hi.max(sub_hi);
            }
        }
    }

    let mut global_hi = unrefined_hi.max(best.pen_lo).max(best.pen_hi_at_w);
    for &(hi, _, _, _) in &stack {
        global_hi = global_hi.max(hi);
    }
    let interval = CertifiedInterval { lo: best.pen_lo, hi: global_hi };
    let mut verdict = classify_penetration_bound(interval, max_gouge_mm);
    let witness = if verdict == BoundVerdict::Violated || best.pen_lo > 0.0 || best.pen_hi_at_w > 0.0 {
        let w = MeshContactWitness {
            t: best.u,
            tip_setup_mm: best.tip,
            contact_setup_mm: best.contact,
            interior_point_setup_mm: best.interior,
            face_id: best.face_id,
            tri_id: best.tri_id,
            lo_mm: best.pen_lo,
            hi_mm: best.pen_hi_at_w.max(best.pen_lo),
            eps_chord_mm: eps_c,
            component: component.as_str().to_owned(),
        };
        // Independently recheck any violation witness before certifying Violated.
        if verdict == BoundVerdict::Violated
            && !recheck_mesh_witness(&w, radius, z_off_lo, z_off_hi, mesh, max_gouge_mm)
        {
            verdict = BoundVerdict::Unknown;
        }
        Some(w)
    } else {
        None
    };

    MeshSweepReport { verdict, interval_mm: interval, witness }
}

#[inline]
fn support_box_cyl(
    b_min: [f64; 3],
    b_max: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    dir: [f64; 3],
) -> [f64; 3] {
    let p = [
        if dir[0] >= 0.0 { b_max[0] } else { b_min[0] },
        if dir[1] >= 0.0 { b_max[1] } else { b_min[1] },
        if dir[2] >= 0.0 { b_max[2] } else { b_min[2] },
    ];
    support_cylinder([p[0], p[1]], r, p[2] + z_off_lo, p[2] + z_off_hi, dir)
}

/// Certified separating-plane test between convex 3D rapid-box swept cylinder
/// `B = [b_min, b_max] (+) (D(0, r) x [z_off_lo, z_off_hi])` and triangle `tri`.
/// Returns `true` ONLY when a rigorous dual separating plane proves `B cap tri = empty`.
fn rapid_box_cylinder_triangle_separated(
    b_min: [f64; 3],
    b_max: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    tri: &MeshTriangle,
) -> bool {
    let check_dir = |raw_n: [f64; 3]| -> bool {
        let len = norm3(raw_n);
        if !len.is_finite() || len <= 1e-15 {
            return false;
        }
        let n = scale3(raw_n, 1.0 / len);
        let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
        let s_t = support_triangle(tri, [-n[0], -n[1], -n[2]]);
        let s_s = support_box_cyl(b_min, b_max, r, z_off_lo, z_off_hi, n);
        let scale = norm3(s_t).max(norm3(s_s)).max(1.0);
        let dual_lo = dot3(n, sub3(s_t, s_s)) / n_norm_hi - 32.0 * f64::EPSILON * scale;
        dual_lo > 0.0
    };

    if check_dir([-tri.normal[0], -tri.normal[1], -tri.normal[2]]) || check_dir(tri.normal) {
        return true;
    }

    let mut q_t = scale3(add3(add3(tri.v[0], tri.v[1]), tri.v[2]), 1.0 / 3.0);
    let mid = scale3(add3(b_min, b_max), 0.5);
    let mut q_s = [mid[0], mid[1], mid[2] + 0.5 * (z_off_lo + z_off_hi)];
    for _ in 0..MAX_GJK_ITERS {
        let w = sub3(q_t, q_s);
        let d = norm3(w);
        if d <= 1e-14 {
            return false;
        }
        let n = scale3(w, 1.0 / d);
        let n_norm_hi = norm3(n) + 4.0 * f64::EPSILON;
        let s_t = support_triangle(tri, [-n[0], -n[1], -n[2]]);
        let s_s = support_box_cyl(b_min, b_max, r, z_off_lo, z_off_hi, n);
        let scale = norm3(s_t).max(norm3(s_s)).max(1.0);
        let dual_lo = dot3(n, sub3(s_t, s_s)) / n_norm_hi - 32.0 * f64::EPSILON * scale;
        if dual_lo > 0.0 {
            return true;
        }
        let dw = sub3(sub3(s_t, s_s), w);
        let denom = dot3(dw, dw);
        if denom <= 1e-24 {
            break;
        }
        let alpha = (-dot3(w, dw) / denom).clamp(0.0, 1.0);
        if alpha <= 1e-12 {
            break;
        }
        q_t = add3(q_t, scale3(sub3(s_t, q_t), alpha));
        q_s = add3(q_s, scale3(sub3(s_s, q_s), alpha));
    }
    false
}

/// Certified proof that the entire connected convex 3D rapid-box swept cylinder
/// `B = [b_min, b_max] (+) (D(0, r) x [z_off_lo, z_off_hi])` is strictly disjoint from `mesh`.
fn rapid_box_cylinder_mesh_separated(
    b_min: [f64; 3],
    b_max: [f64; 3],
    r: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
    cand_buf: &mut Vec<u32>,
) -> bool {
    if r < 0.0 || z_off_hi < z_off_lo {
        return false;
    }
    let query = BoundsMm {
        min: [b_min[0] - r - 1e-9, b_min[1] - r - 1e-9, b_min[2] + z_off_lo - 1e-9],
        max: [b_max[0] + r + 1e-9, b_max[1] + r + 1e-9, b_max[2] + z_off_hi + 1e-9],
    };
    if !aabb_overlaps(&query, &mesh.bounds_mm) {
        return true;
    }
    mesh.query_aabb(&query, cand_buf);
    for &ti in cand_buf.iter() {
        let tri = &mesh.triangles[ti as usize];
        if !rapid_box_cylinder_triangle_separated(b_min, b_max, r, z_off_lo, z_off_hi, tri) {
            return false;
        }
    }
    let probe = [
        0.5 * (b_min[0] + b_max[0]),
        0.5 * (b_min[1] + b_max[1]),
        0.5 * (b_min[2] + b_max[2]) + 0.5 * (z_off_lo + z_off_hi),
    ];
    !mesh.contains_point(probe)
}

/// Certified upper bound on `sup_{p in [b_min, b_max]} gouge(C(p), mesh)` when penetration
/// stays within `budget > 0.0`, returning `Some(pen_hi <= budget)`.
fn rapid_box_penetration_upper_bound(
    b_min: [f64; 3],
    b_max: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    mesh: &VerifiedMesh,
    budget: f64,
    cand_buf: &mut Vec<u32>,
) -> Option<f64> {
    if !budget.is_finite() || budget <= 0.0 {
        return None;
    }
    let h = z_off_hi - z_off_lo;
    let test_mode = |mode: u8, d: f64, buf: &mut Vec<u32>| -> bool {
        match mode {
            0 => {
                if d >= 0.5 * h {
                    return false;
                }
                rapid_box_cylinder_mesh_separated(b_min, b_max, radius, z_off_lo + d, z_off_hi - d, mesh, buf)
            }
            1 => {
                if d >= radius {
                    return false;
                }
                rapid_box_cylinder_mesh_separated(b_min, b_max, radius - d, z_off_lo, z_off_hi, mesh, buf)
            }
            _ => {
                let ds = d / std::f64::consts::SQRT_2;
                if ds >= radius || ds >= 0.5 * h {
                    return false;
                }
                rapid_box_cylinder_mesh_separated(
                    b_min,
                    b_max,
                    radius - ds,
                    z_off_lo + ds,
                    z_off_hi - ds,
                    mesh,
                    buf,
                )
            }
        }
    };
    for mode in [0u8, 1u8, 2u8] {
        if test_mode(mode, budget, cand_buf) {
            let mut lo = 0.0f64;
            let mut hi = budget;
            for _ in 0..12 {
                let mid = 0.5 * (lo + hi);
                if hi - lo <= 1e-4 {
                    break;
                }
                if test_mode(mode, mid, cand_buf) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            return Some(hi);
        }
    }
    None
}

/// Dual straight + dog-leg `G0` rapid penetration verifier against a `VerifiedMesh` (`Fanuc` / `Haas`):
/// Checks (1) straight chord `a -> b`, (2) canonical equal-speed dog-leg polyline, (3) all 6 axis-order
/// boundary polylines of `R_ab`, AND (4) the exact entire 3D rapid box `R_ab (+) C` (with triangle-guided
/// interior witness probing and 3D box branch-and-bound + independent witness recheck).
pub fn swept_cylinder_mesh_dog_leg_penetration(
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    radius: f64,
    z_off_lo: f64,
    z_off_hi: f64,
    component: ToolComponent,
    mesh: &VerifiedMesh,
    max_gouge_mm: f64,
) -> MeshSweepReport {
    let eps_c = mesh.reference.eps_chord_mm;
    let r_min = [
        start_mm[0].min(end_mm[0]),
        start_mm[1].min(end_mm[1]),
        start_mm[2].min(end_mm[2]),
    ];
    let r_max = [
        start_mm[0].max(end_mm[0]),
        start_mm[1].max(end_mm[1]),
        start_mm[2].max(end_mm[2]),
    ];

    // Fast broad-phase against mesh AABB.
    let rapid_aabb = BoundsMm {
        min: [r_min[0] - radius - eps_c, r_min[1] - radius - eps_c, r_min[2] + z_off_lo - eps_c],
        max: [r_max[0] + radius + eps_c, r_max[1] + radius + eps_c, r_max[2] + z_off_hi + eps_c],
    };
    if !aabb_overlaps(&rapid_aabb, &mesh.bounds_mm) {
        return MeshSweepReport {
            verdict: BoundVerdict::Safe,
            interval_mm: CertifiedInterval::exact(0.0),
            witness: None,
        };
    }

    // 1. Check straight chord `a -> b`.
    let straight = swept_cylinder_mesh_penetration(
        start_mm,
        end_mm,
        None,
        radius,
        z_off_lo,
        z_off_hi,
        component,
        mesh,
        max_gouge_mm,
    );
    if straight.verdict == BoundVerdict::Violated {
        return straight;
    }

    // 2. Check canonical equal-speed Fanuc/Haas dog-leg polyline.
    let poly = super::dialect::equal_speed_dog_leg_polyline(start_mm, end_mm);
    for seg in poly.windows(2) {
        let rep = swept_cylinder_mesh_penetration(
            seg[0],
            seg[1],
            None,
            radius,
            z_off_lo,
            z_off_hi,
            component,
            mesh,
            max_gouge_mm,
        );
        if rep.verdict == BoundVerdict::Violated {
            return rep;
        }
    }

    // 3. Check all axis-order boundary polylines of `R_ab` (catches corner/edge collisions directly).
    const PERMS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for perm in PERMS {
        let mut cur = start_mm;
        for ax in perm {
            if cur[ax] != end_mm[ax] {
                let mut next = cur;
                next[ax] = end_mm[ax];
                let rep = swept_cylinder_mesh_penetration(
                    cur,
                    next,
                    None,
                    radius,
                    z_off_lo,
                    z_off_hi,
                    component,
                    mesh,
                    max_gouge_mm,
                );
                if rep.verdict == BoundVerdict::Violated {
                    return rep;
                }
                cur = next;
            }
        }
    }

    // 4. Exact 3D convex rapid-box `R_ab (+) C` certification + interior witness search / 3D B&B.
    let mut cand_buf = Vec::with_capacity(64);
    let safe_budget = max_gouge_mm - eps_c;
    if safe_budget > 0.0
        && let Some(box_hi) = rapid_box_penetration_upper_bound(
            r_min,
            r_max,
            radius,
            z_off_lo,
            z_off_hi,
            mesh,
            safe_budget,
            &mut cand_buf,
        )
    {
        let hi = (box_hi + eps_c).max(0.0);
        return MeshSweepReport {
            verdict: BoundVerdict::Safe,
            interval_mm: CertifiedInterval { lo: 0.0, hi },
            witness: None,
        };
    }

    // Something enters `R_ab (+) C_s`: probe interior poses in `R_ab` guided by overlapping triangles
    // plus 3D box branch-and-bound so any interior island/boss is caught with a rechecked witness.
    struct BestBoxPen {
        pen_lo: f64,
        pen_hi_at_w: f64,
        tip: [f64; 3],
        contact: [f64; 3],
        interior: [f64; 3],
        face_id: u32,
        tri_id: u32,
    }
    let mut best = BestBoxPen {
        pen_lo: 0.0,
        pen_hi_at_w: 0.0,
        tip: scale3(add3(r_min, r_max), 0.5),
        contact: [0.0; 3],
        interior: scale3(add3(r_min, r_max), 0.5),
        face_id: 0,
        tri_id: 0,
    };

    let eval_pose = |tip: [f64; 3], best: &mut BestBoxPen| -> CertifiedInterval {
        let clamped = [
            tip[0].clamp(r_min[0], r_max[0]),
            tip[1].clamp(r_min[1], r_max[1]),
            tip[2].clamp(r_min[2], r_max[2]),
        ];
        let (s_iv, contact, interior, fid, tid) =
            cylinder_mesh_signed_distance(clamped, radius, z_off_lo, z_off_hi, mesh);
        let p_lo = (-s_iv.hi - eps_c).max(0.0);
        let p_hi = (-s_iv.lo + eps_c).max(0.0);
        if p_lo > best.pen_lo || (p_lo == best.pen_lo && p_hi > best.pen_hi_at_w) {
            best.pen_lo = p_lo;
            best.pen_hi_at_w = p_hi;
            best.tip = clamped;
            best.contact = contact;
            best.interior = interior;
            best.face_id = fid;
            best.tri_id = tid;
        }
        s_iv
    };

    eval_pose(scale3(add3(r_min, r_max), 0.5), &mut best);
    if best.pen_lo <= max_gouge_mm {
        mesh.query_aabb(&rapid_aabb, &mut cand_buf);
        let tris_to_probe = cand_buf.clone();
        let shift = (max_gouge_mm + eps_c + 0.05).min(radius);
        for ti in tris_to_probe {
            let tri = &mesh.triangles[ti as usize];
            let centroid = scale3(add3(add3(tri.v[0], tri.v[1]), tri.v[2]), 1.0 / 3.0);
            let neg_n = [-tri.normal[0], -tri.normal[1], -tri.normal[2]];
            for q in [centroid, tri.v[0], tri.v[1], tri.v[2], add3(centroid, scale3(neg_n, shift))] {
                eval_pose([q[0], q[1], q[2] - z_off_lo], &mut best);
                if best.pen_lo > max_gouge_mm {
                    break;
                }
                eval_pose([q[0], q[1], q[2] - 0.5 * (z_off_lo + z_off_hi)], &mut best);
                if best.pen_lo > max_gouge_mm {
                    break;
                }
            }
            if best.pen_lo > max_gouge_mm {
                break;
            }
        }
    }

    // 3D box branch-and-bound over `R_ab` if not already certified Violated.
    let box_bound_hi = |b_min: [f64; 3], b_max: [f64; 3], best: &mut BestBoxPen, buf: &mut Vec<u32>| -> f64 {
        let mid = scale3(add3(b_min, b_max), 0.5);
        let s_iv = eval_pose(mid, best);
        let half_diag = 0.5 * norm3(sub3(b_max, b_min));
        let mut pen_hi = (-s_iv.lo + eps_c + half_diag).max(0.0);
        if pen_hi > max_gouge_mm {
            let target_budget = if best.pen_hi_at_w > max_gouge_mm {
                (max_gouge_mm + eps_c - 1e-6).max(0.0)
            } else {
                (max_gouge_mm - eps_c).max(0.0)
            };
            if target_budget > 0.0
                && let Some(b_hi) = rapid_box_penetration_upper_bound(
                    b_min, b_max, radius, z_off_lo, z_off_hi, mesh, target_budget, buf,
                )
            {
                pen_hi = pen_hi.min((b_hi + eps_c).max(0.0));
            }
        }
        pen_hi
    };

    let mut stack: Vec<(f64, [f64; 3], [f64; 3], u32)> = Vec::with_capacity(64);
    let mut unrefined_hi = best.pen_lo;
    if best.pen_lo <= max_gouge_mm {
        let root_hi = box_bound_hi(r_min, r_max, &mut best, &mut cand_buf);
        stack.push((root_hi, r_min, r_max, 0));
        let mut steps = 0usize;
        while steps < 512 {
            if best.pen_lo > max_gouge_mm {
                break;
            }
            let Some((idx, &(top_hi, b_min, b_max, depth))) =
                stack.iter().enumerate().max_by(|(_, x), (_, y)| x.0.total_cmp(&y.0))
            else {
                break;
            };
            let current_hi = top_hi.max(unrefined_hi);
            if current_hi <= max_gouge_mm {
                break;
            }
            if best.pen_hi_at_w > max_gouge_mm && current_hi < max_gouge_mm + 2.0 * eps_c - 1e-9 {
                break;
            }
            if top_hi <= best.pen_lo {
                break;
            }
            stack.swap_remove(idx);
            let ext = [b_max[0] - b_min[0], b_max[1] - b_min[1], b_max[2] - b_min[2]];
            let axis = if ext[0] >= ext[1] && ext[0] >= ext[2] {
                0
            } else if ext[1] >= ext[2] {
                1
            } else {
                2
            };
            let mid_ax = 0.5 * (b_min[axis] + b_max[axis]);
            if depth >= 18 || mid_ax <= b_min[axis] || mid_ax >= b_max[axis] {
                unrefined_hi = unrefined_hi.max(top_hi);
                continue;
            }
            steps += 1;
            let mut l_max = b_max;
            l_max[axis] = mid_ax;
            let mut r_min_sub = b_min;
            r_min_sub[axis] = mid_ax;
            for (s_min, s_max) in [(b_min, l_max), (r_min_sub, b_max)] {
                let s_hi = box_bound_hi(s_min, s_max, &mut best, &mut cand_buf);
                if s_hi > best.pen_lo && s_hi > max_gouge_mm * 0.5 {
                    stack.push((s_hi, s_min, s_max, depth + 1));
                } else {
                    unrefined_hi = unrefined_hi.max(s_hi);
                }
            }
        }
    }

    let mut global_hi = unrefined_hi.max(best.pen_lo).max(best.pen_hi_at_w);
    for &(hi, _, _, _) in &stack {
        global_hi = global_hi.max(hi);
    }
    let interval = CertifiedInterval { lo: best.pen_lo, hi: global_hi };
    let mut verdict = classify_penetration_bound(interval, max_gouge_mm);
    let witness = if verdict == BoundVerdict::Violated || best.pen_lo > 0.0 || best.pen_hi_at_w > 0.0 {
        let w = MeshContactWitness {
            t: 0.5,
            tip_setup_mm: best.tip,
            contact_setup_mm: best.contact,
            interior_point_setup_mm: best.interior,
            face_id: best.face_id,
            tri_id: best.tri_id,
            lo_mm: best.pen_lo,
            hi_mm: best.pen_hi_at_w.max(best.pen_lo),
            eps_chord_mm: eps_c,
            component: component.as_str().to_owned(),
        };
        if verdict == BoundVerdict::Violated
            && !recheck_mesh_witness(&w, radius, z_off_lo, z_off_hi, mesh, max_gouge_mm)
        {
            verdict = BoundVerdict::Unknown;
        }
        Some(w)
    } else {
        None
    };
    MeshSweepReport { verdict, interval_mm: interval, witness }
}

/// Check a complete tool assembly (cutting shaft + holder) along a Fanuc/Haas dog-leg rapid
/// (`DualStraightAndDogLeg`) against `VerifiedMesh`.
pub fn swept_tool_mesh_dog_leg_penetration(
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    tool: &ContextTool,
    mesh: &VerifiedMesh,
    max_gouge_mm: f64,
) -> MeshSweepReport {
    let rep_shaft = swept_cylinder_mesh_dog_leg_penetration(
        start_mm,
        end_mm,
        tool.diameter_mm * 0.5,
        0.0,
        tool.stickout_mm,
        ToolComponent::CuttingFlute,
        mesh,
        max_gouge_mm,
    );
    if rep_shaft.verdict == BoundVerdict::Violated {
        return rep_shaft;
    }
    let rep_holder = swept_cylinder_mesh_dog_leg_penetration(
        start_mm,
        end_mm,
        tool.holder_diameter_mm * 0.5,
        tool.stickout_mm,
        tool.stickout_mm + tool.holder_length_mm,
        ToolComponent::Holder,
        mesh,
        max_gouge_mm,
    );
    if rep_holder.verdict == BoundVerdict::Violated {
        return rep_holder;
    }
    let verdict = if rep_shaft.verdict == BoundVerdict::Unknown || rep_holder.verdict == BoundVerdict::Unknown {
        BoundVerdict::Unknown
    } else {
        BoundVerdict::Safe
    };
    let interval_mm = CertifiedInterval {
        lo: rep_shaft.interval_mm.lo.max(rep_holder.interval_mm.lo),
        hi: rep_shaft.interval_mm.hi.max(rep_holder.interval_mm.hi),
    };
    let witness = if rep_holder.interval_mm.hi > rep_shaft.interval_mm.hi {
        rep_holder.witness
    } else {
        rep_shaft.witness
    };
    MeshSweepReport { verdict, interval_mm, witness }
}

/// Check a complete tool assembly (cutting shaft + holder) along one segment against `VerifiedMesh`.
pub fn swept_tool_mesh_penetration(
    start_mm: [f64; 3],
    end_mm: [f64; 3],
    arc: Option<&ArcGeometry>,
    tool: &ContextTool,
    mesh: &VerifiedMesh,
    max_gouge_mm: f64,
) -> MeshSweepReport {
    let rep_shaft = swept_cylinder_mesh_penetration(
        start_mm,
        end_mm,
        arc,
        tool.diameter_mm * 0.5,
        0.0,
        tool.stickout_mm,
        ToolComponent::CuttingFlute,
        mesh,
        max_gouge_mm,
    );
    if rep_shaft.verdict == BoundVerdict::Violated {
        return rep_shaft;
    }
    let rep_holder = swept_cylinder_mesh_penetration(
        start_mm,
        end_mm,
        arc,
        tool.holder_diameter_mm * 0.5,
        tool.stickout_mm,
        tool.stickout_mm + tool.holder_length_mm,
        ToolComponent::Holder,
        mesh,
        max_gouge_mm,
    );
    if rep_holder.verdict == BoundVerdict::Violated {
        return rep_holder;
    }
    let verdict = if rep_shaft.verdict == BoundVerdict::Unknown || rep_holder.verdict == BoundVerdict::Unknown
    {
        BoundVerdict::Unknown
    } else {
        BoundVerdict::Safe
    };
    let interval_mm = CertifiedInterval {
        lo: rep_shaft.interval_mm.lo.max(rep_holder.interval_mm.lo),
        hi: rep_shaft.interval_mm.hi.max(rep_holder.interval_mm.hi),
    };
    let witness = if rep_holder.interval_mm.hi > rep_shaft.interval_mm.hi {
        rep_holder.witness
    } else {
        rep_shaft.witness
    };
    MeshSweepReport { verdict, interval_mm, witness }
}

// ===========================================================================
// Conservative Dual-Bound 2.5D Z-Dexel Stock (`Slo \ Chi <= S \ C <= Shi \ Clo`)
// ===========================================================================

/// Time-ordered conservative dual-bound 2.5D Z-dexel stock heightfield.
/// For every XY cell `(ix, iy)`, maintains `z_top_lo <= z_top_true <= z_top_hi`.
#[derive(Clone, Debug)]
pub struct DexelStock {
    pub bounds_mm: BoundsMm,
    pub pitch_mm: f64,
    pub nx: usize,
    pub ny: usize,
    /// Definite remaining stock height (`S_lo`): lowered on any possible flute contact (`C_hi`).
    pub z_top_lo: Vec<f64>,
    /// Possible remaining stock height (`S_hi`): lowered ONLY when the entire cell is definitely
    /// swept by the cutting flute (`C_lo`) and no uncut overhang remains above the flute top.
    pub z_top_hi: Vec<f64>,
}

impl DexelStock {
    pub fn new(bounds_mm: BoundsMm, pitch_mm: f64) -> Result<Self> {
        if !bounds_mm.valid() || !pitch_mm.is_finite() || pitch_mm <= 0.0 {
            return Err("invalid_dexel_stock");
        }
        let nx = (((bounds_mm.max[0] - bounds_mm.min[0]) / pitch_mm).ceil() as usize).max(1);
        let ny = (((bounds_mm.max[1] - bounds_mm.min[1]) / pitch_mm).ceil() as usize).max(1);
        if nx.saturating_mul(ny) > MAX_DEXEL_CELLS {
            return Err("resource_limit");
        }
        let n = nx * ny;
        Ok(Self {
            bounds_mm: bounds_mm.clone(),
            pitch_mm,
            nx,
            ny,
            z_top_lo: vec![bounds_mm.max[2]; n],
            z_top_hi: vec![bounds_mm.max[2]; n],
        })
    }

    #[inline]
    fn cell_bounds(&self, ix: usize, iy: usize, z_top: f64) -> BoundsMm {
        let x0 = self.bounds_mm.min[0] + ix as f64 * self.pitch_mm;
        let y0 = self.bounds_mm.min[1] + iy as f64 * self.pitch_mm;
        let x1 = (x0 + self.pitch_mm).min(self.bounds_mm.max[0]);
        let y1 = (y0 + self.pitch_mm).min(self.bounds_mm.max[1]);
        BoundsMm { min: [x0, y0, self.bounds_mm.min[2]], max: [x1, y1, z_top] }
    }

    #[inline]
    fn cell_range(&self, min_x: f64, max_x: f64, min_y: f64, max_y: f64) -> Option<(usize, usize, usize, usize)> {
        if max_x < self.bounds_mm.min[0]
            || min_x > self.bounds_mm.max[0]
            || max_y < self.bounds_mm.min[1]
            || min_y > self.bounds_mm.max[1]
        {
            return None;
        }
        let ix0 = (((min_x - self.bounds_mm.min[0]) / self.pitch_mm).floor() as isize).clamp(0, (self.nx - 1) as isize) as usize;
        let ix1 = (((max_x - self.bounds_mm.min[0]) / self.pitch_mm).floor() as isize).clamp(0, (self.nx - 1) as isize) as usize;
        let iy0 = (((min_y - self.bounds_mm.min[1]) / self.pitch_mm).floor() as isize).clamp(0, (self.ny - 1) as isize) as usize;
        let iy1 = (((max_y - self.bounds_mm.min[1]) / self.pitch_mm).floor() as isize).clamp(0, (self.ny - 1) as isize) as usize;
        Some((ix0, ix1, iy0, iy1))
    }

    /// Check non-cutting cylinder section (`shank` or `holder`) clearance against the CURRENT
    /// time-dependent stock state BEFORE subtracting any future material removal.
    /// - Violated (`Fail`): hits definite remaining stock (`z_top_lo`) -> guaranteed crash.
    /// - Safe (`Pass`): strictly clears possible remaining stock (`z_top_hi`) -> guaranteed clear.
    /// - Unknown: clears `z_top_lo` but touches/enters `z_top_hi` -> uncertain boundary cell.
    pub fn check_non_cutting_clearance(
        &self,
        start_mm: [f64; 3],
        end_mm: [f64; 3],
        arc: Option<&ArcGeometry>,
        radius: f64,
        z_off_lo: f64,
        z_off_hi: f64,
        component: ToolComponent,
    ) -> LinearSweepReport {
        let (min_x, max_x, min_y, max_y, min_z) = if let Some(a) = arc {
            let ex = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, 0);
            let ey = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, 1);
            let ez = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, 2);
            (ex.min_mm.lo - radius, ex.max_mm.hi + radius, ey.min_mm.lo - radius, ey.max_mm.hi + radius, ez.min_mm.lo)
        } else {
            (
                start_mm[0].min(end_mm[0]) - radius,
                start_mm[0].max(end_mm[0]) + radius,
                start_mm[1].min(end_mm[1]) - radius,
                start_mm[1].max(end_mm[1]) + radius,
                start_mm[2].min(end_mm[2]),
            )
        };
        let Some((ix0, ix1, iy0, iy1)) = self.cell_range(min_x, max_x, min_y, max_y) else {
            return LinearSweepReport {
                verdict: BoundVerdict::Safe,
                interval_mm: CertifiedInterval::exact(f64::INFINITY),
                witness: None,
            };
        };

        let cyl = CylinderSpec {
            radius,
            z_off_lo,
            z_off_hi,
            component,
            flute_length_for_label: None,
        };
        let mut min_clr_lo = f64::INFINITY;
        let mut min_clr_hi = f64::INFINITY;
        let mut unknown_witness: Option<(CertifiedInterval, Option<ContactWitness>)> = None;

        for iy in iy0..=iy1 {
            for ix in ix0..=ix1 {
                let idx = iy * self.nx + ix;
                let z_hi = self.z_top_hi[idx];
                if z_hi <= self.bounds_mm.min[2] {
                    continue;
                }
                // Fast Z-skip when cylinder bottom stays strictly above cell's possible top.
                let z_gap = (min_z + z_off_lo) - z_hi;
                if z_gap > 1e-9 {
                    min_clr_lo = min_clr_lo.min(z_gap);
                    min_clr_hi = min_clr_hi.min(z_gap);
                    continue;
                }
                let box_hi = self.cell_bounds(ix, iy, z_hi);
                let rep_hi = if let Some(a) = arc {
                    arc_cylinder_box_clearance(a, start_mm, end_mm, cyl, &box_hi, 0.0, false)
                } else {
                    swept_cylinder_box_clearance_internal(start_mm, end_mm, cyl, &box_hi, 0.0, false, 0.0, None)
                };
                min_clr_lo = min_clr_lo.min(rep_hi.interval_mm.lo);
                if rep_hi.verdict == BoundVerdict::Safe {
                    min_clr_hi = min_clr_hi.min(rep_hi.interval_mm.hi);
                    continue;
                }
                // Possible stock contacted: test definite remaining stock (`z_top_lo`) to distinguish Fail vs Unknown.
                let z_lo = self.z_top_lo[idx];
                if z_lo > self.bounds_mm.min[2] {
                    let box_lo = self.cell_bounds(ix, iy, z_lo);
                    let rep_lo = if let Some(a) = arc {
                        arc_cylinder_box_clearance(a, start_mm, end_mm, cyl, &box_lo, 0.0, false)
                    } else {
                        swept_cylinder_box_clearance_internal(start_mm, end_mm, cyl, &box_lo, 0.0, false, 0.0, None)
                    };
                    if rep_lo.verdict == BoundVerdict::Violated {
                        return rep_lo;
                    }
                    min_clr_hi = min_clr_hi.min(rep_lo.interval_mm.hi);
                }
                if unknown_witness.is_none() {
                    unknown_witness = Some((rep_hi.interval_mm, rep_hi.witness));
                }
            }
        }

        if let Some((iv, w)) = unknown_witness {
            LinearSweepReport {
                verdict: BoundVerdict::Unknown,
                interval_mm: CertifiedInterval { lo: iv.lo.min(0.0), hi: min_clr_hi.max(0.0_f64.next_up()) },
                witness: w,
            }
        } else {
            LinearSweepReport {
                verdict: BoundVerdict::Safe,
                interval_mm: CertifiedInterval { lo: min_clr_lo, hi: min_clr_hi.max(min_clr_lo) },
                witness: None,
            }
        }
    }

    /// Check cylinder section clearance against the CURRENT time-dependent stock state over the
    /// full dual straight + dog-leg rapid envelope (`a -> b`, equal-speed dog-leg, and 3D rapid box `R_ab`).
    pub fn check_non_cutting_clearance_dog_leg(
        &self,
        start_mm: [f64; 3],
        end_mm: [f64; 3],
        radius: f64,
        z_off_lo: f64,
        z_off_hi: f64,
        component: ToolComponent,
    ) -> LinearSweepReport {
        let min_x = start_mm[0].min(end_mm[0]) - radius;
        let max_x = start_mm[0].max(end_mm[0]) + radius;
        let min_y = start_mm[1].min(end_mm[1]) - radius;
        let max_y = start_mm[1].max(end_mm[1]) + radius;
        let min_z = start_mm[2].min(end_mm[2]);
        let Some((ix0, ix1, iy0, iy1)) = self.cell_range(min_x, max_x, min_y, max_y) else {
            return LinearSweepReport {
                verdict: BoundVerdict::Safe,
                interval_mm: CertifiedInterval::exact(f64::INFINITY),
                witness: None,
            };
        };

        let cyl = CylinderSpec {
            radius,
            z_off_lo,
            z_off_hi,
            component,
            flute_length_for_label: None,
        };
        let mut min_clr_lo = f64::INFINITY;
        let mut min_clr_hi = f64::INFINITY;
        let mut unknown_witness: Option<(CertifiedInterval, Option<ContactWitness>)> = None;

        for iy in iy0..=iy1 {
            for ix in ix0..=ix1 {
                let idx = iy * self.nx + ix;
                let z_hi = self.z_top_hi[idx];
                if z_hi <= self.bounds_mm.min[2] {
                    continue;
                }
                let z_gap = (min_z + z_off_lo) - z_hi;
                if z_gap > 1e-9 {
                    min_clr_lo = min_clr_lo.min(z_gap);
                    min_clr_hi = min_clr_hi.min(z_gap);
                    continue;
                }
                let box_hi = self.cell_bounds(ix, iy, z_hi);
                let rep_hi = super::dialect::dog_leg_rapid_clearance(start_mm, end_mm, cyl, &box_hi, 0.0, false).report;
                min_clr_lo = min_clr_lo.min(rep_hi.interval_mm.lo);
                if rep_hi.verdict == BoundVerdict::Safe {
                    min_clr_hi = min_clr_hi.min(rep_hi.interval_mm.hi);
                    continue;
                }
                let z_lo = self.z_top_lo[idx];
                if z_lo > self.bounds_mm.min[2] {
                    let box_lo = self.cell_bounds(ix, iy, z_lo);
                    let rep_lo = super::dialect::dog_leg_rapid_clearance(start_mm, end_mm, cyl, &box_lo, 0.0, false).report;
                    if rep_lo.verdict == BoundVerdict::Violated {
                        return rep_lo;
                    }
                    min_clr_hi = min_clr_hi.min(rep_lo.interval_mm.hi);
                }
                if unknown_witness.is_none() {
                    unknown_witness = Some((rep_hi.interval_mm, rep_hi.witness));
                }
            }
        }

        if let Some((iv, w)) = unknown_witness {
            LinearSweepReport {
                verdict: BoundVerdict::Unknown,
                interval_mm: CertifiedInterval { lo: iv.lo.min(0.0), hi: min_clr_hi.max(0.0_f64.next_up()) },
                witness: w,
            }
        } else {
            LinearSweepReport {
                verdict: BoundVerdict::Safe,
                interval_mm: CertifiedInterval { lo: min_clr_lo, hi: min_clr_hi.max(min_clr_lo) },
                witness: None,
            }
        }
    }

    /// Conservatively subtract a cutting flute sweep (`Feed` or `Arc`) from the dual-bound stock.
    /// - Lowers `z_top_hi` (definite cut `C_lo`) ONLY where the entire cell lies inside the swept disk
    ///   and the existing `z_top_hi` is reachable by the cutting flute (`<= z_min + flute_length`).
    /// - Lowers `z_top_lo` (possible cut `C_hi`) wherever any part of the cell could intersect the flute.
    pub fn subtract_flute_sweep(
        &mut self,
        start_mm: [f64; 3],
        end_mm: [f64; 3],
        arc: Option<&ArcGeometry>,
        radius: f64,
        flute_length_mm: f64,
    ) {
        let half_diag = 0.5 * std::f64::consts::SQRT_2 * self.pitch_mm;
        let tip_min = start_mm[2].min(end_mm[2]);
        let z_min = tip_min.max(self.bounds_mm.min[2]);
        let z_max = start_mm[2].max(end_mm[2]);
        let (min_x, max_x, min_y, max_y) = if let Some(a) = arc {
            let ex = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, 0);
            let ey = arc_machine_axis_bounds(a, start_mm, end_mm, &IDENTITY_4X4, 1);
            (
                ex.min_mm.lo - radius - half_diag,
                ex.max_mm.hi + radius + half_diag,
                ey.min_mm.lo - radius - half_diag,
                ey.max_mm.hi + radius + half_diag,
            )
        } else {
            (
                start_mm[0].min(end_mm[0]) - radius - half_diag,
                start_mm[0].max(end_mm[0]) + radius + half_diag,
                start_mm[1].min(end_mm[1]) - radius - half_diag,
                start_mm[1].max(end_mm[1]) + radius + half_diag,
            )
        };
        let Some((ix0, ix1, iy0, iy1)) = self.cell_range(min_x, max_x, min_y, max_y) else {
            return;
        };

        // Pre-sample dense arc polyline (x, y, z) for conservative 2D XY distance if arc is present.
        let arc_samples: Vec<[f64; 3]> = if let Some(a) = arc {
            let n = ((a.radius_mm * a.sweep_rad.abs() / (0.25 * self.pitch_mm)).ceil() as usize).clamp(8, 512);
            (0..=n).map(|k| a.point_at(k as f64 / n as f64)).collect()
        } else {
            Vec::new()
        };
        let arc_chord_err = arc.map_or(0.0, |a| {
            let n = (arc_samples.len() - 1) as f64;
            let dtheta = a.sweep_rad.abs() / n;
            0.125 * a.radius_mm * dtheta * dtheta + a.radius_mismatch_mm
        });
        let arc_z_step_guard = arc.map_or(0.0, |a| {
            let n = (arc_samples.len() - 1) as f64;
            0.5 * (a.z1_mm - a.z0_mm).abs() / n
        });
        let vx = end_mm[0] - start_mm[0];
        let vy = end_mm[1] - start_mm[1];
        let vv = vx * vx + vy * vy;

        for iy in iy0..=iy1 {
            let yc = self.bounds_mm.min[1] + (iy as f64 + 0.5) * self.pitch_mm;
            for ix in ix0..=ix1 {
                let xc = self.bounds_mm.min[0] + (ix as f64 + 0.5) * self.pitch_mm;
                let (d_center, z_at_closest) = if arc.is_some() {
                    let mut best_d2 = f64::INFINITY;
                    let mut best_z = z_max;
                    for pair in arc_samples.windows(2) {
                        let ax = pair[0][0];
                        let ay = pair[0][1];
                        let bx = pair[1][0];
                        let by = pair[1][1];
                        let svx = bx - ax;
                        let svy = by - ay;
                        let svv = svx * svx + svy * svy;
                        let t = if svv > 0.0 {
                            (((xc - ax) * svx + (yc - ay) * svy) / svv).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let dx = xc - (ax + t * svx);
                        let dy = yc - (ay + t * svy);
                        let d2 = dx * dx + dy * dy;
                        if d2 < best_d2 {
                            best_d2 = d2;
                            best_z = pair[0][2] + t * (pair[1][2] - pair[0][2]);
                        }
                    }
                    (best_d2.sqrt(), best_z)
                } else if vv > 0.0 {
                    let t = (((xc - start_mm[0]) * vx + (yc - start_mm[1]) * vy) / vv).clamp(0.0, 1.0);
                    let dx = xc - (start_mm[0] + t * vx);
                    let dy = yc - (start_mm[1] + t * vy);
                    let z_t = start_mm[2] + t * (end_mm[2] - start_mm[2]);
                    (cr_hypot(dx, dy), z_t)
                } else {
                    // Pure vertical plunge/retract: disk reaches z_min across its entire footprint.
                    (cr_hypot(xc - start_mm[0], yc - start_mm[1]), tip_min)
                };

                let idx = iy * self.nx + ix;
                // Possible cut C_hi: any point in cell could touch swept flute disk.
                if d_center - half_diag - arc_chord_err <= radius {
                    self.z_top_lo[idx] = self.z_top_lo[idx].min(z_min);
                }
                // Definite cut C_lo: entire cell lies strictly inside swept flute disk AND
                // even the lowest plausible flute top reaches the existing stock top.
                // Clamping the tip to the floor before this test invents cutting reach.
                if d_center + half_diag + arc_chord_err <= radius
                    && self.z_top_hi[idx] <= z_at_closest - arc_z_step_guard + flute_length_mm
                {
                    let cut = (z_at_closest + arc_z_step_guard).max(self.bounds_mm.min[2]);
                    self.z_top_hi[idx] = self.z_top_hi[idx].min(cut);
                }
                // Also apply exact endpoint disk cuts (handles steep ramps landing on floor).
                for ep in [start_mm, end_mm] {
                    let d_ep = cr_hypot(xc - ep[0], yc - ep[1]);
                    let z_ep = ep[2].max(self.bounds_mm.min[2]);
                    if d_ep + half_diag <= radius && self.z_top_hi[idx] <= ep[2] + flute_length_mm {
                        self.z_top_hi[idx] = self.z_top_hi[idx].min(z_ep);
                    }
                }
            }
        }
    }
}

/// Encode triangles (in STEP mm) into Hiram's exact glTF 2.0 `.glb` binary layout (Y-up metres)
/// plus matching `face_map.json` bytes — useful for tests and model round-trip checks.
pub fn encode_hiram_glb(
    vertices_mm: &[[f64; 3]],
    triangles: &[[u32; 3]],
    face_ids: &[u32],
    step_sha256: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut points = Vec::with_capacity(vertices_mm.len() * 12);
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for &[x, y, z] in vertices_mm {
        for (k, v) in [x, z, -y].into_iter().enumerate() {
            let p = (v / 1000.0) as f32;
            min[k] = min[k].min(p);
            max[k] = max[k].max(p);
            points.extend(p.to_le_bytes());
        }
    }
    let mut indices = Vec::with_capacity(triangles.len() * 12);
    for &[a, b, c] in triangles {
        indices.extend(a.to_le_bytes());
        indices.extend(b.to_le_bytes());
        indices.extend(c.to_le_bytes());
    }
    let bin_len = points.len() + indices.len();
    let mut doc = serde_json::json!({
        "asset": {"version": "2.0", "generator": "Hiram CAM"},
        "scene": 0,
        "scenes": [{"nodes": [0]}],
        "nodes": [{"mesh": 0}],
        "meshes": [{"primitives": [{"attributes": {"POSITION": 0}, "indices": 1}]}],
        "buffers": [{"byteLength": bin_len}],
        "bufferViews": [
            {"buffer": 0, "byteLength": points.len(), "target": 34962},
            {"buffer": 0, "byteOffset": points.len(), "byteLength": indices.len(), "target": 34963}
        ],
        "accessors": [
            {"bufferView": 0, "componentType": 5126, "count": vertices_mm.len(), "type": "VEC3", "min": min, "max": max},
            {"bufferView": 1, "componentType": 5125, "count": triangles.len() * 3, "type": "SCALAR"}
        ]
    })
    .to_string()
    .into_bytes();
    doc.resize(doc.len().next_multiple_of(4), b' ');
    let total = 28 + doc.len() + bin_len;
    let mut glb = Vec::with_capacity(total);
    glb.extend(b"glTF\x02\0\0\0");
    glb.extend((total as u32).to_le_bytes());
    glb.extend((doc.len() as u32).to_le_bytes());
    glb.extend(b"JSON");
    glb.extend(&doc);
    glb.extend((bin_len as u32).to_le_bytes());
    glb.extend(b"BIN\0");
    glb.extend(&points);
    glb.extend(&indices);

    // Group contiguous face_id runs into face_map entries.
    let mut faces = Vec::new();
    let mut i = 0usize;
    while i < face_ids.len() {
        let fid = face_ids[i];
        let start = i;
        while i < face_ids.len() && face_ids[i] == fid {
            i += 1;
        }
        faces.push(serde_json::json!({
            "id": fid,
            "solid": 0,
            "firstTriangle": start,
            "triangles": i - start
        }));
    }
    let face_map = serde_json::json!({
        "stepSha256": step_sha256,
        "glbSha256": sha256(&glb),
        "faces": faces
    })
    .to_string()
    .into_bytes();
    (glb, face_map)
}
