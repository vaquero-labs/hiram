//! `PROOF` (`G9`): Split-trust GPU broad-phase accelerator and CPU proof verifier
//! implementing `hiram_cam::verifier::model::BroadPhaseAccelerator`.
//!
//! Architecture & soundness guarantees:
//! 1. **CPU `f64` Segment-BVH:** Builds conservative swept tool AABBs and a deterministic
//!    binary Segment-BVH on CPU in IEEE-754 `f64` (eliminating GPU `2^-11` trig error)
//!    and assigns dense `task_id in [0..N_tasks)`.
//! 2. **2-Level Adaptive `25/100 µm` Tile Scheduler, Collinear Micro-Segment Coalescing,
//!    and Out-of-Core Z-Band Streaming (`<=4 GiB` cap):** Refines only active `100 µm`
//!    coarse tiles to `25 µm` fine `64x64` tiles, coalesces collinear micro-segments
//!    while mapping every original `task_id` back losslessly, and streams Z-bands
//!    strictly within `vram_budget_bytes <= 4 GiB`.
//! 3. **Zero-Cargo-Dep Subprocess Dispatch:** Launches headless `hiram-gpu-exec` over
//!    length-framed binary stdio IPC (`HGPU` v1) using `hiram_runtime::platform::run_monitored_with_options`.
//! 4. **Exhaustive Per-Task Certificate Verification:** Verifies EVERY `cert[task_id]`:
//!    - `SLOT_EXCLUDED(n_sep)` -> O(1) CPU `f64` `verify_op_separating_plane` proof
//!    - `SLOT_CANDIDATE` -> delegates to exact CPU `f64` narrow-phase & `<=1 µm` witness check
//!    - `SLOT_UNSET` / forged `n_sep` / ring overflow / missing slot -> CPU exact fallback
//!      (or `Unknown`, NEVER false `Pass`).
//! 5. **Tear-Free 64-Bit Packed Causal Stock-Cut Prover:** Verifies `((z_hi_10nm << 32) | seg_id)`
//!    requiring `seg_id < s_curr`, `z_lo_10nm <= z_hi_10nm`, `is_cutting == true`, and a
//!    conservative `f64` flute-envelope check before trusting any stock removal.

use super::arc_machine_axis_bounds;
use super::canonical::{
    CanonicalInputs, VERIFY_CANONICAL_V2_SCHEMA, VERIFY_TELEMETRY_V2_KIND, VerifyArtifactBundleV2,
    VerifyCanonicalV2, VerifyTelemetryV2,
};
use super::dialect::{ControllerPolicy, ModelVerifyReport, verify_cvm_with_model};
use super::model::{
    BroadPhaseAccelerator, BroadPhaseDecision, BroadPhaseOpQuery, DexelStock, VerifiedMesh,
    verify_op_separating_plane,
};
use crate::{BoundsMm, VerifyContext, VerifyVerdict};
use hiram_verify_math::cr_hypot;
use hiram_runtime::platform::{MonitorOptions, OutputCapture, ProcessLimits, run_monitored_with_options};
use hiram_runtime::{Result, sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::Instant;

// ---------------------------------------------------------------------------
// Wire constants shared with `crates/gpu-exec/src/ipc.rs` (0 Cargo dep needed)
// ---------------------------------------------------------------------------

const IPC_MAGIC: [u8; 4] = *b"HGPU";
const IPC_VERSION: u8 = 1;
const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;

pub const SLOT_UNSET: u32 = 0;
pub const SLOT_CANDIDATE: u32 = 1;
pub const SLOT_EXCLUDED: u32 = 2;

pub const CERT_FLAG_RING_OVERFLOW: u32 = 1 << 0;

const OP_SCREEN_TASKS: u8 = 2;
const OP_STOCK_CUT: u8 = 3;

pub const GPU_STATUS_OK: u32 = 0;
pub const GPU_STATUS_DEVICE_UNAVAILABLE: u32 = 1;
pub const GPU_STATUS_SOFTWARE_ADAPTER_REJECTED: u32 = 2;
pub const GPU_STATUS_UNSUPPORTED_ATOMIC_INT64: u32 = 3;
pub const GPU_STATUS_FORBIDDEN_MPS: u32 = 4;
pub const GPU_STATUS_VRAM_BUDGET_EXCEEDED: u32 = 5;
pub const GPU_STATUS_TIMEOUT_OR_GPU_ERROR: u32 = 6;

/// Coarse adaptive tile resolution (`100 µm`).
pub const COARSE_PITCH_MM: f64 = 0.100;
/// Fine adaptive tile resolution (`25 µm`).
pub const FINE_PITCH_MM: f64 = 0.025;
/// Tile side length in cells (`64x64` sparse tiles).
pub const TILE_DIM: usize = 64;
/// Hard VRAM streaming cap (`4 GiB` per `G9`).
pub const MAX_VRAM_BUDGET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Dual-bound 64-bit Tri-Dexel working set per active `64x64` tile across 3 axes (`192 KiB`).
pub const BYTES_PER_ACTIVE_TRIDEXEL_TILE: u64 = (TILE_DIM as u64) * (TILE_DIM as u64) * 16 * 3;
/// Hard `G9` ceiling per GPU command buffer (`250 ms`).
pub const MAX_COMMAND_BUFFER_MS: u64 = 250;

const IDENTITY_4X4: [f64; 16] = [
    1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
];

/// Pack `((z_10nm << 32) | seg_id)` into a tear-free 64-bit atomic stock word.
#[inline]
pub const fn pack_stock_cell(z_10nm: u32, seg_id: u32) -> u64 {
    ((z_10nm as u64) << 32) | (seg_id as u64)
}

/// Unpack `(z_10nm, seg_id)` from a tear-free 64-bit atomic stock word.
#[inline]
pub const fn unpack_stock_cell(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as u32)
}

#[inline]
pub fn encode_z_lo_10nm(z_mm: f64, origin_z_mm: f64) -> u32 {
    let delta = (z_mm - origin_z_mm) * 100_000.0;
    if !delta.is_finite() || delta <= 0.0 {
        0
    } else if delta >= u32::MAX as f64 {
        u32::MAX
    } else {
        delta.floor() as u32
    }
}

#[inline]
pub fn encode_z_hi_10nm(z_mm: f64, origin_z_mm: f64) -> u32 {
    let delta = (z_mm - origin_z_mm) * 100_000.0;
    if !delta.is_finite() || delta <= 0.0 {
        0
    } else if delta >= u32::MAX as f64 {
        u32::MAX
    } else {
        delta.ceil() as u32
    }
}

#[inline]
pub fn decode_z_10nm(q: u32, origin_z_mm: f64) -> f64 {
    origin_z_mm + (q as f64) * 1e-5
}

// ---------------------------------------------------------------------------
// CPU f64 Segment-BVH
// ---------------------------------------------------------------------------

/// One node in the CPU-built `f64` Segment-BVH over setup-space motion queries.
#[derive(Clone, Debug, PartialEq)]
pub struct SegmentBvhNode {
    pub aabb: BoundsMm,
    pub left: u32,
    pub right: u32,
    pub first: u32,
    pub count: u32,
}

/// Deterministic `f64` Segment-BVH with dense `task_id in [0..N_tasks)` assignment.
#[derive(Clone, Debug)]
pub struct SegmentBvh {
    pub task_aabbs: Vec<BoundsMm>,
    pub order: Vec<u32>,
    pub nodes: Vec<SegmentBvhNode>,
}

/// Compute exact conservative `f64` swept tool assembly AABB (shaft + holder, handling
/// linear moves, analytic helical arcs, and Fanuc/Haas dog-leg rapid boxes).
pub fn query_swept_aabb_f64(q: &BroadPhaseOpQuery) -> BoundsMm {
    let (p_min, p_max) = if let Some(a) = &q.arc_setup {
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for axis in 0..3 {
            let ext = arc_machine_axis_bounds(
                a,
                q.start_setup_mm,
                q.end_setup_mm,
                &IDENTITY_4X4,
                axis,
            );
            lo[axis] = ext.min_mm.lo;
            hi[axis] = ext.max_mm.hi;
        }
        (lo, hi)
    } else {
        (
            [
                q.start_setup_mm[0].min(q.end_setup_mm[0]),
                q.start_setup_mm[1].min(q.end_setup_mm[1]),
                q.start_setup_mm[2].min(q.end_setup_mm[2]),
            ],
            [
                q.start_setup_mm[0].max(q.end_setup_mm[0]),
                q.start_setup_mm[1].max(q.end_setup_mm[1]),
                q.start_setup_mm[2].max(q.end_setup_mm[2]),
            ],
        )
    };
    let r_max = q.tool_radius_mm.max(q.holder_radius_mm).max(0.0);
    let z_hi = q.stickout_mm + q.holder_length_mm.max(0.0);
    let arc_dr = q.arc_setup.as_ref().map_or(0.0, |a| a.radius_mismatch_mm);
    let pad = arc_dr + 1e-9;
    BoundsMm {
        min: [p_min[0] - r_max - pad, p_min[1] - r_max - pad, p_min[2] - pad],
        max: [p_max[0] + r_max + pad, p_max[1] + r_max + pad, p_max[2] + z_hi + pad],
    }
}

#[inline]
fn union_aabb(a: &BoundsMm, b: &BoundsMm) -> BoundsMm {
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

impl SegmentBvh {
    /// Build a deterministic `f64` Segment-BVH over `queries`, assigning dense `task_id` `0..N`.
    pub fn build(queries: &[BroadPhaseOpQuery]) -> Self {
        let task_aabbs: Vec<BoundsMm> = queries.iter().map(query_swept_aabb_f64).collect();
        let mut order: Vec<u32> = (0..queries.len() as u32).collect();
        let mut nodes = Vec::with_capacity(queries.len().max(1));
        if !order.is_empty() {
            build_seg_bvh_rec(&task_aabbs, &mut order, 0, queries.len(), &mut nodes);
        }
        Self { task_aabbs, order, nodes }
    }

    pub fn root_aabb(&self) -> Option<&BoundsMm> {
        self.nodes.first().map(|n| &n.aabb)
    }

    /// Query all dense `task_id`s whose conservative swept AABB overlaps `region`.
    pub fn query_overlapping(&self, region: &BoundsMm, out: &mut Vec<usize>) {
        out.clear();
        if self.nodes.is_empty() || !aabb_overlaps(&self.nodes[0].aabb, region) {
            return;
        }
        let mut stack = [0u32; 64];
        let mut sp = 1usize;
        while sp > 0 {
            sp -= 1;
            let node = &self.nodes[stack[sp] as usize];
            if !aabb_overlaps(&node.aabb, region) {
                continue;
            }
            if node.count > 0 {
                let s = node.first as usize;
                let e = s + node.count as usize;
                for &tid in &self.order[s..e] {
                    if aabb_overlaps(&self.task_aabbs[tid as usize], region) {
                        out.push(tid as usize);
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

fn build_seg_bvh_rec(
    aabbs: &[BoundsMm],
    order: &mut [u32],
    start: usize,
    end: usize,
    nodes: &mut Vec<SegmentBvhNode>,
) -> u32 {
    let mut aabb = aabbs[order[start] as usize].clone();
    for &id in &order[start + 1..end] {
        aabb = union_aabb(&aabb, &aabbs[id as usize]);
    }
    let idx = nodes.len() as u32;
    let count = end - start;
    if count <= 4 {
        nodes.push(SegmentBvhNode {
            aabb,
            left: 0,
            right: 0,
            first: start as u32,
            count: count as u32,
        });
        return idx;
    }
    let ext = [
        aabb.max[0] - aabb.min[0],
        aabb.max[1] - aabb.min[1],
        aabb.max[2] - aabb.min[2],
    ];
    let axis = if ext[0] >= ext[1] && ext[0] >= ext[2] {
        0
    } else if ext[1] >= ext[2] {
        1
    } else {
        2
    };
    let mid = start + count / 2;
    order[start..end].sort_by(|&a, &b| {
        let ca = aabbs[a as usize].min[axis] + aabbs[a as usize].max[axis];
        let cb = aabbs[b as usize].min[axis] + aabbs[b as usize].max[axis];
        ca.total_cmp(&cb).then_with(|| a.cmp(&b))
    });
    nodes.push(SegmentBvhNode { aabb, left: 0, right: 0, first: 0, count: 0 });
    let left = build_seg_bvh_rec(aabbs, order, start, mid, nodes);
    let right = build_seg_bvh_rec(aabbs, order, mid, end, nodes);
    nodes[idx as usize].left = left;
    nodes[idx as usize].right = right;
    idx
}

// ---------------------------------------------------------------------------
// Collinear micro-segment coalescing + 2-level 25/100 um tile scheduler + Z-bands
// ---------------------------------------------------------------------------

/// One coalesced broad-phase span mapping cleanly back to original dense `task_id`s.
#[derive(Clone, Debug)]
pub struct CoalescedTaskSpan {
    pub span_id: u32,
    pub representative: BroadPhaseOpQuery,
    pub merged_aabb: BoundsMm,
    pub source_task_ids: Vec<usize>,
}

/// Coalesce consecutive collinear linear micro-segments (same tool geometry, angle diff
/// `<= 1e-6 rad`, transverse chord deviation `<= 0.5 µm`, span length `<= 50 mm`) while
/// preserving exact lossless mapping to every original `task_id`.
pub fn coalesce_collinear_queries(
    queries: &[BroadPhaseOpQuery],
    task_aabbs: &[BoundsMm],
) -> Vec<CoalescedTaskSpan> {
    const MAX_ANGLE_SIN: f64 = 1e-6;
    const MAX_TRANSVERSE_MM: f64 = 0.0005; // 0.5 um
    const MAX_COALESCED_LEN_MM: f64 = 50.0;

    let mut spans: Vec<CoalescedTaskSpan> = Vec::with_capacity(queries.len());
    let mut i = 0usize;
    while i < queries.len() {
        let first = &queries[i];
        let mut merged_aabb = task_aabbs[i].clone();
        let mut source_ids = vec![i];
        let mut rep = first.clone();

        let can_start = first.arc_setup.is_none() && !first.is_dog_leg;
        let dx0 = first.end_setup_mm[0] - first.start_setup_mm[0];
        let dy0 = first.end_setup_mm[1] - first.start_setup_mm[1];
        let dz0 = first.end_setup_mm[2] - first.start_setup_mm[2];
        let len0 = cr_hypot(cr_hypot(dx0, dy0), dz0);

        if can_start && len0 > 1e-9 && len0 <= MAX_COALESCED_LEN_MM {
            let ux = dx0 / len0;
            let uy = dy0 / len0;
            let uz = dz0 / len0;
            let mut j = i + 1;
            while j < queries.len() {
                let next = &queries[j];
                if next.arc_setup.is_some()
                    || next.is_dog_leg
                    || next.is_cutting != first.is_cutting
                    || next.tool_radius_mm.to_bits() != first.tool_radius_mm.to_bits()
                    || next.flute_length_mm.to_bits() != first.flute_length_mm.to_bits()
                    || next.stickout_mm.to_bits() != first.stickout_mm.to_bits()
                    || next.holder_radius_mm.to_bits() != first.holder_radius_mm.to_bits()
                    || next.holder_length_mm.to_bits() != first.holder_length_mm.to_bits()
                {
                    break;
                }
                // Contiguous endpoint check (<= 10 nm gap).
                let gap = cr_hypot(
                    cr_hypot(
                        next.start_setup_mm[0] - rep.end_setup_mm[0],
                        next.start_setup_mm[1] - rep.end_setup_mm[1],
                    ),
                    next.start_setup_mm[2] - rep.end_setup_mm[2],
                );
                if gap > 1e-5 {
                    break;
                }
                let vx = next.end_setup_mm[0] - next.start_setup_mm[0];
                let vy = next.end_setup_mm[1] - next.start_setup_mm[1];
                let vz = next.end_setup_mm[2] - next.start_setup_mm[2];
                let vlen = cr_hypot(cr_hypot(vx, vy), vz);
                if vlen <= 1e-9 {
                    break;
                }
                let vux = vx / vlen;
                let vuy = vy / vlen;
                let vuz = vz / vlen;
                let dot = ux * vux + uy * vuy + uz * vuz;
                let cx = uy * vuz - uz * vuy;
                let cy = uz * vux - ux * vuz;
                let cz = ux * vuy - uy * vux;
                let cross_len = cr_hypot(cr_hypot(cx, cy), cz);
                if dot <= 0.0 || cross_len > MAX_ANGLE_SIN {
                    break;
                }
                // Transverse deviation of `next.end` from ray `(first.start, u)`.
                let rx = next.end_setup_mm[0] - first.start_setup_mm[0];
                let ry = next.end_setup_mm[1] - first.start_setup_mm[1];
                let rz = next.end_setup_mm[2] - first.start_setup_mm[2];
                let proj = rx * ux + ry * uy + rz * uz;
                if proj < 0.0 || proj > MAX_COALESCED_LEN_MM {
                    break;
                }
                let tx = rx - proj * ux;
                let ty = ry - proj * uy;
                let tz = rz - proj * uz;
                if cr_hypot(cr_hypot(tx, ty), tz) > MAX_TRANSVERSE_MM {
                    break;
                }
                rep.end_setup_mm = next.end_setup_mm;
                merged_aabb = union_aabb(&merged_aabb, &task_aabbs[j]);
                source_ids.push(j);
                j += 1;
            }
            i = j;
        } else {
            i += 1;
        }

        let span_id = spans.len() as u32;
        rep.task_id = span_id as usize;
        spans.push(CoalescedTaskSpan {
            span_id,
            representative: rep,
            merged_aabb,
            source_task_ids: source_ids,
        });
    }
    spans
}

/// 2-level adaptive `25/100 µm` tile schedule summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveTileSchedule {
    pub coarse_pitch_mm: u32, // in micrometres (100)
    pub fine_pitch_mm: u32,   // in micrometres (25)
    pub coarse_tiles_total: u32,
    pub coarse_tiles_active: u32,
    pub fine_tiles_scheduled: u32,
    pub active_fine_tile_coords: Vec<(u32, u32)>,
}

/// Compute a 2-level adaptive `100 µm -> 25 µm` `64x64` sparse tile schedule over `domain`,
/// refining ONLY active boundary tiles touched by both the Segment-BVH and the mesh envelope.
pub fn schedule_adaptive_tiles(
    domain: &BoundsMm,
    bvh: &SegmentBvh,
    eps_chord_mm: f64,
    max_gouge_mm: f64,
) -> AdaptiveTileSchedule {
    let dx = (domain.max[0] - domain.min[0]).max(COARSE_PITCH_MM);
    let dy = (domain.max[1] - domain.min[1]).max(COARSE_PITCH_MM);
    let coarse_tile_span = COARSE_PITCH_MM * (TILE_DIM as f64); // 6.4 mm
    let coarse_nx = ((dx / coarse_tile_span).ceil() as u32).max(1);
    let coarse_ny = ((dy / coarse_tile_span).ceil() as u32).max(1);
    let coarse_tiles_total = coarse_nx.saturating_mul(coarse_ny);

    let pad = eps_chord_mm.max(0.0) + max_gouge_mm.max(0.0) + COARSE_PITCH_MM;
    let mut hits = Vec::new();
    let mut coarse_active = 0u32;
    let mut fine_coords: BTreeSet<(u32, u32)> = BTreeSet::new();
    let fine_tile_span = FINE_PITCH_MM * (TILE_DIM as f64); // 1.6 mm (4x4 fine tiles per coarse tile)

    for cy in 0..coarse_ny {
        let y0 = domain.min[1] + (cy as f64) * coarse_tile_span;
        let y1 = (y0 + coarse_tile_span).min(domain.max[1]);
        for cx in 0..coarse_nx {
            let x0 = domain.min[0] + (cx as f64) * coarse_tile_span;
            let x1 = (x0 + coarse_tile_span).min(domain.max[0]);
            let coarse_box = BoundsMm {
                min: [x0 - pad, y0 - pad, domain.min[2] - pad],
                max: [x1 + pad, y1 + pad, domain.max[2] + pad],
            };
            bvh.query_overlapping(&coarse_box, &mut hits);
            if hits.is_empty() {
                continue;
            }
            coarse_active = coarse_active.saturating_add(1);
            // Subdivide active coarse tile into 4x4 fine 25 um 64x64 tiles and keep only
            // fine tiles actually overlapped by at least one segment AABB.
            for sub_y in 0..4u32 {
                let fy = cy * 4 + sub_y;
                let fy0 = domain.min[1] + (fy as f64) * fine_tile_span;
                let fy1 = (fy0 + fine_tile_span).min(domain.max[1]);
                if fy0 > domain.max[1] {
                    continue;
                }
                for sub_x in 0..4u32 {
                    let fx = cx * 4 + sub_x;
                    let fx0 = domain.min[0] + (fx as f64) * fine_tile_span;
                    let fx1 = (fx0 + fine_tile_span).min(domain.max[0]);
                    if fx0 > domain.max[0] {
                        continue;
                    }
                    let fine_box = BoundsMm {
                        min: [fx0 - pad, fy0 - pad, domain.min[2] - pad],
                        max: [fx1 + pad, fy1 + pad, domain.max[2] + pad],
                    };
                    if hits.iter().any(|&tid| aabb_overlaps(&bvh.task_aabbs[tid], &fine_box)) {
                        fine_coords.insert((fx, fy));
                    }
                }
            }
        }
    }

    let active_fine_tile_coords: Vec<(u32, u32)> = fine_coords.into_iter().collect();
    AdaptiveTileSchedule {
        coarse_pitch_mm: 100,
        fine_pitch_mm: 25,
        coarse_tiles_total,
        coarse_tiles_active: coarse_active,
        fine_tiles_scheduled: active_fine_tile_coords.len() as u32,
        active_fine_tile_coords,
    }
}

/// One out-of-core Z-band streaming partition guaranteed to stay within `<= 4 GiB` VRAM.
#[derive(Clone, Debug, PartialEq)]
pub struct ZBand {
    pub band_index: u32,
    pub z_min_mm: f64,
    pub z_max_mm: f64,
    pub estimated_vram_bytes: u64,
}

/// Partition `z_bounds` into contiguous overlapping Z-bands so each band's Tri-Dexel
/// working set stays strictly within `min(vram_budget_bytes, MAX_VRAM_BUDGET_BYTES)`.
pub fn plan_z_bands(
    z_min_mm: f64,
    z_max_mm: f64,
    overlap_mm: f64,
    active_tile_count: u32,
    vram_budget_bytes: u64,
) -> Vec<ZBand> {
    let cap = vram_budget_bytes.clamp(1, MAX_VRAM_BUDGET_BYTES);
    let total_vram = (active_tile_count.max(1) as u64)
        .saturating_mul(BYTES_PER_ACTIVE_TRIDEXEL_TILE);
    let bands_needed = total_vram.div_ceil(cap).clamp(1, 256) as u32;
    let span = (z_max_mm - z_min_mm).max(0.0);
    let step = if bands_needed > 0 {
        span / (bands_needed as f64)
    } else {
        span
    };
    let per_band_bytes = total_vram.div_ceil(bands_needed as u64).min(cap);
    let ov = overlap_mm.max(0.0);

    let mut out = Vec::with_capacity(bands_needed as usize);
    for idx in 0..bands_needed {
        let lo = (z_min_mm + (idx as f64) * step - if idx > 0 { ov } else { 0.0 }).max(z_min_mm);
        let hi = if idx + 1 == bands_needed {
            z_max_mm
        } else {
            (z_min_mm + ((idx + 1) as f64) * step + ov).min(z_max_mm)
        };
        out.push(ZBand {
            band_index: idx,
            z_min_mm: lo,
            z_max_mm: hi,
            estimated_vram_bytes: per_band_bytes,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Certificate & Causal Stock-Cut Verification
// ---------------------------------------------------------------------------

/// Raw certificate returned by GPU (or fault-injected backend) for one task slot.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RawGpuTaskCert {
    pub tag: u32,
    pub task_id: u32,
    pub candidate_count: u32,
    pub first_candidate: u32,
    pub n_sep: [f32; 3],
    pub flags: u32,
}

/// Statistics accumulated during CPU verification of GPU broad-phase certificates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProofAuditStats {
    pub backend: String,
    pub device_name: Option<String>,
    pub device_registry_id: Option<u64>,
    pub os_version: String,
    pub binary_archive_hit: Option<bool>,
    pub command_buffer_count: u32,
    pub max_command_buffer_ms: u64,
    pub vram_budget_bytes: u64,
    pub vram_peak_bytes: u64,
    pub z_band_count: u32,
    pub coarse_tiles_total: u32,
    pub coarse_tiles_active: u32,
    pub fine_tiles_scheduled: u32,
    pub tasks_total: u32,
    pub tasks_coalesced: u32,
    pub tasks_excluded_verified: u32,
    pub tasks_candidate_rechecked: u32,
    pub fallback_dropped_slots: u32,
    pub fallback_forged_normals: u32,
    pub fallback_forged_stock_cuts: u32,
    pub fallback_ring_overflows: u32,
    pub fallback_device_errors: u32,
    pub last_device_error: Option<String>,
}

/// Verify EVERY GPU certificate slot against `queries` (mapped via `spans`) and `mesh`
/// in IEEE-754 `f64`. Never trusts any GPU exclusion without CPU `f64` proof; any
/// `SLOT_UNSET`, mismatched `task_id`, missing slot, failed `n_sep`, or ring overflow
/// produces `BroadPhaseDecision::Fallback` for exact CPU recomputation (NEVER false Pass!).
pub fn verify_task_certificates(
    mesh: &VerifiedMesh,
    queries: &[BroadPhaseOpQuery],
    spans: &[CoalescedTaskSpan],
    certs: &[RawGpuTaskCert],
    global_ring_overflow: bool,
    stats: &mut ProofAuditStats,
) -> Vec<BroadPhaseDecision> {
    let mut out = vec![BroadPhaseDecision::Fallback; queries.len()];

    if global_ring_overflow {
        stats.fallback_ring_overflows = stats.fallback_ring_overflows.saturating_add(1);
    }

    // If certificate buffer length does not match expected span count, treat missing slots as dropped.
    for (span_idx, span) in spans.iter().enumerate() {
        let Some(cert) = certs.get(span_idx) else {
            stats.fallback_dropped_slots = stats
                .fallback_dropped_slots
                .saturating_add(span.source_task_ids.len() as u32);
            continue;
        };

        if cert.tag == SLOT_UNSET || cert.task_id != span.span_id {
            stats.fallback_dropped_slots = stats
                .fallback_dropped_slots
                .saturating_add(span.source_task_ids.len() as u32);
            continue;
        }

        if global_ring_overflow || (cert.flags & CERT_FLAG_RING_OVERFLOW) != 0 {
            if !global_ring_overflow {
                stats.fallback_ring_overflows = stats.fallback_ring_overflows.saturating_add(1);
            }
            for &orig_id in &span.source_task_ids {
                out[orig_id] = BroadPhaseDecision::Fallback;
            }
            continue;
        }

        match cert.tag {
            SLOT_EXCLUDED => {
                let normal_f64 = [
                    cert.n_sep[0] as f64,
                    cert.n_sep[1] as f64,
                    cert.n_sep[2] as f64,
                ];
                // Independently verify separating normal in CPU f64 for EVERY constituent query!
                for &orig_id in &span.source_task_ids {
                    if verify_op_separating_plane(&queries[orig_id], mesh, normal_f64) {
                        out[orig_id] = BroadPhaseDecision::Excluded {
                            separating_normal: normal_f64,
                        };
                        stats.tasks_excluded_verified =
                            stats.tasks_excluded_verified.saturating_add(1);
                    } else {
                        // Forged or inaccurate separating normal -> reject fail-closed!
                        stats.fallback_forged_normals =
                            stats.fallback_forged_normals.saturating_add(1);
                        out[orig_id] = BroadPhaseDecision::Fallback;
                    }
                }
            }
            SLOT_CANDIDATE => {
                for &orig_id in &span.source_task_ids {
                    out[orig_id] = BroadPhaseDecision::Candidate {
                        hint_triangles: Vec::new(),
                    };
                    stats.tasks_candidate_rechecked =
                        stats.tasks_candidate_rechecked.saturating_add(1);
                }
            }
            _ => {
                stats.fallback_dropped_slots = stats
                    .fallback_dropped_slots
                    .saturating_add(span.source_task_ids.len() as u32);
            }
        }
    }

    out
}

/// One GPU-reported sparse Tri-Dexel stock cell with dual 64-bit packed bounds
/// `((z_10nm << 32) | seg_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedStockCell {
    pub cell_x: u32,
    pub cell_y: u32,
    pub packed_lo: u64,
    pub packed_hi: u64,
}

/// Outcome of CPU `f64` verification of a GPU 64-bit packed causal stock-cut witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CausalStockVerdict {
    /// Certified sound: `S_lo <= S_hi`, `seg_id < s_curr`, and conservative `f64` flute envelope holds.
    Certified,
    /// Forged or invalid stock cut detected -> MUST fall back to exact CPU `DexelStock` or `Unknown`!
    Forged(&'static str),
}

/// CPU `O(1)` `f64` causal stock-cut prover for one packed 64-bit Tri-Dexel cell
/// `((z_hi_10nm << 32) | seg_id)` queried at current operation index `s_curr`.
pub fn verify_causal_stock_cut(
    cell: PackedStockCell,
    s_curr: usize,
    stock_bounds: &BoundsMm,
    pitch_mm: f64,
    queries: &[BroadPhaseOpQuery],
) -> CausalStockVerdict {
    if !stock_bounds.valid() || !pitch_mm.is_finite() || pitch_mm <= 0.0 {
        return CausalStockVerdict::Forged("invalid_stock_grid");
    }
    let (z_lo_q, _seg_lo) = unpack_stock_cell(cell.packed_lo);
    let (z_hi_q, cut_seg_id) = unpack_stock_cell(cell.packed_hi);

    // 1. Dual-bound monotonicity invariant: S_lo <= S_hi.
    if z_lo_q > z_hi_q {
        return CausalStockVerdict::Forged("inverted_dual_stock_bounds");
    }

    let origin_z = stock_bounds.min[2];
    let init_top_q = encode_z_hi_10nm(stock_bounds.max[2], origin_z);

    // 2. Uncut raw stock sentinel (`seg_id == u32::MAX`) cannot claim lowered height.
    if cut_seg_id == u32::MAX {
        return if z_hi_q >= init_top_q {
            CausalStockVerdict::Certified
        } else {
            CausalStockVerdict::Forged("uncut_sentinel_lowered_height")
        };
    }

    // 3. Strict causal ordering: cut MUST come from a strictly earlier operation (`seg_id < s_curr`).
    let seg_idx = cut_seg_id as usize;
    if seg_idx >= s_curr || seg_idx >= queries.len() {
        return CausalStockVerdict::Forged("non_causal_future_or_oob_seg_id");
    }

    let seg = &queries[seg_idx];
    // 4. Only cutting flute moves can lower `S_hi` (rapids / dog-legs never remove certified stock).
    if !seg.is_cutting || seg.is_dog_leg || seg.tool_radius_mm <= 0.0 {
        return CausalStockVerdict::Forged("non_cutting_segment_claimed_cut");
    }

    // 5. Conservative `f64` swept-flute envelope check at cell center `(xc, yc)`.
    let xc = stock_bounds.min[0] + (cell.cell_x as f64 + 0.5) * pitch_mm;
    let yc = stock_bounds.min[1] + (cell.cell_y as f64 + 0.5) * pitch_mm;
    let half_diag = 0.5 * std::f64::consts::SQRT_2 * pitch_mm;

    let (d_center, z_at_closest, chord_err, z_guard) = if let Some(a) = &seg.arc_setup {
        let n = ((a.radius_mm * a.sweep_rad.abs() / (0.25 * pitch_mm)).ceil() as usize).clamp(8, 512);
        let dtheta = a.sweep_rad.abs() / (n as f64);
        let c_err = 0.125 * a.radius_mm * dtheta * dtheta + a.radius_mismatch_mm;
        let z_g = 0.5 * (a.z1_mm - a.z0_mm).abs() / (n as f64);
        let mut best_d2 = f64::INFINITY;
        let mut best_z = seg.start_setup_mm[2].max(seg.end_setup_mm[2]);
        let mut prev = a.point_at(0.0);
        for k in 1..=n {
            let cur = a.point_at((k as f64) / (n as f64));
            let svx = cur[0] - prev[0];
            let svy = cur[1] - prev[1];
            let svv = svx * svx + svy * svy;
            let t = if svv > 0.0 {
                (((xc - prev[0]) * svx + (yc - prev[1]) * svy) / svv).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let dx = xc - (prev[0] + t * svx);
            let dy = yc - (prev[1] + t * svy);
            let d2 = dx * dx + dy * dy;
            if d2 < best_d2 {
                best_d2 = d2;
                best_z = prev[2] + t * (cur[2] - prev[2]);
            }
            prev = cur;
        }
        (best_d2.sqrt(), best_z, c_err, z_g)
    } else {
        let vx = seg.end_setup_mm[0] - seg.start_setup_mm[0];
        let vy = seg.end_setup_mm[1] - seg.start_setup_mm[1];
        let vv = vx * vx + vy * vy;
        if vv > 0.0 {
            let t = (((xc - seg.start_setup_mm[0]) * vx + (yc - seg.start_setup_mm[1]) * vy) / vv)
                .clamp(0.0, 1.0);
            let dx = xc - (seg.start_setup_mm[0] + t * vx);
            let dy = yc - (seg.start_setup_mm[1] + t * vy);
            let z_t = seg.start_setup_mm[2] + t * (seg.end_setup_mm[2] - seg.start_setup_mm[2]);
            (cr_hypot(dx, dy), z_t, 0.0, 0.0)
        } else {
            let d = cr_hypot(xc - seg.start_setup_mm[0], yc - seg.start_setup_mm[1]);
            (d, seg.start_setup_mm[2].min(seg.end_setup_mm[2]), 0.0, 0.0)
        }
    };

    // Entire cell must lie strictly inside swept flute disk.
    if d_center + half_diag + chord_err > seg.tool_radius_mm + 1e-9 {
        return CausalStockVerdict::Forged("cell_outside_cutting_flute_footprint");
    }

    // Flute top must genuinely reach the uncut stock ceiling (no invented cutting reach).
    if stock_bounds.max[2] > z_at_closest - z_guard + seg.flute_length_mm + 1e-9 {
        return CausalStockVerdict::Forged("flute_reach_insufficient_for_stock_top");
    }

    // Reported `z_hi` must NOT lie below the conservative cut floor of `seg`.
    let claimed_z_hi = decode_z_10nm(z_hi_q, origin_z);
    let min_allowed_z_hi = (z_at_closest + z_guard).max(origin_z) - 2e-5; // 20 nm quantization guard
    if claimed_z_hi < min_allowed_z_hi {
        return CausalStockVerdict::Forged("forged_cut_depth_below_tool_tip");
    }

    CausalStockVerdict::Certified
}

// ---------------------------------------------------------------------------
// Adversarial Fault Injection & Execution Backend Configuration
// ---------------------------------------------------------------------------

/// Adversarial `G9` fault mode injectable on either subprocess or in-process GPU dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum GpuFaultSpec {
    #[default]
    None,
    DropSlot { task_id: u32 },
    ForgeExclusionNormal { task_id: u32, normal: [f32; 3] },
    ForgeStockCut { cell_index: u32, forged_z_hi_10nm: u32, forged_seg_id: u32 },
    OverflowCandidateRing { max_entries: u32 },
    InfiniteLoopTimeout { sleep_ms: u64 },
}

impl GpuFaultSpec {
    fn encode_wire(&self, out: &mut Vec<u8>) {
        match *self {
            Self::None => {
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&[0u8; 20]);
            }
            Self::DropSlot { task_id } => {
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.extend_from_slice(&[0u8; 16]);
            }
            Self::ForgeExclusionNormal { task_id, normal } => {
                out.extend_from_slice(&2u32.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.extend_from_slice(&normal[0].to_le_bytes());
                out.extend_from_slice(&normal[1].to_le_bytes());
                out.extend_from_slice(&normal[2].to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            Self::ForgeStockCut { cell_index, forged_z_hi_10nm, forged_seg_id } => {
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&cell_index.to_le_bytes());
                out.extend_from_slice(&forged_z_hi_10nm.to_le_bytes());
                out.extend_from_slice(&forged_seg_id.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
            }
            Self::OverflowCandidateRing { max_entries } => {
                out.extend_from_slice(&4u32.to_le_bytes());
                out.extend_from_slice(&max_entries.to_le_bytes());
                out.extend_from_slice(&[0u8; 16]);
            }
            Self::InfiniteLoopTimeout { sleep_ms } => {
                out.extend_from_slice(&5u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
                out.extend_from_slice(&sleep_ms.to_le_bytes());
            }
        }
    }
}

/// Execution mode requested over IPC to `hiram-gpu-exec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuExecMode {
    AutoGpu = 0,
    MetalOnly = 1,
    VulkanOnly = 2,
    CpuOnly = 3,
}

/// Configuration for launching supervised headless `hiram-gpu-exec` via `platform::run_monitored`.
#[derive(Clone, Debug)]
pub struct SubprocessGpuConfig {
    pub binary_path: PathBuf,
    pub mode: GpuExecMode,
    pub cache_dir: Option<PathBuf>,
    pub timeout_secs: u64,
    pub max_cb_ms: u64,
    pub ring_capacity: u32,
    pub vram_budget_bytes: u64,
    pub fault: GpuFaultSpec,
    /// Optional extra environment overrides (e.g. `VK_DRIVER_FILES=lvp_icd.json` for negative test).
    pub extra_env: Vec<(String, String)>,
}

impl SubprocessGpuConfig {
    pub fn new(binary_path: PathBuf, mode: GpuExecMode) -> Self {
        Self {
            binary_path,
            mode,
            cache_dir: None,
            timeout_secs: 15,
            max_cb_ms: MAX_COMMAND_BUFFER_MS,
            ring_capacity: 65_536,
            vram_budget_bytes: MAX_VRAM_BUDGET_BYTES,
            fault: GpuFaultSpec::None,
            extra_env: Vec::new(),
        }
    }
}

/// Policy controlling how unrecoverable GPU device faults (timeout, software ICD rejection,
/// `device_unavailable`) map into final verification verdicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuFallbackPolicy {
    /// Fall back to exact CPU `f64` narrow-phase recomputation (preserves exact `Pass`/`Fail`/`Unknown`
    /// and 100% bit-identical `verificationContentSha256`).
    RecomputeOnCpu,
    /// Map unrecoverable device fault/timeout fail-closed to `VerifyVerdict::Unknown` (NEVER `Pass`).
    FailClosedUnknownOnDeviceFault,
}

#[derive(Clone, Debug)]
enum DispatchBackend {
    Subprocess(SubprocessGpuConfig),
    InProcessDeterministic {
        backend_label: String,
        fault: GpuFaultSpec,
        ring_capacity: u32,
        vram_budget_bytes: u64,
    },
}

/// Split-trust GPU broad-phase accelerator implementing `BroadPhaseAccelerator`.
pub struct GpuProofAccelerator {
    backend: DispatchBackend,
    audit: Mutex<ProofAuditStats>,
}

impl GpuProofAccelerator {
    /// Create an accelerator backed by supervised headless `hiram-gpu-exec` subprocess IPC.
    pub fn subprocess(cfg: SubprocessGpuConfig) -> Self {
        let label = match cfg.mode {
            GpuExecMode::AutoGpu => "hiram-gpu-exec:auto-gpu",
            GpuExecMode::MetalOnly => "hiram-gpu-exec:metal",
            GpuExecMode::VulkanOnly => "hiram-gpu-exec:vulkan",
            GpuExecMode::CpuOnly => "hiram-gpu-exec:cpu-only",
        };
        Self {
            backend: DispatchBackend::Subprocess(cfg),
            audit: Mutex::new(ProofAuditStats {
                backend: label.to_owned(),
                os_version: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
                ..Default::default()
            }),
        }
    }

    /// Create a deterministic in-process broad-phase oracle with optional `G9` fault injection.
    pub fn in_process(backend_label: impl Into<String>, fault: GpuFaultSpec) -> Self {
        let label = backend_label.into();
        Self {
            backend: DispatchBackend::InProcessDeterministic {
                backend_label: label.clone(),
                fault,
                ring_capacity: 65_536,
                vram_budget_bytes: MAX_VRAM_BUDGET_BYTES,
            },
            audit: Mutex::new(ProofAuditStats {
                backend: label,
                os_version: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
                ..Default::default()
            }),
        }
    }

    /// Snapshot the accumulated proof audit & fallback statistics.
    pub fn audit_stats(&self) -> ProofAuditStats {
        self.audit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Dispatch a stock-cut batch to `hiram-gpu-exec` (or deterministic oracle) and verify
    /// EVERY returned 64-bit packed cell against `verify_causal_stock_cut`!
    pub fn screen_and_verify_stock_cuts(
        &self,
        stock_bounds: &BoundsMm,
        pitch_mm: f64,
        queries: &[BroadPhaseOpQuery],
        query_at_op_index: usize,
    ) -> Result<(Vec<PackedStockCell>, u32)> {
        if !stock_bounds.valid() || !pitch_mm.is_finite() || pitch_mm <= 0.0 {
            return Err("invalid_dexel_stock");
        }
        let nx = (((stock_bounds.max[0] - stock_bounds.min[0]) / pitch_mm).ceil() as u32).clamp(1, 64);
        let ny = (((stock_bounds.max[1] - stock_bounds.min[1]) / pitch_mm).ceil() as u32).clamp(1, 64);
        let init_q = encode_z_hi_10nm(stock_bounds.max[2], stock_bounds.min[2]);

        let (packed_lo, packed_hi) = match &self.backend {
            DispatchBackend::Subprocess(cfg) => {
                self.dispatch_subprocess_stock(cfg, stock_bounds, pitch_mm, nx, ny, init_q, queries, query_at_op_index)?
            }
            DispatchBackend::InProcessDeterministic { fault, .. } => {
                let mut lo = vec![pack_stock_cell(init_q, u32::MAX); 4096];
                let mut hi = vec![pack_stock_cell(init_q, u32::MAX); 4096];
                let half_diag = 0.5 * std::f64::consts::SQRT_2 * pitch_mm;
                for (seg_id, q) in queries.iter().take(query_at_op_index).enumerate() {
                    if !q.is_cutting || q.is_dog_leg {
                        continue;
                    }
                    for cy in 0..ny {
                        let yc = stock_bounds.min[1] + (cy as f64 + 0.5) * pitch_mm;
                        for cx in 0..nx {
                            let xc = stock_bounds.min[0] + (cx as f64 + 0.5) * pitch_mm;
                            let idx = (cy as usize) * 64 + (cx as usize);
                            let vx = q.end_setup_mm[0] - q.start_setup_mm[0];
                            let vy = q.end_setup_mm[1] - q.start_setup_mm[1];
                            let vv = vx * vx + vy * vy;
                            let (d, z_at) = if vv > 0.0 {
                                let t = (((xc - q.start_setup_mm[0]) * vx + (yc - q.start_setup_mm[1]) * vy) / vv)
                                    .clamp(0.0, 1.0);
                                let dx = xc - (q.start_setup_mm[0] + t * vx);
                                let dy = yc - (q.start_setup_mm[1] + t * vy);
                                (cr_hypot(dx, dy), q.start_setup_mm[2] + t * (q.end_setup_mm[2] - q.start_setup_mm[2]))
                            } else {
                                (
                                    cr_hypot(xc - q.start_setup_mm[0], yc - q.start_setup_mm[1]),
                                    q.start_setup_mm[2].min(q.end_setup_mm[2]),
                                )
                            };
                            if d - half_diag <= q.tool_radius_mm {
                                let zq = encode_z_lo_10nm(
                                    q.start_setup_mm[2].min(q.end_setup_mm[2]).max(stock_bounds.min[2]),
                                    stock_bounds.min[2],
                                );
                                lo[idx] = lo[idx].min(pack_stock_cell(zq, seg_id as u32));
                            }
                            if d + half_diag <= q.tool_radius_mm
                                && stock_bounds.max[2] <= z_at + q.flute_length_mm
                            {
                                let zq = encode_z_hi_10nm(z_at.max(stock_bounds.min[2]), stock_bounds.min[2]);
                                hi[idx] = hi[idx].min(pack_stock_cell(zq, seg_id as u32));
                            }
                        }
                    }
                }
                if let GpuFaultSpec::ForgeStockCut {
                    cell_index,
                    forged_z_hi_10nm,
                    forged_seg_id,
                } = *fault
                    && let Some(slot) = hi.get_mut(cell_index as usize)
                {
                    *slot = pack_stock_cell(forged_z_hi_10nm, forged_seg_id);
                }
                (lo, hi)
            }
        };

        let mut verified_cells = Vec::new();
        let mut forged_count = 0u32;
        for cy in 0..ny {
            for cx in 0..nx {
                let idx = (cy as usize) * 64 + (cx as usize);
                let (Some(&plo), Some(&phi)) = (packed_lo.get(idx), packed_hi.get(idx)) else {
                    forged_count = forged_count.saturating_add(1);
                    continue;
                };
                let cell = PackedStockCell {
                    cell_x: cx,
                    cell_y: cy,
                    packed_lo: plo,
                    packed_hi: phi,
                };
                match verify_causal_stock_cut(cell, query_at_op_index, stock_bounds, pitch_mm, queries) {
                    CausalStockVerdict::Certified => verified_cells.push(cell),
                    CausalStockVerdict::Forged(_) => {
                        forged_count = forged_count.saturating_add(1);
                    }
                }
            }
        }

        if forged_count > 0 {
            let mut st = self.audit.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.fallback_forged_stock_cuts =
                st.fallback_forged_stock_cuts.saturating_add(forged_count);
        }

        Ok((verified_cells, forged_count))
    }

    fn dispatch_subprocess_screen(
        &self,
        cfg: &SubprocessGpuConfig,
        mesh: &VerifiedMesh,
        spans: &[CoalescedTaskSpan],
        max_gouge_mm: f64,
        stats: &mut ProofAuditStats,
    ) -> Result<(Vec<RawGpuTaskCert>, bool)> {
        let mut payload = Vec::with_capacity(128 + spans.len() * 80);
        payload.push(cfg.mode as u8);
        cfg.fault.encode_wire(&mut payload);
        payload.extend_from_slice(&cfg.max_cb_ms.min(MAX_COMMAND_BUFFER_MS).to_le_bytes());
        payload.extend_from_slice(&cfg.ring_capacity.to_le_bytes());
        payload.extend_from_slice(&cfg.vram_budget_bytes.min(MAX_VRAM_BUDGET_BYTES).to_le_bytes());

        // Conservative mesh bounds rounded outward in f32.
        for f in [
            f64_to_f32_down(mesh.bounds_mm.min[0]),
            f64_to_f32_down(mesh.bounds_mm.min[1]),
            f64_to_f32_down(mesh.bounds_mm.min[2]),
            f64_to_f32_up(mesh.reference.eps_chord_mm),
            f64_to_f32_up(mesh.bounds_mm.max[0]),
            f64_to_f32_up(mesh.bounds_mm.max[1]),
            f64_to_f32_up(mesh.bounds_mm.max[2]),
            f64_to_f32_up(max_gouge_mm),
        ] {
            payload.extend_from_slice(&f.to_le_bytes());
        }

        payload.extend_from_slice(&(spans.len() as u32).to_le_bytes());
        for s in spans {
            let q = &s.representative;
            let mut flags = 0u32;
            if q.is_dog_leg {
                flags |= 1 << 0;
            }
            if q.is_cutting {
                flags |= 1 << 1;
            }
            if q.arc_setup.is_some() {
                flags |= 1 << 2;
            }
            payload.extend_from_slice(&s.span_id.to_le_bytes());
            payload.extend_from_slice(&flags.to_le_bytes());
            for f in [
                f64_to_f32_down(s.merged_aabb.min[0]),
                f64_to_f32_down(s.merged_aabb.min[1]),
                f64_to_f32_down(s.merged_aabb.min[2]),
                f64_to_f32_up(s.merged_aabb.max[0]),
                f64_to_f32_up(s.merged_aabb.max[1]),
                f64_to_f32_up(s.merged_aabb.max[2]),
                q.start_setup_mm[0] as f32,
                q.start_setup_mm[1] as f32,
                q.start_setup_mm[2] as f32,
                q.tool_radius_mm as f32,
                q.end_setup_mm[0] as f32,
                q.end_setup_mm[1] as f32,
                q.end_setup_mm[2] as f32,
                q.flute_length_mm as f32,
                q.stickout_mm as f32,
                q.holder_radius_mm as f32,
                q.holder_length_mm as f32,
                0.0f32,
            ] {
                payload.extend_from_slice(&f.to_le_bytes());
            }
        }

        let reply = run_gpu_exec_ipc(cfg, OP_SCREEN_TASKS, &payload, stats)?;
        let mut c = WireCursor::new(&reply);
        let status = c.u32()?;
        let err_msg = c.string()?;
        let tel = decode_wire_telemetry(&mut c)?;
        let tel_ring_overflow = tel.ring_overflow;
        apply_wire_telemetry(stats, tel);

        if status != GPU_STATUS_OK {
            stats.fallback_device_errors = stats.fallback_device_errors.saturating_add(1);
            stats.last_device_error = Some(if err_msg.is_empty() {
                format!("gpu_exec_status_{status}")
            } else {
                err_msg
            });
            return Err(map_gpu_status_to_err(status));
        }

        let n_certs = c.u32()? as usize;
        if n_certs > 500_000 {
            return Err("gpu_invalid_reply");
        }
        let mut certs = Vec::with_capacity(n_certs);
        for _ in 0..n_certs {
            certs.push(RawGpuTaskCert {
                tag: c.u32()?,
                task_id: c.u32()?,
                candidate_count: c.u32()?,
                first_candidate: c.u32()?,
                n_sep: [c.f32()?, c.f32()?, c.f32()?],
                flags: c.u32()?,
            });
        }
        let _n_ring = c.u32()?;
        let overflow = tel_ring_overflow || tel_ring_overflow_from_certs(&certs);
        Ok((certs, overflow))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_subprocess_stock(
        &self,
        cfg: &SubprocessGpuConfig,
        stock_bounds: &BoundsMm,
        pitch_mm: f64,
        nx: u32,
        ny: u32,
        init_q: u32,
        queries: &[BroadPhaseOpQuery],
        limit_ops: usize,
    ) -> Result<(Vec<u64>, Vec<u64>)> {
        let mut payload = Vec::with_capacity(256 + limit_ops * 48);
        payload.push(cfg.mode as u8);
        cfg.fault.encode_wire(&mut payload);
        payload.extend_from_slice(&cfg.max_cb_ms.min(MAX_COMMAND_BUFFER_MS).to_le_bytes());
        payload.extend_from_slice(&cfg.vram_budget_bytes.min(MAX_VRAM_BUDGET_BYTES).to_le_bytes());

        let cutting_segs: Vec<(usize, &BroadPhaseOpQuery)> = queries
            .iter()
            .take(limit_ops)
            .enumerate()
            .filter(|(_, q)| q.is_cutting && !q.is_dog_leg && q.arc_setup.is_none())
            .collect();

        for f in [
            stock_bounds.min[0] as f32,
            stock_bounds.min[1] as f32,
            stock_bounds.min[2] as f32,
            pitch_mm as f32,
            stock_bounds.max[2] as f32,
        ] {
            payload.extend_from_slice(&f.to_le_bytes());
        }
        for u in [nx, ny, 1u32, 1u32, 1u32, cutting_segs.len() as u32, init_q] {
            payload.extend_from_slice(&u.to_le_bytes());
        }
        // 1 active 64x64 tile at (0, 0)
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());

        payload.extend_from_slice(&(cutting_segs.len() as u32).to_le_bytes());
        for (seg_id, q) in cutting_segs {
            payload.extend_from_slice(&(seg_id as u32).to_le_bytes());
            payload.extend_from_slice(&1u32.to_le_bytes());
            for f in [
                q.start_setup_mm[0] as f32,
                q.start_setup_mm[1] as f32,
                q.start_setup_mm[2] as f32,
                q.end_setup_mm[0] as f32,
                q.end_setup_mm[1] as f32,
                q.end_setup_mm[2] as f32,
                q.tool_radius_mm as f32,
                q.flute_length_mm as f32,
                stock_bounds.min[2] as f32,
                0.0f32,
            ] {
                payload.extend_from_slice(&f.to_le_bytes());
            }
        }

        let mut st = self.audit.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let reply = run_gpu_exec_ipc(cfg, OP_STOCK_CUT, &payload, &mut st)?;
        let mut c = WireCursor::new(&reply);
        let status = c.u32()?;
        let err_msg = c.string()?;
        let tel = decode_wire_telemetry(&mut c)?;
        apply_wire_telemetry(&mut st, tel);
        if status != GPU_STATUS_OK {
            st.fallback_device_errors = st.fallback_device_errors.saturating_add(1);
            st.last_device_error = Some(if err_msg.is_empty() {
                format!("gpu_exec_status_{status}")
            } else {
                err_msg
            });
            return Err(map_gpu_status_to_err(status));
        }
        let n_lo = c.u32()? as usize;
        if n_lo > 2_000_000 {
            return Err("gpu_invalid_reply");
        }
        let mut packed_lo = Vec::with_capacity(n_lo);
        for _ in 0..n_lo {
            packed_lo.push(c.u64()?);
        }
        let n_hi = c.u32()? as usize;
        if n_hi > 2_000_000 {
            return Err("gpu_invalid_reply");
        }
        let mut packed_hi = Vec::with_capacity(n_hi);
        for _ in 0..n_hi {
            packed_hi.push(c.u64()?);
        }
        Ok((packed_lo, packed_hi))
    }
}

fn tel_ring_overflow_from_certs(certs: &[RawGpuTaskCert]) -> bool {
    certs.iter().any(|c| (c.flags & CERT_FLAG_RING_OVERFLOW) != 0)
}

impl BroadPhaseAccelerator for GpuProofAccelerator {
    fn backend_name(&self) -> &str {
        match &self.backend {
            DispatchBackend::Subprocess(cfg) => match cfg.mode {
                GpuExecMode::AutoGpu => "hiram-gpu-exec:auto-gpu",
                GpuExecMode::MetalOnly => "hiram-gpu-exec:metal",
                GpuExecMode::VulkanOnly => "hiram-gpu-exec:vulkan",
                GpuExecMode::CpuOnly => "hiram-gpu-exec:cpu-only",
            },
            DispatchBackend::InProcessDeterministic { backend_label, .. } => backend_label.as_str(),
        }
    }

    fn screen_mesh_ops(
        &self,
        mesh: &VerifiedMesh,
        queries: &[BroadPhaseOpQuery],
        max_gouge_mm: f64,
    ) -> Result<Vec<BroadPhaseDecision>> {
        // 1. CPU f64 Segment-BVH construction + dense task_id assignment.
        let bvh = SegmentBvh::build(queries);
        let spans = coalesce_collinear_queries(queries, &bvh.task_aabbs);
        let tile_sched =
            schedule_adaptive_tiles(&mesh.bounds_mm, &bvh, mesh.reference.eps_chord_mm, max_gouge_mm);

        let vram_budget = match &self.backend {
            DispatchBackend::Subprocess(cfg) => cfg.vram_budget_bytes.min(MAX_VRAM_BUDGET_BYTES),
            DispatchBackend::InProcessDeterministic { vram_budget_bytes, .. } => {
                (*vram_budget_bytes).min(MAX_VRAM_BUDGET_BYTES)
            }
        };
        let max_tool_len = queries
            .iter()
            .map(|q| q.stickout_mm + q.holder_length_mm)
            .fold(0.0f64, f64::max);
        let z_bands = plan_z_bands(
            mesh.bounds_mm.min[2],
            mesh.bounds_mm.max[2],
            max_tool_len + mesh.reference.eps_chord_mm,
            tile_sched.fine_tiles_scheduled,
            vram_budget,
        );

        let mut stats = self.audit.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        stats.tasks_total = queries.len() as u32;
        stats.tasks_coalesced = spans.len() as u32;
        stats.coarse_tiles_total = tile_sched.coarse_tiles_total;
        stats.coarse_tiles_active = tile_sched.coarse_tiles_active;
        stats.fine_tiles_scheduled = tile_sched.fine_tiles_scheduled;
        stats.z_band_count = z_bands.len() as u32;
        stats.vram_budget_bytes = vram_budget;
        stats.last_device_error = None;

        if queries.is_empty() {
            return Ok(Vec::new());
        }

        // 2. Dispatch coalesced tasks to GPU subprocess (or deterministic oracle).
        let (certs, global_ring_overflow) = match &self.backend {
            DispatchBackend::Subprocess(cfg) => {
                match self.dispatch_subprocess_screen(cfg, mesh, &spans, max_gouge_mm, &mut stats) {
                    Ok(pair) => pair,
                    Err(code) => {
                        return Err(code);
                    }
                }
            }
            DispatchBackend::InProcessDeterministic {
                fault, ring_capacity, ..
            } => {
                if let GpuFaultSpec::InfiniteLoopTimeout { .. } = fault {
                    stats.fallback_device_errors = stats.fallback_device_errors.saturating_add(1);
                    stats.last_device_error = Some("gpu_timeout: simulated infinite-loop shader".to_owned());
                    return Err("deadline");
                }
                let margin = mesh.reference.eps_chord_mm + 1e-4;
                let mut raw = Vec::with_capacity(spans.len());
                let mut ring_used = 0u32;
                let effective_cap = match *fault {
                    GpuFaultSpec::OverflowCandidateRing { max_entries } => (*ring_capacity).min(max_entries),
                    _ => *ring_capacity,
                };
                let mut overflow = false;

                for s in &spans {
                    let a = &s.merged_aabb;
                    let sep = if a.min[2] > mesh.bounds_mm.max[2] + margin {
                        Some([0.0f32, 0.0, -1.0])
                    } else if a.max[2] < mesh.bounds_mm.min[2] - margin {
                        Some([0.0, 0.0, 1.0])
                    } else if a.min[0] > mesh.bounds_mm.max[0] + margin {
                        Some([-1.0, 0.0, 0.0])
                    } else if a.max[0] < mesh.bounds_mm.min[0] - margin {
                        Some([1.0, 0.0, 0.0])
                    } else if a.min[1] > mesh.bounds_mm.max[1] + margin {
                        Some([0.0, -1.0, 0.0])
                    } else if a.max[1] < mesh.bounds_mm.min[1] - margin {
                        Some([0.0, 1.0, 0.0])
                    } else {
                        None
                    };
                    if let Some(n) = sep {
                        raw.push(RawGpuTaskCert {
                            tag: SLOT_EXCLUDED,
                            task_id: s.span_id,
                            candidate_count: 0,
                            first_candidate: 0,
                            n_sep: n,
                            flags: 0,
                        });
                    } else {
                        let mut flags = 0u32;
                        let (count, first) = if ring_used < effective_cap {
                            let slot = ring_used;
                            ring_used += 1;
                            (1, slot)
                        } else {
                            overflow = true;
                            flags |= CERT_FLAG_RING_OVERFLOW;
                            (0, 0)
                        };
                        raw.push(RawGpuTaskCert {
                            tag: SLOT_CANDIDATE,
                            task_id: s.span_id,
                            candidate_count: count,
                            first_candidate: first,
                            n_sep: [0.0; 3],
                            flags,
                        });
                    }
                }

                // Apply adversarial G9 fault deterministically before CPU verification!
                match *fault {
                    GpuFaultSpec::DropSlot { task_id } => {
                        if let Some(c) = raw.get_mut(task_id as usize) {
                            *c = RawGpuTaskCert {
                                tag: SLOT_UNSET,
                                task_id: 0,
                                candidate_count: 0,
                                first_candidate: 0,
                                n_sep: [0.0; 3],
                                flags: 0,
                            };
                        }
                    }
                    GpuFaultSpec::ForgeExclusionNormal { task_id, normal } => {
                        if let Some(c) = raw.get_mut(task_id as usize) {
                            c.tag = SLOT_EXCLUDED;
                            c.task_id = task_id;
                            c.n_sep = normal;
                            c.flags = 0;
                        }
                    }
                    GpuFaultSpec::OverflowCandidateRing { max_entries } => {
                        if raw.iter().any(|c| c.tag == SLOT_CANDIDATE) {
                            overflow = true;
                            let mut seen = 0u32;
                            for c in &mut raw {
                                if c.tag == SLOT_CANDIDATE {
                                    if seen >= max_entries {
                                        c.flags |= CERT_FLAG_RING_OVERFLOW;
                                    }
                                    seen += 1;
                                }
                            }
                        }
                    }
                    GpuFaultSpec::None
                    | GpuFaultSpec::ForgeStockCut { .. }
                    | GpuFaultSpec::InfiniteLoopTimeout { .. } => {}
                }
                stats.command_buffer_count = z_bands.len().max(1) as u32;
                stats.vram_peak_bytes = z_bands
                    .iter()
                    .map(|b| b.estimated_vram_bytes)
                    .max()
                    .unwrap_or(0);
                (raw, overflow)
            }
        };

        // 3. Exhaustive CPU f64 verification of EVERY certificate slot.
        let decisions = verify_task_certificates(
            mesh,
            queries,
            &spans,
            &certs,
            global_ring_overflow,
            &mut stats,
        );
        Ok(decisions)
    }

    fn screen_stock_ops(
        &self,
        stock_bounds: &BoundsMm,
        queries: &[BroadPhaseOpQuery],
    ) -> Option<Result<Vec<BroadPhaseDecision>>> {
        if queries.is_empty() || !stock_bounds.valid() {
            return Some(Ok(Vec::new()));
        }
        // Verify causal stock cuts across the batch; any forged cut forces Fallback.
        match self.screen_and_verify_stock_cuts(stock_bounds, 1.0, queries, queries.len()) {
            Ok((_, forged)) => {
                if forged > 0 {
                    Some(Ok(vec![BroadPhaseDecision::Fallback; queries.len()]))
                } else {
                    Some(Ok(queries
                        .iter()
                        .map(|_| BroadPhaseDecision::Candidate {
                            hint_triangles: Vec::new(),
                        })
                        .collect()))
                }
            }
            Err(e) => Some(Err(e)),
        }
    }
}

/// Top-level split-trust `verify.v2` execution combining `verify_cvm_with_model`,
/// `GpuProofAccelerator`, `GpuFallbackPolicy`, `verify.canonical.v2` (`verificationContentSha256`),
/// and `verify.telemetry.v2` sidecar!
#[allow(clippy::too_many_arguments)]
pub fn verify_cvm_with_gpu_proof(
    program_bytes: &[u8],
    context_bytes: &[u8],
    ctx: &VerifyContext,
    policy: &ControllerPolicy,
    policy_bytes: Option<&[u8]>,
    mesh_bytes: Option<&[u8]>,
    model: Option<&VerifiedMesh>,
    dexel_stock: Option<&mut DexelStock>,
    accel: Option<&GpuProofAccelerator>,
    fallback_policy: GpuFallbackPolicy,
) -> Result<(ModelVerifyReport, VerifyArtifactBundleV2)> {
    let t0 = Instant::now();
    let dyn_accel: Option<&dyn BroadPhaseAccelerator> =
        accel.map(|a| a as &dyn BroadPhaseAccelerator);
    let mut report =
        verify_cvm_with_model(program_bytes, ctx, policy, model, dexel_stock, dyn_accel)?;
    let elapsed_ms = t0.elapsed().as_millis().min(u64::MAX as u128) as u64;

    let audit = accel.map(GpuProofAccelerator::audit_stats);

    // If strict fail-closed Unknown policy is requested and a fatal GPU device error/timeout
    // occurred (e.g. infinite-loop timeout or software Vulkan ICD rejection), hold `material_gouge`
    // as `Unknown` (never false `Pass`).
    if fallback_policy == GpuFallbackPolicy::FailClosedUnknownOnDeviceFault
        && let Some(ref st) = audit
        && st.fallback_device_errors > 0
        && let Some(ref err_msg) = st.last_device_error
    {
        for chk in &mut report.checks {
            if chk.id == "material_gouge" && chk.status == VerifyVerdict::Pass {
                chk.status = VerifyVerdict::Unknown;
                chk.reason = format!(
                    "held Unknown fail-closed after GPU device fault: {err_msg}"
                );
            }
        }
        report.verdict = if report.checks.iter().any(|c| c.status == VerifyVerdict::Fail) {
            VerifyVerdict::Fail
        } else if report.checks.iter().any(|c| c.status == VerifyVerdict::Unknown) {
            VerifyVerdict::Unknown
        } else {
            VerifyVerdict::Pass
        };
    }

    let inputs = CanonicalInputs {
        program_sha256: sha256(program_bytes),
        context_sha256: sha256(context_bytes),
        mesh_sha256: mesh_bytes.map(sha256),
        policy_sha256: policy_bytes.map(sha256),
        reference_sha256: None,
    };
    let canonical = VerifyCanonicalV2::from_report(&inputs, &report)?;
    let canonical_bytes = canonical.to_canonical_json_bytes()?;
    let content_sha = sha256(&canonical_bytes);

    let telemetry = match audit {
        Some(st) => VerifyTelemetryV2 {
            schema_version: VERIFY_CANONICAL_V2_SCHEMA,
            kind: VERIFY_TELEMETRY_V2_KIND.to_owned(),
            backend: st.backend,
            device_name: st.device_name,
            device_registry_id: st.device_registry_id,
            driver_version: None,
            os_version: st.os_version,
            binary_archive_hit: st.binary_archive_hit,
            elapsed_ms,
            max_command_buffer_ms: st.max_command_buffer_ms,
            command_buffer_count: st.command_buffer_count,
            vram_budget_bytes: st.vram_budget_bytes,
            vram_peak_bytes: st.vram_peak_bytes,
            z_band_count: st.z_band_count,
            coarse_tiles_total: st.coarse_tiles_total,
            coarse_tiles_active: st.coarse_tiles_active,
            fine_tiles_scheduled: st.fine_tiles_scheduled,
            tasks_total: st.tasks_total,
            tasks_coalesced: st.tasks_coalesced,
            tasks_excluded_verified: st.tasks_excluded_verified,
            tasks_candidate_rechecked: st.tasks_candidate_rechecked,
            fallback_dropped_slots: st.fallback_dropped_slots,
            fallback_forged_normals: st.fallback_forged_normals,
            fallback_forged_stock_cuts: st.fallback_forged_stock_cuts,
            fallback_ring_overflows: st.fallback_ring_overflows,
            fallback_device_errors: st.fallback_device_errors,
            verification_content_sha256: content_sha.clone(),
        },
        None => VerifyTelemetryV2::cpu_reference(elapsed_ms, content_sha.clone()),
    };

    Ok((
        report,
        VerifyArtifactBundleV2 {
            canonical,
            canonical_bytes,
            verification_content_sha256: content_sha,
            telemetry,
        },
    ))
}

// ---------------------------------------------------------------------------
// Internal length-framed binary IPC helpers (mirrors crates/gpu-exec/src/ipc.rs)
// ---------------------------------------------------------------------------

#[inline]
fn f64_to_f32_down(v: f64) -> f32 {
    let f = v as f32;
    if (f as f64) > v { f.next_down() } else { f }
}

#[inline]
fn f64_to_f32_up(v: f64) -> f32 {
    let f = v as f32;
    if (f as f64) < v { f.next_up() } else { f }
}

fn build_ipc_frame(op: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("resource_limit");
    }
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.extend_from_slice(&IPC_MAGIC);
    frame.push(IPC_VERSION);
    frame.push(op);
    frame.extend_from_slice(&[0u8, 0u8]);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

fn parse_ipc_frame(bytes: &[u8], expected_op: u8) -> Result<&[u8]> {
    if bytes.len() < 12 {
        return Err("gpu_invalid_reply");
    }
    if bytes[0..4] != IPC_MAGIC || bytes[4] != IPC_VERSION || bytes[5] != expected_op {
        return Err("gpu_invalid_reply");
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if len > MAX_IPC_FRAME_BYTES || bytes.len() < 12 + len {
        return Err("gpu_invalid_reply");
    }
    Ok(&bytes[12..12 + len])
}

fn run_gpu_exec_ipc(
    cfg: &SubprocessGpuConfig,
    op: u8,
    payload: &[u8],
    stats: &mut ProofAuditStats,
) -> Result<Vec<u8>> {
    let frame = build_ipc_frame(op, payload)?;
    let mut cmd = Command::new(&cfg.binary_path);
    cmd.arg("exec");
    if cfg.mode == GpuExecMode::CpuOnly {
        cmd.arg("--cpu-only");
    }
    if let Some(dir) = &cfg.cache_dir {
        cmd.arg("--cache-dir").arg(dir);
    }
    cmd.env("VK_LOADER_DRIVERS_DISABLE", "*lvp*,*lavapipe*");
    for (k, v) in &cfg.extra_env {
        cmd.env(k, v);
    }

    let out = match run_monitored_with_options(
        &mut cmd,
        cfg.timeout_secs.max(1),
        None,
        None,
        MonitorOptions {
            limits: ProcessLimits {
                max_file_bytes: 64 << 20,
                max_cpu_secs: cfg.timeout_secs.saturating_add(5),
            },
            max_rss_bytes: Some(2 * 1024 * 1024 * 1024),
            stdin_bytes: Some(frame),
        },
        OutputCapture::bounded_stdout(MAX_IPC_FRAME_BYTES),
    ) {
        Ok(o) => o,
        Err(code) => {
            stats.fallback_device_errors = stats.fallback_device_errors.saturating_add(1);
            stats.last_device_error = Some(format!("gpu_subprocess_{code}"));
            return Err(code);
        }
    };

    if !out.status.success() {
        stats.fallback_device_errors = stats.fallback_device_errors.saturating_add(1);
        stats.last_device_error = Some(format!("gpu_subprocess_exit_{:?}", out.status.code()));
        return Err("gpu_exec_failed");
    }

    let rep_payload = match parse_ipc_frame(&out.stdout, op) {
        Ok(p) => p,
        Err(e) => {
            stats.fallback_device_errors = stats.fallback_device_errors.saturating_add(1);
            stats.last_device_error = Some(e.to_owned());
            return Err(e);
        }
    };
    Ok(rep_payload.to_vec())
}

fn map_gpu_status_to_err(status: u32) -> &'static str {
    match status {
        GPU_STATUS_DEVICE_UNAVAILABLE => "device_unavailable",
        GPU_STATUS_SOFTWARE_ADAPTER_REJECTED => "software_adapter_rejected",
        GPU_STATUS_UNSUPPORTED_ATOMIC_INT64 => "unsupported_atomic_int64",
        GPU_STATUS_FORBIDDEN_MPS => "forbidden_mps_active",
        GPU_STATUS_VRAM_BUDGET_EXCEEDED => "vram_budget_exceeded",
        GPU_STATUS_TIMEOUT_OR_GPU_ERROR => "deadline",
        _ => "gpu_exec_failed",
    }
}

struct WireTelemetry {
    backend: String,
    device_name: String,
    device_registry_id: u64,
    os_version: String,
    binary_archive_hit: bool,
    ring_overflow: bool,
    command_buffer_count: u32,
    max_cb_elapsed_us: u64,
    _total_gpu_elapsed_us: u64,
    peak_allocated_bytes: u64,
    vram_budget_bytes: u64,
}

fn decode_wire_telemetry(c: &mut WireCursor<'_>) -> Result<WireTelemetry> {
    Ok(WireTelemetry {
        backend: c.string()?,
        device_name: c.string()?,
        device_registry_id: c.u64()?,
        os_version: c.string()?,
        binary_archive_hit: c.u8()? != 0,
        ring_overflow: c.u8()? != 0,
        command_buffer_count: c.u32()?,
        max_cb_elapsed_us: c.u64()?,
        _total_gpu_elapsed_us: c.u64()?,
        peak_allocated_bytes: c.u64()?,
        vram_budget_bytes: c.u64()?,
    })
}

fn apply_wire_telemetry(stats: &mut ProofAuditStats, t: WireTelemetry) {
    if !t.backend.is_empty() {
        stats.backend = t.backend;
    }
    if !t.device_name.is_empty() {
        stats.device_name = Some(t.device_name);
    }
    if t.device_registry_id != 0 {
        stats.device_registry_id = Some(t.device_registry_id);
    }
    if !t.os_version.is_empty() {
        stats.os_version = t.os_version;
    }
    stats.binary_archive_hit = Some(t.binary_archive_hit);
    stats.command_buffer_count = stats
        .command_buffer_count
        .saturating_add(t.command_buffer_count);
    stats.max_command_buffer_ms = stats
        .max_command_buffer_ms
        .max(t.max_cb_elapsed_us.div_ceil(1_000));
    stats.vram_peak_bytes = stats.vram_peak_bytes.max(t.peak_allocated_bytes);
    if t.vram_budget_bytes > 0 {
        stats.vram_budget_bytes = t.vram_budget_bytes;
    }
}

struct WireCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or("gpu_invalid_reply")?;
        if end > self.buf.len() {
            return Err("gpu_invalid_reply");
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f32(&mut self) -> Result<f32> {
        Ok(f32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        if n > 65_536 {
            return Err("gpu_invalid_reply");
        }
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| "gpu_invalid_reply")
    }
}
