//! Deterministic fixed-point CPU reference implementation of `tridexel.metal` and
//! `fdm_bead.metal` for explicit `--cpu-only` mode and bit-exact GPU-vs-CPU parity checks.

use crate::ipc::{
    CERT_FLAG_RING_OVERFLOW, DispatchTelemetry, FDM_Z_SLAB_K_MAX, GpuCutSegment, GpuFdmBead,
    GpuFdmParams, GpuFdmResult, GpuFdmSlabBead, GpuMeshBounds, GpuNozzleCandidate,
    GpuNozzleOffset, GpuNozzleSample, GpuNozzleScreenParams, GpuNozzleScreenResult,
    GpuStockGridParams, GpuTaskCert, GpuTaskInput, GpuTileCoord, NOZZLE_OFFSET_KIND_SHROUD,
    NOZZLE_OFFSET_KIND_TIP, NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW,
    NOZZLE_RESULT_FLAG_GANTRY_COLLISION, NOZZLE_RESULT_FLAG_SHROUD_COLLISION,
    NOZZLE_RESULT_FLAG_SLAB_OVERFLOW, NOZZLE_RESULT_FLAG_TIP_COLLISION, NOZZLE_SAMPLE_FLAG_EXTRUDE,
    SLOT_CANDIDATE, SLOT_EXCLUDED, STATUS_INVALID_REQUEST, STATUS_VRAM_BUDGET_EXCEEDED,
    encode_z_hi_10nm, encode_z_lo_10nm, pack_nozzle_collision, pack_stock_cell,
};
use crate::limits::{MAX_COMMAND_BUFFER_MS, slice_batches_for_deadline};
use std::time::Instant;

/// Execute deterministic CPU fixed-point task screening matching `tridexel_screen_tasks`.
pub fn cpu_screen_tasks(
    bounds: &GpuMeshBounds,
    tasks: &[GpuTaskInput],
    max_cb_ms: u64,
    ring_capacity: u32,
    vram_budget_bytes: u64,
) -> (Vec<GpuTaskCert>, Vec<u32>, DispatchTelemetry) {
    let t0 = Instant::now();
    let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
    let slices = slice_batches_for_deadline(tasks.len(), 2, clamped_cb, 65_536).unwrap_or_default();

    let mut certs = vec![GpuTaskCert::default(); tasks.len()];
    let mut ring = Vec::new();
    let mut ring_overflow = false;
    let margin = bounds.eps_chord_mm + 1e-4f32;
    let mut max_cb_us = 0u64;

    for slice in &slices {
        let cb0 = Instant::now();
        for idx in slice.start..slice.start + slice.len {
            let t = tasks[idx];
            let sep = if t.min_z > bounds.max_z + margin {
                Some([0.0f32, 0.0, -1.0])
            } else if t.max_z < bounds.min_z - margin {
                Some([0.0, 0.0, 1.0])
            } else if t.min_x > bounds.max_x + margin {
                Some([-1.0, 0.0, 0.0])
            } else if t.max_x < bounds.min_x - margin {
                Some([1.0, 0.0, 0.0])
            } else if t.min_y > bounds.max_y + margin {
                Some([0.0, -1.0, 0.0])
            } else if t.max_y < bounds.min_y - margin {
                Some([0.0, 1.0, 0.0])
            } else {
                None
            };

            if let Some(n) = sep {
                certs[idx] = GpuTaskCert {
                    tag: SLOT_EXCLUDED,
                    task_id: t.task_id,
                    candidate_count: 0,
                    first_candidate: 0,
                    n_sep_x: n[0],
                    n_sep_y: n[1],
                    n_sep_z: n[2],
                    flags: 0,
                };
            } else {
                let mut cert = GpuTaskCert {
                    tag: SLOT_CANDIDATE,
                    task_id: t.task_id,
                    candidate_count: 0,
                    first_candidate: 0,
                    n_sep_x: 0.0,
                    n_sep_y: 0.0,
                    n_sep_z: 0.0,
                    flags: 0,
                };
                if (ring.len() as u32) < ring_capacity {
                    let slot = ring.len() as u32;
                    ring.push(t.task_id);
                    cert.candidate_count = 1;
                    cert.first_candidate = slot;
                } else {
                    ring_overflow = true;
                    cert.flags |= CERT_FLAG_RING_OVERFLOW;
                }
                certs[idx] = cert;
            }
        }
        let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
        max_cb_us = max_cb_us.max(cb_us);
    }

    let total_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let peak_bytes = (tasks.len() as u64)
        .saturating_mul(std::mem::size_of::<GpuTaskInput>() as u64)
        .saturating_add((certs.len() as u64).saturating_mul(std::mem::size_of::<GpuTaskCert>() as u64))
        .saturating_add((ring.capacity() as u64).saturating_mul(4));

    let telemetry = DispatchTelemetry {
        backend: "cpu-only-explicit".to_owned(),
        device_name: "cpu-fixed-point-ref".to_owned(),
        device_registry_id: 0,
        os_version: std::env::consts::OS.to_owned(),
        binary_archive_hit: false,
        command_buffer_count: slices.len().max(1) as u32,
        max_cb_elapsed_us: max_cb_us,
        total_gpu_elapsed_us: total_us,
        peak_allocated_bytes: peak_bytes,
        vram_budget_bytes,
        ring_overflow,
    };
    (certs, ring, telemetry)
}

/// Execute deterministic sparse 64x64 tiled Tri-Dexel stock cuts using exact 64-bit
/// packed `((z_10nm << 32) | seg_id)` min-reduction matching `tridexel_stock_cut` 1:1.
pub fn cpu_stock_cut(
    params: &GpuStockGridParams,
    active_tiles: &[GpuTileCoord],
    segments: &[GpuCutSegment],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> (Vec<u64>, Vec<u64>, DispatchTelemetry) {
    let t0 = Instant::now();
    let total_cells = active_tiles.len().saturating_mul(4096);
    let init_word = pack_stock_cell(params.init_z_10nm, u32::MAX);
    let mut packed_lo = vec![init_word; total_cells];
    let mut packed_hi = vec![init_word; total_cells];

    let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
    let slices = slice_batches_for_deadline(segments.len(), 20, clamped_cb, 4096).unwrap_or_default();
    let half_diag = std::f32::consts::FRAC_1_SQRT_2 * params.pitch_mm;
    let mut max_cb_us = 0u64;

    for slice in &slices {
        let cb0 = Instant::now();
        for (tile_idx, tc) in active_tiles.iter().enumerate() {
            let base = tile_idx * 4096;
            for ly in 0..64u32 {
                let gy = tc.tile_y * 64 + ly;
                if gy >= params.ny {
                    continue;
                }
                let yc = params.origin_y + (gy as f32 + 0.5) * params.pitch_mm;
                for lx in 0..64u32 {
                    let gx = tc.tile_x * 64 + lx;
                    if gx >= params.nx {
                        continue;
                    }
                    let xc = params.origin_x + (gx as f32 + 0.5) * params.pitch_mm;
                    let cell_idx = base + (ly as usize) * 64 + (lx as usize);

                    for seg in &segments[slice.start..slice.start + slice.len] {
                        if (seg.flags & 1) == 0 {
                            continue;
                        }
                        let min_x = seg.ax.min(seg.bx) - seg.radius_mm - half_diag - seg.chord_err_mm;
                        let max_x = seg.ax.max(seg.bx) + seg.radius_mm + half_diag + seg.chord_err_mm;
                        let min_y = seg.ay.min(seg.by) - seg.radius_mm - half_diag - seg.chord_err_mm;
                        let max_y = seg.ay.max(seg.by) + seg.radius_mm + half_diag + seg.chord_err_mm;
                        if xc < min_x || xc > max_x || yc < min_y || yc > max_y {
                            continue;
                        }

                        let vx = seg.bx - seg.ax;
                        let vy = seg.by - seg.ay;
                        let vv = vx * vx + vy * vy;
                        let (d_center, z_at) = if vv > 1e-12f32 {
                            let u = (((xc - seg.ax) * vx + (yc - seg.ay) * vy) / vv).clamp(0.0, 1.0);
                            let dx = xc - (seg.ax + u * vx);
                            let dy = yc - (seg.ay + u * vy);
                            ((dx * dx + dy * dy).sqrt(), seg.az + u * (seg.bz - seg.az))
                        } else {
                            let dx = xc - seg.ax;
                            let dy = yc - seg.ay;
                            ((dx * dx + dy * dy).sqrt(), seg.az.min(seg.bz))
                        };

                        if d_center - half_diag - seg.chord_err_mm <= seg.radius_mm {
                            let z_lo_mm = seg.az.min(seg.bz).max(seg.z_floor_mm) as f64;
                            let z_lo_q = encode_z_lo_10nm(z_lo_mm, params.origin_z as f64);
                            let cand = pack_stock_cell(z_lo_q, seg.seg_id);
                            if cand < packed_lo[cell_idx] {
                                packed_lo[cell_idx] = cand;
                            }
                        }

                        if d_center + half_diag + seg.chord_err_mm <= seg.radius_mm
                            && params.max_z_mm <= z_at + seg.flute_length_mm
                        {
                            let z_hi_mm = z_at.max(seg.z_floor_mm) as f64;
                            let z_hi_q = encode_z_hi_10nm(z_hi_mm, params.origin_z as f64);
                            let cand = pack_stock_cell(z_hi_q, seg.seg_id);
                            if cand < packed_hi[cell_idx] {
                                packed_hi[cell_idx] = cand;
                            }
                        }
                    }
                }
            }
        }
        let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
        max_cb_us = max_cb_us.max(cb_us);
    }

    let total_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let peak_bytes = (total_cells as u64).saturating_mul(16);
    let telemetry = DispatchTelemetry {
        backend: "cpu-only-explicit".to_owned(),
        device_name: "cpu-fixed-point-ref".to_owned(),
        device_registry_id: 0,
        os_version: std::env::consts::OS.to_owned(),
        binary_archive_hit: false,
        command_buffer_count: slices.len().max(1) as u32,
        max_cb_elapsed_us: max_cb_us,
        total_gpu_elapsed_us: total_us,
        peak_allocated_bytes: peak_bytes,
        vram_budget_bytes,
        ring_overflow: false,
    };
    (packed_lo, packed_hi, telemetry)
}

#[inline]
fn stadium_local_height_mm(d_xy: f32, width_mm: f32, height_mm: f32) -> f32 {
    let half_w = 0.5 * width_mm;
    if d_xy >= half_w {
        return 0.0;
    }
    let r_cap = 0.5 * height_mm.min(width_mm);
    let flat_half = (half_w - r_cap).max(0.0);
    if d_xy <= flat_half {
        return height_mm;
    }
    let dr = d_xy - flat_half;
    let under = (r_cap * r_cap - dr * dr).max(0.0);
    2.0 * under.sqrt()
}

#[inline]
fn bead_dist_xy(xc: f32, yc: f32, b: &GpuFdmBead, vx: f32, vy: f32, vv: f32) -> f32 {
    if vv > 1e-12f32 {
        let u = (((xc - b.ax) * vx + (yc - b.ay) * vy) / vv).clamp(0.0, 1.0);
        let dx = xc - (b.ax + u * vx);
        let dy = yc - (b.ay + u * vy);
        (dx * dx + dy * dy).sqrt()
    } else {
        let dx = xc - b.ax;
        let dy = yc - b.ay;
        (dx * dx + dy * dy).sqrt()
    }
}

#[inline]
fn encode_target_ticks_0_1_pl(extrusion_mm3: f32) -> u32 {
    if !extrusion_mm3.is_finite() || extrusion_mm3 <= 0.0f32 {
        return 0;
    }
    let scaled = (extrusion_mm3 * 10_000_000.0f32).round_ties_even();
    if !scaled.is_finite() || scaled <= 0.0f32 {
        return 0;
    }
    if scaled >= 4_294_967_040.0f32 {
        return 4_294_967_040;
    }
    scaled as u32
}

/// Execute deterministic CPU fixed-point FDM stadium-capsule + CAD SDF diff
/// conserving each bead's exact commanded `extrusion_mm3` in `0.1 pL` units
/// (using `u64` tile accumulators to prevent 32-bit wraparound) and matching
/// `fdm_bead_deposit` 1:1.
pub fn cpu_fdm_bead(
    params: &GpuFdmParams,
    beads: &[GpuFdmBead],
    sdf_grid: &[f32],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> (GpuFdmResult, DispatchTelemetry) {
    let t0 = Instant::now();
    let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
    let slices = slice_batches_for_deadline(beads.len(), 20, clamped_cb, 4096).unwrap_or_default();

    let tile_nx = params.nx.div_ceil(64).max(1);
    let tile_ny = params.ny.div_ceil(64).max(1);
    let mut tile_vol = vec![0u64; (tile_nx as usize) * (tile_ny as usize)];
    let mut intrusion_voxels = 0u32;
    let mut max_intrusion_10nm = 0u32;
    let mut deposited_voxels = 0u32;
    let mut worst_intrusion_packed = 0u64;
    let mut max_cb_us = 0u64;

    let valid_grid = params.nx > 0
        && params.ny > 0
        && params.pitch_xy_mm.is_finite()
        && params.pitch_xy_mm > 0.0;
    let nx_i = params.nx as i32;
    let ny_i = params.ny as i32;
    let grid_max_x = params.origin_x + (params.nx as f32) * params.pitch_xy_mm;
    let grid_max_y = params.origin_y + (params.ny as f32) * params.pitch_xy_mm;
    let has_sdf = params.sdf_nx > 0 && params.sdf_ny > 0 && params.sdf_nz > 0 && !sdf_grid.is_empty();

    let mut covered_cells: Vec<(u32, u32, f32)> = Vec::new();

    if valid_grid {
        for slice in &slices {
            let cb0 = Instant::now();
            for b in &beads[slice.start..slice.start + slice.len] {
                let half_w = 0.5f32 * b.width_mm;
                if half_w <= 0.0f32 || b.height_mm <= 0.0f32 {
                    continue;
                }
                let min_x = b.ax.min(b.bx) - half_w;
                let max_x = b.ax.max(b.bx) + half_w;
                let min_y = b.ay.min(b.by) - half_w;
                let max_y = b.ay.max(b.by) + half_w;
                if max_x < params.origin_x
                    || min_x > grid_max_x
                    || max_y < params.origin_y
                    || min_y > grid_max_y
                {
                    continue;
                }

                let min_gy = (((min_y - params.origin_y) / params.pitch_xy_mm).floor() as i32)
                    .clamp(0, ny_i - 1);
                let max_gy = (((max_y - params.origin_y) / params.pitch_xy_mm).ceil() as i32)
                    .clamp(0, ny_i - 1);
                let bb_min_gx = (((min_x - params.origin_x) / params.pitch_xy_mm).floor() as i32)
                    .clamp(0, nx_i - 1);
                let bb_max_gx = (((max_x - params.origin_x) / params.pitch_xy_mm).ceil() as i32)
                    .clamp(0, nx_i - 1);

                let vx = b.bx - b.ax;
                let vy = b.by - b.ay;
                let vv = vx * vx + vy * vy;
                let abs_vy = vy.abs();

                covered_cells.clear();
                let mut computed_wsum = 0.0f32;

                for gy in min_gy..=max_gy {
                    let yc = params.origin_y + (gy as f32 + 0.5f32) * params.pitch_xy_mm;
                    if yc < min_y || yc > max_y {
                        continue;
                    }
                    let (row_min_gx, row_max_gx) = if abs_vy > 1e-6f32 {
                        let u0 = (((yc - half_w) - b.ay) / vy).clamp(0.0, 1.0);
                        let u1 = (((yc + half_w) - b.ay) / vy).clamp(0.0, 1.0);
                        let x_a = b.ax + u0 * vx;
                        let x_b = b.ax + u1 * vx;
                        let rx_lo = x_a.min(x_b) - half_w;
                        let rx_hi = x_a.max(x_b) + half_w;
                        let lo = (((rx_lo - params.origin_x) / params.pitch_xy_mm).floor() as i32 - 1)
                            .clamp(0, nx_i - 1)
                            .max(bb_min_gx);
                        let hi = (((rx_hi - params.origin_x) / params.pitch_xy_mm).ceil() as i32 + 1)
                            .clamp(0, nx_i - 1)
                            .min(bb_max_gx);
                        (lo, hi)
                    } else {
                        (bb_min_gx, bb_max_gx)
                    };

                    for gx in row_min_gx..=row_max_gx {
                        let xc = params.origin_x + (gx as f32 + 0.5f32) * params.pitch_xy_mm;
                        if xc < min_x || xc > max_x {
                            continue;
                        }
                        let d_xy = bead_dist_xy(xc, yc, b, vx, vy, vv);
                        let local_h = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
                        if local_h <= 0.0f32 {
                            continue;
                        }
                        computed_wsum += local_h;
                        covered_cells.push((gx as u32, gy as u32, local_h));

                        if has_sdf {
                            let sx = (gx as u32).min(params.sdf_nx - 1) as usize;
                            let sy = (gy as u32).min(params.sdf_ny - 1) as usize;
                            let sz = b.layer_idx.min(params.sdf_nz - 1) as usize;
                            let idx = (sz * (params.sdf_ny as usize) + sy) * (params.sdf_nx as usize) + sx;
                            let sdf_mm = sdf_grid.get(idx).copied().unwrap_or(1000.0);
                            let intrusion_mm = (-sdf_mm) - params.intrusion_tol_mm;
                            if intrusion_mm > 0.0 {
                                let intr_10nm = (intrusion_mm * 100_000.0f32).ceil().max(0.0) as u32;
                                intrusion_voxels = intrusion_voxels.saturating_add(1);
                                max_intrusion_10nm = max_intrusion_10nm.max(intr_10nm);
                                let packed = ((intr_10nm as u64) << 32) | (b.seg_id as u64);
                                if packed > worst_intrusion_packed {
                                    worst_intrusion_packed = packed;
                                }
                            }
                        }
                    }
                }

                let target_ticks = encode_target_ticks_0_1_pl(b.extrusion_mm3);
                let weight_sum = if b.pad0.is_finite() && b.pad0 > 0.0f32 {
                    b.pad0
                } else {
                    computed_wsum
                };
                if target_ticks > 0 && weight_sum > 0.0f32 && !covered_cells.is_empty() {
                    let denom = weight_sum * 1.001f32;
                    let target_f = target_ticks as f32;
                    let mid_x = 0.5f32 * (b.ax + b.bx);
                    let mid_y = 0.5f32 * (b.ay + b.by);
                    let anchor_gx = (((mid_x - params.origin_x) / params.pitch_xy_mm).floor() as i32)
                        .clamp(0, nx_i - 1) as u32;
                    let anchor_gy = (((mid_y - params.origin_y) / params.pitch_xy_mm).floor() as i32)
                        .clamp(0, ny_i - 1) as u32;

                    let mut allocated = 0u32;
                    let mut anchor_covered = false;
                    let mut anchor_base = 0u32;

                    for &(gx, gy, local_h) in &covered_cells {
                        let base_ticks = (target_f * (local_h / denom)).floor().max(0.0) as u32;
                        allocated = allocated.saturating_add(base_ticks);
                        if gx == anchor_gx && gy == anchor_gy {
                            anchor_covered = true;
                            anchor_base = base_ticks;
                        } else if base_ticks > 0 {
                            let tile_idx = ((gy / 64) * tile_nx + (gx / 64)) as usize;
                            tile_vol[tile_idx] = tile_vol[tile_idx].saturating_add(u64::from(base_ticks));
                            deposited_voxels = deposited_voxels.saturating_add(1);
                        }
                    }

                    let rem_ticks = target_ticks.saturating_sub(allocated);
                    let anchor_vol = anchor_base.saturating_add(rem_ticks);
                    if anchor_vol > 0 {
                        let anchor_tile_idx = ((anchor_gy / 64) * tile_nx + (anchor_gx / 64)) as usize;
                        tile_vol[anchor_tile_idx] =
                            tile_vol[anchor_tile_idx].saturating_add(u64::from(anchor_vol));
                        if anchor_covered {
                            deposited_voxels = deposited_voxels.saturating_add(1);
                        }
                    }
                }
            }
            let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
            max_cb_us = max_cb_us.max(cb_us);
        }
    }

    let total_volume_0_1_pl: u64 = tile_vol.iter().copied().sum();
    let total_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let peak_bytes = (tile_vol.len() as u64)
        .saturating_mul(8)
        .saturating_add((beads.len() as u64).saturating_mul(48))
        .saturating_add((sdf_grid.len() as u64).saturating_mul(4));

    let result = GpuFdmResult {
        total_volume_0_1_pl,
        intrusion_voxels,
        max_intrusion_10nm,
        worst_intrusion_packed,
        deposited_voxels,
        pad0: 0,
    };
    let telemetry = DispatchTelemetry {
        backend: "cpu-only-explicit".to_owned(),
        device_name: "cpu-fixed-point-ref".to_owned(),
        device_registry_id: 0,
        os_version: std::env::consts::OS.to_owned(),
        binary_archive_hit: false,
        command_buffer_count: slices.len().max(1) as u32,
        max_cb_elapsed_us: max_cb_us,
        total_gpu_elapsed_us: total_us,
        peak_allocated_bytes: peak_bytes,
        vram_budget_bytes,
        ring_overflow: false,
    };
    (result, telemetry)
}

#[derive(Clone, Copy, Debug, Default)]
struct CpuZSlab {
    z_lo_mm: f32,
    z_hi_mm: f32,
    min_step_id: u32,
    max_step_id: u32,
}

#[inline]
fn encode_nozzle_z_hi_10nm_f32(z_mm: f32, origin_z: f32) -> u32 {
    let delta = (z_mm - origin_z) * 100_000.0f32;
    if !delta.is_finite() || delta <= 0.0f32 {
        0
    } else if delta >= 4_294_967_040.0f32 {
        u32::MAX
    } else {
        delta.ceil() as u32
    }
}

/// Deterministic CPU fixed-point reference implementation of `fdm_slab_accumulate` +
/// `fdm_nozzle_cone_screen` (`fdm_bead.metal`), bit-exact on slab merging (`K_MAX = 4`),
/// fail-closed overflow detection, and `((intrusion_10nm << 32) | seg_id)` witness packing.
pub fn cpu_fdm_nozzle_screen(
    params: &GpuNozzleScreenParams,
    beads: &[GpuFdmSlabBead],
    samples: &[GpuNozzleSample],
    offsets: &[GpuNozzleOffset],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> Result<(GpuNozzleScreenResult, Vec<GpuNozzleCandidate>, DispatchTelemetry), (u32, String)> {
    let t0 = Instant::now();
    let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
    if params.nx == 0 || params.ny == 0 || beads.is_empty() || samples.is_empty() {
        let telemetry = DispatchTelemetry {
            backend: "cpu-only-explicit".to_owned(),
            device_name: "cpu-fixed-point-ref".to_owned(),
            device_registry_id: 0,
            os_version: std::env::consts::OS.to_owned(),
            binary_archive_hit: false,
            command_buffer_count: 1,
            max_cb_elapsed_us: 0,
            total_gpu_elapsed_us: t0.elapsed().as_micros().min(u64::MAX as u128) as u64,
            peak_allocated_bytes: 0,
            vram_budget_bytes,
            ring_overflow: false,
        };
        return Ok((GpuNozzleScreenResult::default(), Vec::new(), telemetry));
    }
    if !params.pitch_xy_mm.is_finite()
        || params.pitch_xy_mm <= 0.0f32
        || !params.origin_x.is_finite()
        || !params.origin_y.is_finite()
        || !params.origin_z.is_finite()
        || !params.gantry_bar_z_clearance_mm.is_finite()
    {
        return Err((
            STATUS_INVALID_REQUEST,
            format!("invalid nozzle screen params (pitch_xy_mm={})", params.pitch_xy_mm),
        ));
    }

    let total_cells = (params.nx as u64).saturating_mul(params.ny as u64);
    if total_cells > 4_000_000 {
        return Err((
            STATUS_VRAM_BUDGET_EXCEEDED,
            format!("vram_budget_exceeded: nozzle grid cell count {total_cells} exceeds 4_000_000 cap"),
        ));
    }
    let z_slabs_bytes = total_cells
        .saturating_mul(FDM_Z_SLAB_K_MAX as u64)
        .saturating_mul(16);
    let slab_counts_bytes = total_cells.saturating_mul(4);
    let row_max_bytes = (params.ny as u64).saturating_mul(4);
    let bead_bytes = (beads.len() as u64).saturating_mul(48);
    let sample_bytes = (samples.len() as u64).saturating_mul(36);
    let offset_bytes = (offsets.len().max(1) as u64).saturating_mul(16);
    let cand_bytes = (params.candidate_capacity.max(1) as u64).saturating_mul(16);
    let total_bytes = z_slabs_bytes
        .saturating_add(slab_counts_bytes)
        .saturating_add(row_max_bytes)
        .saturating_add(bead_bytes)
        .saturating_add(sample_bytes)
        .saturating_add(offset_bytes)
        .saturating_add(cand_bytes)
        .saturating_add(256);

    if vram_budget_bytes > 0 && total_bytes > vram_budget_bytes {
        return Err((
            STATUS_VRAM_BUDGET_EXCEEDED,
            format!(
                "vram_budget_exceeded: nozzle screen requires {total_bytes} B > budget {vram_budget_bytes} B"
            ),
        ));
    }

    let total_cells_usize = usize::try_from(total_cells).map_err(|_| {
        (
            STATUS_VRAM_BUDGET_EXCEEDED,
            "nozzle grid cell count overflows usize".to_owned(),
        )
    })?;
    let mut z_slabs = vec![CpuZSlab::default(); total_cells_usize * FDM_Z_SLAB_K_MAX];
    let mut slab_counts = vec![0u32; total_cells_usize];
    let mut row_max_z_10nm = vec![0u32; params.ny as usize];
    let mut slab_overflow_cells = 0u32;
    let mut global_max_z_10nm = 0u32;

    let bead_slices =
        slice_batches_for_deadline(beads.len(), 20, clamped_cb, 4096).unwrap_or_default();
    let sample_slices =
        slice_batches_for_deadline(samples.len(), 4, clamped_cb, 16_384).unwrap_or_default();
    let mut max_cb_us = 0u64;

    // Pass 1: Multi-slab accumulation (exact cell-wise equivalence to `fdm_slab_accumulate`).
    for slice in &bead_slices {
        let cb0 = Instant::now();
        for b in &beads[slice.start..slice.start + slice.len] {
            let stamp_r = 0.5f32 * b.width_mm.max(0.0f32) + 0.25f32 * params.pitch_xy_mm;
            let min_x = b.ax.min(b.bx) - stamp_r;
            let max_x = b.ax.max(b.bx) + stamp_r;
            let min_y = b.ay.min(b.by) - stamp_r;
            let max_y = b.ay.max(b.by) + stamp_r;

            let min_gx = (((min_x - params.origin_x) / params.pitch_xy_mm).floor() as i64 - 1)
                .clamp(0, params.nx.saturating_sub(1) as i64) as u32;
            let max_gx = (((max_x - params.origin_x) / params.pitch_xy_mm).ceil() as i64 + 1)
                .clamp(0, params.nx.saturating_sub(1) as i64) as u32;
            let min_gy = (((min_y - params.origin_y) / params.pitch_xy_mm).floor() as i64 - 1)
                .clamp(0, params.ny.saturating_sub(1) as i64) as u32;
            let max_gy = (((max_y - params.origin_y) / params.pitch_xy_mm).ceil() as i64 + 1)
                .clamp(0, params.ny.saturating_sub(1) as i64) as u32;

            let vx = b.bx - b.ax;
            let vy = b.by - b.ay;
            let vv = vx * vx + vy * vy;

            for gy in min_gy..=max_gy {
                let yc = params.origin_y + (gy as f32 + 0.5f32) * params.pitch_xy_mm;
                if yc < min_y || yc > max_y {
                    continue;
                }
                for gx in min_gx..=max_gx {
                    let xc = params.origin_x + (gx as f32 + 0.5f32) * params.pitch_xy_mm;
                    if xc < min_x || xc > max_x {
                        continue;
                    }
                    let (d_xy, z_at) = if vv > 1e-12f32 {
                        let u = (((xc - b.ax) * vx + (yc - b.ay) * vy) / vv).clamp(0.0f32, 1.0f32);
                        let dx = xc - (b.ax + u * vx);
                        let dy = yc - (b.ay + u * vy);
                        ((dx * dx + dy * dy).sqrt(), b.az + u * (b.bz - b.az))
                    } else {
                        let dx = xc - b.ax;
                        let dy = yc - b.ay;
                        ((dx * dx + dy * dy).sqrt(), b.az.max(b.bz))
                    };
                    if d_xy > stamp_r {
                        continue;
                    }

                    let mut lo = (z_at - b.height_mm.max(0.0f32)).max(0.0f32);
                    let mut hi = lo.max(z_at);
                    let mut min_st = b.step_id;
                    let mut max_st = b.step_id;

                    let z_q = encode_nozzle_z_hi_10nm_f32(hi, params.origin_z);
                    if z_q > row_max_z_10nm[gy as usize] {
                        row_max_z_10nm[gy as usize] = z_q;
                    }
                    if z_q > global_max_z_10nm {
                        global_max_z_10nm = z_q;
                    }

                    let gid = (gy as usize) * (params.nx as usize) + (gx as usize);
                    let raw_cnt = slab_counts[gid];
                    let count = (raw_cnt & 0x7FFF_FFFF) as usize;
                    let mut overflowed = (raw_cnt & 0x8000_0000) != 0;
                    let slab_base = gid * FDM_Z_SLAB_K_MAX;

                    let mut kept_slabs = [CpuZSlab::default(); FDM_Z_SLAB_K_MAX];
                    let mut kept = 0usize;
                    for k in 0..count {
                        let s = z_slabs[slab_base + k];
                        if s.z_lo_mm <= hi + 1e-5f32 && lo <= s.z_hi_mm + 1e-5f32 {
                            lo = lo.min(s.z_lo_mm);
                            hi = hi.max(s.z_hi_mm);
                            min_st = min_st.min(s.min_step_id);
                            max_st = max_st.max(s.max_step_id);
                        } else {
                            kept_slabs[kept] = s;
                            kept += 1;
                        }
                    }

                    let new_count = if kept < FDM_Z_SLAB_K_MAX {
                        let mut pos = 0usize;
                        while pos < kept && kept_slabs[pos].z_lo_mm < lo {
                            z_slabs[slab_base + pos] = kept_slabs[pos];
                            pos += 1;
                        }
                        z_slabs[slab_base + pos] = CpuZSlab {
                            z_lo_mm: lo,
                            z_hi_mm: hi,
                            min_step_id: min_st,
                            max_step_id: max_st,
                        };
                        for k in pos..kept {
                            z_slabs[slab_base + k + 1] = kept_slabs[k];
                        }
                        kept + 1
                    } else {
                        if !overflowed {
                            overflowed = true;
                            slab_overflow_cells = slab_overflow_cells.saturating_add(1);
                        }
                        let last = FDM_Z_SLAB_K_MAX - 1;
                        kept_slabs[last].z_lo_mm = kept_slabs[last].z_lo_mm.min(lo);
                        kept_slabs[last].z_hi_mm = kept_slabs[last].z_hi_mm.max(hi);
                        kept_slabs[last].min_step_id = kept_slabs[last].min_step_id.min(min_st);
                        kept_slabs[last].max_step_id = kept_slabs[last].max_step_id.max(max_st);
                        for k in 0..FDM_Z_SLAB_K_MAX {
                            z_slabs[slab_base + k] = kept_slabs[k];
                        }
                        FDM_Z_SLAB_K_MAX
                    };

                    slab_counts[gid] = (new_count as u32) | if overflowed { 0x8000_0000 } else { 0 };
                }
            }
        }
        let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
        max_cb_us = max_cb_us.max(cb_us);
    }

    // Pass 2: Sample-parallel nozzle tip / conical shroud / asymmetric gantry screening.
    let nx_i = params.nx as i32;
    let ny_i = params.ny as i32;
    let mut collision_samples = 0u32;
    let mut tip_collision_samples = 0u32;
    let mut shroud_collision_samples = 0u32;
    let mut gantry_collision_samples = 0u32;
    let mut worst_collision_packed = 0u64;
    let mut ring_overflow = false;
    let mut candidates = Vec::new();
    let gmax_z = params.origin_z + (global_max_z_10nm as f32) * 1e-5f32;

    for slice in &sample_slices {
        let cb0 = Instant::now();
        for sid in slice.start..slice.start + slice.len {
            let s = samples[sid];
            let cx = ((s.x_mm - params.origin_x) / params.pitch_xy_mm).floor() as i32;
            let cy = ((s.y_mm - params.origin_y) / params.pitch_xy_mm).floor() as i32;
            let is_extrude = (s.flags & NOZZLE_SAMPLE_FLAG_EXTRUDE) != 0;
            let tip_eps = if is_extrude { 0.02f32 } else { 0.0f32 };

            let mut best_pen = 0.0f32;
            let mut kind_flags = 0u32;

            for off in offsets {
                let xx = cx + off.dx;
                let yy = cy + off.dy;
                if xx < 0 || xx >= nx_i || yy < 0 || yy >= ny_i {
                    continue;
                }
                let cell_idx = (yy as usize) * (params.nx as usize) + (xx as usize);
                let cnt = (slab_counts[cell_idx] & 0x7FFF_FFFF) as usize;
                if cnt == 0 {
                    continue;
                }
                let slab_base = cell_idx * FDM_Z_SLAB_K_MAX;
                if off.kind == NOZZLE_OFFSET_KIND_TIP {
                    for k in 0..cnt {
                        let iv = z_slabs[slab_base + k];
                        if iv.min_step_id < s.cutoff_step {
                            let z_eff = if s.max_prior_z_mm > 0.0f32 {
                                iv.z_hi_mm.min(s.max_prior_z_mm)
                            } else {
                                iv.z_hi_mm
                            };
                            if iv.z_lo_mm <= s.tip_tol_z_mm && z_eff > s.tip_tol_z_mm + tip_eps {
                                let pen = z_eff - s.tip_tol_z_mm;
                                kind_flags |= NOZZLE_RESULT_FLAG_TIP_COLLISION;
                                if pen > best_pen {
                                    best_pen = pen;
                                }
                            }
                        }
                    }
                } else {
                    for k in 0..cnt {
                        let iv = z_slabs[slab_base + k];
                        if iv.min_step_id < s.step_id {
                            let z_eff = if s.max_prior_z_mm > 0.0f32 {
                                iv.z_hi_mm.min(s.max_prior_z_mm)
                            } else {
                                iv.z_hi_mm
                            };
                            if iv.z_lo_mm <= z_eff {
                                let pen = z_eff - (s.z_mm + off.clear_z_mm);
                                if pen > 0.0f32 {
                                    if off.kind == NOZZLE_OFFSET_KIND_SHROUD {
                                        kind_flags |= NOZZLE_RESULT_FLAG_SHROUD_COLLISION;
                                    } else {
                                        kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                                    }
                                    if pen > best_pen {
                                        best_pen = pen;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if params.has_gantry_bar != 0 {
                let gmax_eff = if s.max_prior_z_mm > 0.0f32 {
                    gmax_z.min(s.max_prior_z_mm)
                } else {
                    gmax_z
                };
                if gmax_eff > s.z_mm + params.gantry_bar_z_clearance_mm {
                    for dy in params.gantry_bar_dy_min..=params.gantry_bar_dy_max {
                        let yy = cy + dy;
                        if yy < 0 || yy >= ny_i {
                            continue;
                        }
                        let rmax_q = row_max_z_10nm[yy as usize];
                        if rmax_q == 0 {
                            continue;
                        }
                        let mut rmax_z = params.origin_z + (rmax_q as f32) * 1e-5f32;
                        if s.max_prior_z_mm > 0.0f32 {
                            rmax_z = rmax_z.min(s.max_prior_z_mm);
                        }
                        let pen = rmax_z - (s.z_mm + params.gantry_bar_z_clearance_mm);
                        if pen > 0.0f32 {
                            kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                            if pen > best_pen {
                                best_pen = pen;
                            }
                        }
                    }
                }
            }

            if best_pen > 0.0f32 {
                let mut pen_10nm = (best_pen * 100_000.0f32).ceil().max(0.0f32) as u32;
                if pen_10nm == 0 {
                    pen_10nm = 1;
                }
                collision_samples = collision_samples.saturating_add(1);
                if (kind_flags & NOZZLE_RESULT_FLAG_TIP_COLLISION) != 0 {
                    tip_collision_samples = tip_collision_samples.saturating_add(1);
                }
                if (kind_flags & NOZZLE_RESULT_FLAG_SHROUD_COLLISION) != 0 {
                    shroud_collision_samples = shroud_collision_samples.saturating_add(1);
                }
                if (kind_flags & NOZZLE_RESULT_FLAG_GANTRY_COLLISION) != 0 {
                    gantry_collision_samples = gantry_collision_samples.saturating_add(1);
                }
                let packed = pack_nozzle_collision(pen_10nm, s.seg_id);
                if packed > worst_collision_packed {
                    worst_collision_packed = packed;
                }
                if (candidates.len() as u32) < params.candidate_capacity {
                    candidates.push(GpuNozzleCandidate {
                        seg_id: s.seg_id,
                        sample_idx: sid as u32,
                        intrusion_10nm: pen_10nm,
                        kind_flags,
                    });
                } else {
                    ring_overflow = true;
                }
            }
        }
        let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
        max_cb_us = max_cb_us.max(cb_us);
    }

    candidates.sort_by_key(|c| (c.sample_idx, c.seg_id, c.intrusion_10nm, c.kind_flags));

    let mut flags = 0u32;
    if slab_overflow_cells > 0 {
        flags |= NOZZLE_RESULT_FLAG_SLAB_OVERFLOW;
    }
    if ring_overflow {
        flags |= NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW;
    }
    if tip_collision_samples > 0 {
        flags |= NOZZLE_RESULT_FLAG_TIP_COLLISION;
    }
    if shroud_collision_samples > 0 {
        flags |= NOZZLE_RESULT_FLAG_SHROUD_COLLISION;
    }
    if gantry_collision_samples > 0 {
        flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
    }

    let result = GpuNozzleScreenResult {
        worst_collision_packed,
        slab_overflow_cells,
        collision_samples,
        tip_collision_samples,
        shroud_collision_samples,
        gantry_collision_samples,
        max_intrusion_10nm: (worst_collision_packed >> 32) as u32,
        flags,
        candidate_count: candidates.len() as u32,
        pad0: 0,
    };

    let total_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let cb_count = (bead_slices.len() + sample_slices.len()).max(1) as u32;
    let telemetry = DispatchTelemetry {
        backend: "cpu-only-explicit".to_owned(),
        device_name: "cpu-fixed-point-ref".to_owned(),
        device_registry_id: 0,
        os_version: std::env::consts::OS.to_owned(),
        binary_archive_hit: false,
        command_buffer_count: cb_count,
        max_cb_elapsed_us: max_cb_us,
        total_gpu_elapsed_us: total_us,
        peak_allocated_bytes: total_bytes,
        vram_budget_bytes,
        ring_overflow,
    };
    Ok((result, candidates, telemetry))
}
