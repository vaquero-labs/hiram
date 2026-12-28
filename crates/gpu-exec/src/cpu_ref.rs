//! Deterministic fixed-point CPU reference implementation of `tridexel.metal` and
//! `fdm_bead.metal` for explicit `--cpu-only` mode and bit-exact GPU-vs-CPU parity checks.

use crate::ipc::{
    CERT_FLAG_RING_OVERFLOW, DispatchTelemetry, GpuCutSegment, GpuFdmBead, GpuFdmParams,
    GpuFdmResult, GpuMeshBounds, GpuStockGridParams, GpuTaskCert, GpuTaskInput, GpuTileCoord,
    SLOT_CANDIDATE, SLOT_EXCLUDED, encode_z_hi_10nm, encode_z_lo_10nm, pack_stock_cell,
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

/// Execute deterministic CPU fixed-point FDM stadium-capsule + CAD SDF diff
/// accumulating `0.1 pL` `u32` per-tile atomic counters matching `fdm_bead_deposit` 1:1.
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
    let mut tile_vol = vec![0u32; (tile_nx as usize) * (tile_ny as usize)];
    let mut intrusion_voxels = 0u32;
    let mut max_intrusion_10nm = 0u32;
    let mut deposited_voxels = 0u32;
    let mut worst_intrusion_packed = 0u64;
    let cell_area = params.pitch_xy_mm * params.pitch_xy_mm;
    let mut max_cb_us = 0u64;

    for slice in &slices {
        let cb0 = Instant::now();
        for gy in 0..params.ny {
            let yc = params.origin_y + (gy as f32 + 0.5) * params.pitch_xy_mm;
            for gx in 0..params.nx {
                let xc = params.origin_x + (gx as f32 + 0.5) * params.pitch_xy_mm;
                let tile_idx = ((gy / 64) * tile_nx + (gx / 64)) as usize;

                for b in &beads[slice.start..slice.start + slice.len] {
                    let half_w = 0.5 * b.width_mm;
                    if xc < b.ax.min(b.bx) - half_w
                        || xc > b.ax.max(b.bx) + half_w
                        || yc < b.ay.min(b.by) - half_w
                        || yc > b.ay.max(b.by) + half_w
                    {
                        continue;
                    }
                    let vx = b.bx - b.ax;
                    let vy = b.by - b.ay;
                    let vv = vx * vx + vy * vy;
                    let d_xy = if vv > 1e-12f32 {
                        let u = (((xc - b.ax) * vx + (yc - b.ay) * vy) / vv).clamp(0.0, 1.0);
                        let dx = xc - (b.ax + u * vx);
                        let dy = yc - (b.ay + u * vy);
                        (dx * dx + dy * dy).sqrt()
                    } else {
                        let dx = xc - b.ax;
                        let dy = yc - b.ay;
                        (dx * dx + dy * dy).sqrt()
                    };
                    let local_h = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
                    if local_h <= 0.0 {
                        continue;
                    }
                    let vol_mm3 = cell_area * local_h;
                    let vol_0_1_pl = (vol_mm3 * 10_000_000.0f32).round_ties_even().max(0.0) as u32;
                    if vol_0_1_pl > 0 {
                        tile_vol[tile_idx] = tile_vol[tile_idx].wrapping_add(vol_0_1_pl);
                        deposited_voxels = deposited_voxels.saturating_add(1);
                    }

                    let sdf_mm = if params.sdf_nx > 0
                        && params.sdf_ny > 0
                        && params.sdf_nz > 0
                        && !sdf_grid.is_empty()
                    {
                        let sx = gx.min(params.sdf_nx - 1) as usize;
                        let sy = gy.min(params.sdf_ny - 1) as usize;
                        let sz = b.layer_idx.min(params.sdf_nz - 1) as usize;
                        let idx = (sz * (params.sdf_ny as usize) + sy) * (params.sdf_nx as usize) + sx;
                        sdf_grid.get(idx).copied().unwrap_or(1000.0)
                    } else {
                        1000.0
                    };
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
        let cb_us = cb0.elapsed().as_micros().min(u64::MAX as u128) as u64;
        max_cb_us = max_cb_us.max(cb_us);
    }

    let total_volume_0_1_pl: u64 = tile_vol.iter().map(|&v| v as u64).sum();
    let total_us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let peak_bytes = (tile_vol.len() as u64)
        .saturating_mul(4)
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
