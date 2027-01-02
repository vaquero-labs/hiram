// Hiram FDM Swept Stadium-Capsule Deposition & CAD SDF Diff Kernel (MSL 3.1)
//
// Accumulates per-tile deposition volume in 0.1 pL (1e-7 mm^3) `u32` fixed-point
// atomic units (`atomic_fetch_add_explicit`) for bit-exact forward == reverse
// commutativity, and detects CAD keepout/bore intrusions with 64-bit `atomic_ulong`
// witness packing `((intrusion_10nm << 32) | seg_id)`.

#include <metal_stdlib>
using namespace metal;

struct GpuFdmParams {
    float origin_x, origin_y, origin_z, pitch_xy_mm;
    float layer_height_mm;
    float intrusion_tol_mm;
    uint  nx, ny;
    uint  bead_count;
    uint  sdf_nx, sdf_ny, sdf_nz;
};

struct GpuFdmBead {
    uint  seg_id;
    uint  layer_idx;
    float ax, ay, az;
    float bx, by, bz;
    float width_mm;
    float height_mm;
    float extrusion_mm3;
    float pad0;
};

inline float sample_sdf_mm(
    constant GpuFdmParams& params,
    device const float* sdf_grid,
    uint gx,
    uint gy,
    uint layer_idx
) {
    if (params.sdf_nx == 0u || params.sdf_ny == 0u || params.sdf_nz == 0u) {
        return 1000.0f; // No SDF keepout supplied -> strictly outside
    }
    uint sx = min(gx, params.sdf_nx - 1u);
    uint sy = min(gy, params.sdf_ny - 1u);
    uint sz = min(layer_idx, params.sdf_nz - 1u);
    uint idx = (sz * params.sdf_ny + sy) * params.sdf_nx + sx;
    return sdf_grid[idx];
}

// Stadium-capsule cross-section local height in mm at radial distance d_xy.
inline float stadium_local_height_mm(float d_xy, float width_mm, float height_mm) {
    float half_w = 0.5f * width_mm;
    if (d_xy >= half_w) {
        return 0.0f;
    }
    float r_cap = 0.5f * min(height_mm, width_mm);
    float flat_half = max(0.0f, half_w - r_cap);
    if (d_xy <= flat_half) {
        return height_mm;
    }
    float dr = d_xy - flat_half;
    float under = max(0.0f, r_cap * r_cap - dr * dr);
    return 2.0f * sqrt(under);
}

inline float bead_dist_xy(float xc, float yc, GpuFdmBead b, float vx, float vy, float vv) {
    if (vv > 1e-12f) {
        float u = clamp(((xc - b.ax) * vx + (yc - b.ay) * vy) / vv, 0.0f, 1.0f);
        float dx = xc - (b.ax + u * vx);
        float dy = yc - (b.ay + u * vy);
        return sqrt(dx * dx + dy * dy);
    }
    float dx = xc - b.ax;
    float dy = yc - b.ay;
    return sqrt(dx * dx + dy * dy);
}

inline uint encode_target_ticks_0_1_pl(float extrusion_mm3) {
    if (!isfinite(extrusion_mm3) || extrusion_mm3 <= 0.0f) {
        return 0u;
    }
    float scaled = rint(extrusion_mm3 * 10000000.0f);
    if (!isfinite(scaled) || scaled <= 0.0f) {
        return 0u;
    }
    if (scaled >= 4294967040.0f) {
        return 4294967040u;
    }
    return uint(scaled);
}

// Tight row-band sum of `stadium_local_height_mm` over all covered grid cells of `b`,
// matching `cpu_ref.rs` 1:1 so each bead's commanded `extrusion_mm3` is conserved without
// semicircular endcap double-counting on short dense segments.
inline float compute_bead_weight_sum(constant GpuFdmParams& params, GpuFdmBead b) {
    float half_w = 0.5f * b.width_mm;
    if (half_w <= 0.0f || b.height_mm <= 0.0f || params.pitch_xy_mm <= 0.0f || params.nx == 0u || params.ny == 0u) {
        return 0.0f;
    }
    float min_x = min(b.ax, b.bx) - half_w;
    float max_x = max(b.ax, b.bx) + half_w;
    float min_y = min(b.ay, b.by) - half_w;
    float max_y = max(b.ay, b.by) + half_w;
    float grid_max_x = params.origin_x + float(params.nx) * params.pitch_xy_mm;
    float grid_max_y = params.origin_y + float(params.ny) * params.pitch_xy_mm;
    if (max_x < params.origin_x || min_x > grid_max_x || max_y < params.origin_y || min_y > grid_max_y) {
        return 0.0f;
    }

    int nx_i = int(params.nx);
    int ny_i = int(params.ny);
    int min_gy = clamp(int(floor((min_y - params.origin_y) / params.pitch_xy_mm)), 0, ny_i - 1);
    int max_gy = clamp(int(ceil((max_y - params.origin_y) / params.pitch_xy_mm)), 0, ny_i - 1);
    int bb_min_gx = clamp(int(floor((min_x - params.origin_x) / params.pitch_xy_mm)), 0, nx_i - 1);
    int bb_max_gx = clamp(int(ceil((max_x - params.origin_x) / params.pitch_xy_mm)), 0, nx_i - 1);

    float vx = b.bx - b.ax;
    float vy = b.by - b.ay;
    float vv = vx * vx + vy * vy;
    float abs_vy = fabs(vy);

    float wsum = 0.0f;
    for (int gy = min_gy; gy <= max_gy; ++gy) {
        float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_xy_mm;
        if (yc < min_y || yc > max_y) {
            continue;
        }
        int row_min_gx = bb_min_gx;
        int row_max_gx = bb_max_gx;
        if (abs_vy > 1e-6f) {
            float u0 = clamp(((yc - half_w) - b.ay) / vy, 0.0f, 1.0f);
            float u1 = clamp(((yc + half_w) - b.ay) / vy, 0.0f, 1.0f);
            float x_a = b.ax + u0 * vx;
            float x_b = b.ax + u1 * vx;
            float rx_lo = min(x_a, x_b) - half_w;
            float rx_hi = max(x_a, x_b) + half_w;
            row_min_gx = max(bb_min_gx, clamp(int(floor((rx_lo - params.origin_x) / params.pitch_xy_mm)) - 1, 0, nx_i - 1));
            row_max_gx = min(bb_max_gx, clamp(int(ceil((rx_hi - params.origin_x) / params.pitch_xy_mm)) + 1, 0, nx_i - 1));
        }
        for (int gx = row_min_gx; gx <= row_max_gx; ++gx) {
            float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_xy_mm;
            if (xc < min_x || xc > max_x) {
                continue;
            }
            float d_xy = bead_dist_xy(xc, yc, b, vx, vy, vv);
            float lh = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
            if (lh > 0.0f) {
                wsum += lh;
            }
        }
    }
    return wsum;
}

// Compute `(allocated_ticks, covered_cells)` across all covered cells of `b` (run only by the
// single unique midpoint anchor thread per bead so exact remainder closes to 0 ticks while
// strictly refusing to deposit volume for off-grid / zero-coverage beads).
inline uint2 compute_bead_allocated_and_covered(
    constant GpuFdmParams& params,
    GpuFdmBead b,
    uint target_ticks,
    float denom
) {
    float half_w = 0.5f * b.width_mm;
    float min_x = min(b.ax, b.bx) - half_w;
    float max_x = max(b.ax, b.bx) + half_w;
    float min_y = min(b.ay, b.by) - half_w;
    float max_y = max(b.ay, b.by) + half_w;
    float grid_max_x = params.origin_x + float(params.nx) * params.pitch_xy_mm;
    float grid_max_y = params.origin_y + float(params.ny) * params.pitch_xy_mm;
    if (max_x < params.origin_x || min_x > grid_max_x || max_y < params.origin_y || min_y > grid_max_y) {
        return uint2(0u, 0u);
    }

    int nx_i = int(params.nx);
    int ny_i = int(params.ny);
    int min_gy = clamp(int(floor((min_y - params.origin_y) / params.pitch_xy_mm)), 0, ny_i - 1);
    int max_gy = clamp(int(ceil((max_y - params.origin_y) / params.pitch_xy_mm)), 0, ny_i - 1);
    int bb_min_gx = clamp(int(floor((min_x - params.origin_x) / params.pitch_xy_mm)), 0, nx_i - 1);
    int bb_max_gx = clamp(int(ceil((max_x - params.origin_x) / params.pitch_xy_mm)), 0, nx_i - 1);

    float vx = b.bx - b.ax;
    float vy = b.by - b.ay;
    float vv = vx * vx + vy * vy;
    float abs_vy = fabs(vy);
    float target_f = float(target_ticks);

    uint allocated = 0u;
    uint covered = 0u;
    for (int gy = min_gy; gy <= max_gy; ++gy) {
        float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_xy_mm;
        if (yc < min_y || yc > max_y) {
            continue;
        }
        int row_min_gx = bb_min_gx;
        int row_max_gx = bb_max_gx;
        if (abs_vy > 1e-6f) {
            float u0 = clamp(((yc - half_w) - b.ay) / vy, 0.0f, 1.0f);
            float u1 = clamp(((yc + half_w) - b.ay) / vy, 0.0f, 1.0f);
            float x_a = b.ax + u0 * vx;
            float x_b = b.ax + u1 * vx;
            float rx_lo = min(x_a, x_b) - half_w;
            float rx_hi = max(x_a, x_b) + half_w;
            row_min_gx = max(bb_min_gx, clamp(int(floor((rx_lo - params.origin_x) / params.pitch_xy_mm)) - 1, 0, nx_i - 1));
            row_max_gx = min(bb_max_gx, clamp(int(ceil((rx_hi - params.origin_x) / params.pitch_xy_mm)) + 1, 0, nx_i - 1));
        }
        for (int gx = row_min_gx; gx <= row_max_gx; ++gx) {
            float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_xy_mm;
            if (xc < min_x || xc > max_x) {
                continue;
            }
            float d_xy = bead_dist_xy(xc, yc, b, vx, vy, vv);
            float lh = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
            if (lh > 0.0f) {
                allocated += uint(floor(target_f * (lh / denom)));
                covered += 1u;
            }
        }
    }
    return uint2(allocated, covered);
}

kernel void fdm_bead_deposit(
    constant GpuFdmParams&      params     [[buffer(0)]],
    device const GpuFdmBead*    beads      [[buffer(1)]],
    device const float*         sdf_grid   [[buffer(2)]],
    device atomic_uint*         tile_vol   [[buffer(3)]], // 0.1 pL u32 atomic per 64x64 tile
    device atomic_uint*         counters   [[buffer(4)]], // [0]=intrusion_vox, [1]=max_intrusion_10nm, [2]=deposited_vox, [3]=tile_nx
    device atomic_ulong*        worst_intr [[buffer(5)]], // ((intrusion_10nm << 32) | seg_id)
    constant uint2&             batch_info [[buffer(6)]], // x=bead_offset, y=bead_count
    uint                        gid        [[thread_position_in_grid]]
) {
    uint total = params.nx * params.ny;
    if (gid >= total || params.pitch_xy_mm <= 0.0f) {
        return;
    }
    uint gy = gid / params.nx;
    uint gx = gid - gy * params.nx;

    float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_xy_mm;
    float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_xy_mm;

    uint tile_nx = atomic_load_explicit(&counters[3], memory_order_relaxed);
    uint tile_idx = (gy / 64u) * tile_nx + (gx / 64u);
    int nx_i = int(params.nx);
    int ny_i = int(params.ny);

    uint end_bead = batch_info.x + batch_info.y;
    for (uint i = batch_info.x; i < end_bead; ++i) {
        GpuFdmBead b = beads[i];
        float half_w = 0.5f * b.width_mm;
        if (half_w <= 0.0f || b.height_mm <= 0.0f) {
            continue;
        }
        float min_x = min(b.ax, b.bx) - half_w;
        float max_x = max(b.ax, b.bx) + half_w;
        float min_y = min(b.ay, b.by) - half_w;
        float max_y = max(b.ay, b.by) + half_w;

        float mid_x = 0.5f * (b.ax + b.bx);
        float mid_y = 0.5f * (b.ay + b.by);
        uint anchor_gx = uint(clamp(int(floor((mid_x - params.origin_x) / params.pitch_xy_mm)), 0, nx_i - 1));
        uint anchor_gy = uint(clamp(int(floor((mid_y - params.origin_y) / params.pitch_xy_mm)), 0, ny_i - 1));
        bool is_anchor = (gx == anchor_gx && gy == anchor_gy);

        bool in_aabb = (xc >= min_x && xc <= max_x && yc >= min_y && yc <= max_y);
        if (!in_aabb && !is_anchor) {
            continue;
        }

        float local_h = 0.0f;
        if (in_aabb) {
            float vx = b.bx - b.ax;
            float vy = b.by - b.ay;
            float vv = vx * vx + vy * vy;
            float d_xy = bead_dist_xy(xc, yc, b, vx, vy, vv);
            local_h = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
        }
        if (local_h <= 0.0f && !is_anchor) {
            continue;
        }

        // Conserve commanded `b.extrusion_mm3` across covered stadium-capsule voxels in exact
        // `0.1 pL` integer units without semicircular endcap over-counting or per-voxel rounding drift.
        uint target_ticks = encode_target_ticks_0_1_pl(b.extrusion_mm3);
        if (target_ticks > 0u) {
            float weight_sum = (isfinite(b.pad0) && b.pad0 > 0.0f)
                ? b.pad0
                : compute_bead_weight_sum(params, b);
            if (weight_sum > 0.0f) {
                float denom = weight_sum * 1.001f;
                uint base_ticks = (local_h > 0.0f)
                    ? uint(floor(float(target_ticks) * (local_h / denom)))
                    : 0u;
                uint rem_ticks = 0u;
                if (is_anchor) {
                    uint2 alloc_cov = compute_bead_allocated_and_covered(params, b, target_ticks, denom);
                    if (alloc_cov.y > 0u) {
                        rem_ticks = (target_ticks > alloc_cov.x) ? (target_ticks - alloc_cov.x) : 0u;
                    }
                }
                uint vol_0_1_pl = base_ticks + rem_ticks;
                if (vol_0_1_pl > 0u) {
                    atomic_fetch_add_explicit(&tile_vol[tile_idx], vol_0_1_pl, memory_order_relaxed);
                    if (local_h > 0.0f) {
                        atomic_fetch_add_explicit(&counters[2], 1u, memory_order_relaxed);
                    }
                }
            }
        }

        if (local_h <= 0.0f) {
            continue;
        }

        // CAD SDF intrusion check: negative SDF means inside forbidden bore/keepout solid.
        float sdf_mm = sample_sdf_mm(params, sdf_grid, gx, gy, b.layer_idx);
        float intrusion_mm = (-sdf_mm) - params.intrusion_tol_mm;
        if (intrusion_mm > 0.0f) {
            uint intr_10nm = uint(ceil(intrusion_mm * 100000.0f));
            atomic_fetch_add_explicit(&counters[0], 1u, memory_order_relaxed);
            atomic_fetch_max_explicit(&counters[1], intr_10nm, memory_order_relaxed);
            ulong packed = (ulong(intr_10nm) << 32) | ulong(b.seg_id);
            atomic_max_explicit(worst_intr, packed, memory_order_relaxed);
        }
    }
}

// ---------------------------------------------------------------------------
// Additive Split-Trust Multi-Slab Z-Occupancy (K_MAX = 4) & Sample-Parallel
// Nozzle-Cone / Shroud / Asymmetric Gantry Collision Screening (MSL 3.1)
// ---------------------------------------------------------------------------

#define FDM_Z_SLAB_K_MAX 4u

constant uint NOZZLE_SAMPLE_FLAG_EXTRUDE = 1u << 0;
constant uint NOZZLE_SAMPLE_FLAG_TRAVEL  = 1u << 1;

constant uint NOZZLE_RESULT_FLAG_SLAB_OVERFLOW      = 1u << 0;
constant uint NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW = 1u << 1;
constant uint NOZZLE_RESULT_FLAG_TIP_COLLISION      = 1u << 2;
constant uint NOZZLE_RESULT_FLAG_SHROUD_COLLISION   = 1u << 3;
constant uint NOZZLE_RESULT_FLAG_GANTRY_COLLISION   = 1u << 4;

constant uint NOZZLE_OFFSET_KIND_TIP    = 0u;
constant uint NOZZLE_OFFSET_KIND_SHROUD = 1u;
constant uint NOZZLE_OFFSET_KIND_GANTRY = 2u;

struct GpuNozzleScreenParams {
    float origin_x;
    float origin_y;
    float origin_z;
    float pitch_xy_mm;
    uint  nx;
    uint  ny;
    uint  bead_count;
    uint  sample_count;
    uint  offset_count;
    uint  candidate_capacity;
    uint  has_gantry_bar;
    uint  pad0;
    float gantry_bar_z_clearance_mm;
    int   gantry_bar_dy_min;
    int   gantry_bar_dy_max;
    float pad1;
};

struct GpuFdmSlabBead {
    uint  seg_id;
    uint  step_id;
    float ax, ay, az;
    float bx, by, bz;
    float width_mm;
    float height_mm;
    float pad0;
    float pad1;
};

struct GpuZSlab {
    float z_lo_mm;
    float z_hi_mm;
    uint  min_step_id;
    uint  max_step_id;
};

struct GpuNozzleSample {
    uint  seg_id;
    uint  step_id;
    uint  cutoff_step;
    uint  flags;
    float x_mm;
    float y_mm;
    float z_mm;
    float tip_tol_z_mm;
    float max_prior_z_mm; // running max deposited Z prior to this sample (<=0 means unconstrained)
};

struct GpuNozzleOffset {
    int   dx;
    int   dy;
    float clear_z_mm;
    uint  kind;
};

struct GpuNozzleCandidate {
    uint seg_id;
    uint sample_idx;
    uint intrusion_10nm;
    uint kind_flags;
};

inline uint encode_nozzle_z_hi_10nm(float z_mm, float origin_z) {
    float delta = (z_mm - origin_z) * 100000.0f;
    if (delta <= 0.0f) {
        return 0u;
    }
    if (delta >= 4294967040.0f) {
        return 0xFFFFFFFFu;
    }
    return uint(ceil(delta));
}

// Pass 1: Accumulate deposited beads into sorted non-overlapping Z-occupancy slabs
// (up to K_MAX = 4 intervals per XY cell). Any 5th disjoint interval in a cell sets
// bit 31 of `slab_counts[gid]` and increments `counters[0]` (`slab_overflow_cells`)
// so host verification fails closed to chronological CPU fallback / Unknown.
kernel void fdm_slab_accumulate(
    constant GpuNozzleScreenParams& params          [[buffer(0)]],
    device const GpuFdmSlabBead*    beads           [[buffer(1)]],
    device GpuZSlab*                z_slabs         [[buffer(2)]], // nx * ny * K_MAX
    device uint*                    slab_counts     [[buffer(3)]], // low 31 bits=count, bit 31=overflowed
    device atomic_uint*             row_max_z_10nm  [[buffer(4)]], // per-row max Z (10 nm)
    device atomic_uint*             counters        [[buffer(5)]], // [0]=overflow_cells, ..., [7]=global_max_z_10nm
    constant uint2&                 batch_info      [[buffer(6)]], // x=bead_offset, y=bead_count
    uint                            gid             [[thread_position_in_grid]]
) {
    uint total = params.nx * params.ny;
    if (gid >= total) {
        return;
    }
    uint gy = gid / params.nx;
    uint gx = gid - gy * params.nx;

    float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_xy_mm;
    float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_xy_mm;

    uint raw_cnt = slab_counts[gid];
    uint count = raw_cnt & 0x7FFFFFFFu;
    bool overflowed = (raw_cnt & 0x80000000u) != 0u;

    GpuZSlab local_slabs[FDM_Z_SLAB_K_MAX];
    uint slab_base = gid * FDM_Z_SLAB_K_MAX;
    for (uint k = 0u; k < count && k < FDM_Z_SLAB_K_MAX; ++k) {
        local_slabs[k] = z_slabs[slab_base + k];
    }

    uint local_max_z_q = 0u;
    uint end_bead = batch_info.x + batch_info.y;
    for (uint i = batch_info.x; i < end_bead; ++i) {
        GpuFdmSlabBead b = beads[i];
        float stamp_r = 0.5f * max(b.width_mm, 0.0f) + 0.25f * params.pitch_xy_mm;
        float min_x = min(b.ax, b.bx) - stamp_r;
        float max_x = max(b.ax, b.bx) + stamp_r;
        float min_y = min(b.ay, b.by) - stamp_r;
        float max_y = max(b.ay, b.by) + stamp_r;
        if (xc < min_x || xc > max_x || yc < min_y || yc > max_y) {
            continue;
        }

        float vx = b.bx - b.ax;
        float vy = b.by - b.ay;
        float vv = vx * vx + vy * vy;
        float d_xy = 0.0f;
        float z_at = max(b.az, b.bz);
        if (vv > 1e-12f) {
            float u = clamp(((xc - b.ax) * vx + (yc - b.ay) * vy) / vv, 0.0f, 1.0f);
            float dx = xc - (b.ax + u * vx);
            float dy = yc - (b.ay + u * vy);
            d_xy = sqrt(dx * dx + dy * dy);
            z_at = b.az + u * (b.bz - b.az);
        } else {
            float dx = xc - b.ax;
            float dy = yc - b.ay;
            d_xy = sqrt(dx * dx + dy * dy);
        }
        if (d_xy > stamp_r) {
            continue;
        }

        float lo = max(0.0f, z_at - max(b.height_mm, 0.0f));
        float hi = max(lo, z_at);
        uint min_st = b.step_id;
        uint max_st = b.step_id;

        uint z_q = encode_nozzle_z_hi_10nm(hi, params.origin_z);
        if (z_q > local_max_z_q) {
            local_max_z_q = z_q;
        }

        GpuZSlab kept_slabs[FDM_Z_SLAB_K_MAX];
        uint kept = 0u;
        for (uint k = 0u; k < count; ++k) {
            GpuZSlab s = local_slabs[k];
            if (s.z_lo_mm <= hi + 1e-5f && lo <= s.z_hi_mm + 1e-5f) {
                lo = min(lo, s.z_lo_mm);
                hi = max(hi, s.z_hi_mm);
                min_st = min(min_st, s.min_step_id);
                max_st = max(max_st, s.max_step_id);
            } else {
                kept_slabs[kept++] = s;
            }
        }

        if (kept < FDM_Z_SLAB_K_MAX) {
            uint pos = 0u;
            while (pos < kept && kept_slabs[pos].z_lo_mm < lo) {
                local_slabs[pos] = kept_slabs[pos];
                pos += 1u;
            }
            GpuZSlab merged;
            merged.z_lo_mm = lo;
            merged.z_hi_mm = hi;
            merged.min_step_id = min_st;
            merged.max_step_id = max_st;
            local_slabs[pos] = merged;
            for (uint k = pos; k < kept; ++k) {
                local_slabs[k + 1u] = kept_slabs[k];
            }
            count = kept + 1u;
        } else {
            if (!overflowed) {
                overflowed = true;
                atomic_fetch_add_explicit(&counters[0], 1u, memory_order_relaxed);
            }
            kept_slabs[FDM_Z_SLAB_K_MAX - 1u].z_lo_mm =
                min(kept_slabs[FDM_Z_SLAB_K_MAX - 1u].z_lo_mm, lo);
            kept_slabs[FDM_Z_SLAB_K_MAX - 1u].z_hi_mm =
                max(kept_slabs[FDM_Z_SLAB_K_MAX - 1u].z_hi_mm, hi);
            kept_slabs[FDM_Z_SLAB_K_MAX - 1u].min_step_id =
                min(kept_slabs[FDM_Z_SLAB_K_MAX - 1u].min_step_id, min_st);
            kept_slabs[FDM_Z_SLAB_K_MAX - 1u].max_step_id =
                max(kept_slabs[FDM_Z_SLAB_K_MAX - 1u].max_step_id, max_st);
            for (uint k = 0u; k < FDM_Z_SLAB_K_MAX; ++k) {
                local_slabs[k] = kept_slabs[k];
            }
            count = FDM_Z_SLAB_K_MAX;
        }
    }

    for (uint k = 0u; k < count; ++k) {
        z_slabs[slab_base + k] = local_slabs[k];
    }
    slab_counts[gid] = count | (overflowed ? 0x80000000u : 0u);
    if (local_max_z_q > 0u) {
        atomic_fetch_max_explicit(&row_max_z_10nm[gy], local_max_z_q, memory_order_relaxed);
        atomic_fetch_max_explicit(&counters[7], local_max_z_q, memory_order_relaxed);
    }
}

// Pass 2: Sample-parallel nozzle tip, conical shroud, asymmetric gantry box, and
// full-width X-gantry bar screening against the multi-slab Z-occupancy table.
// Packs worst penetration deterministically via 64-bit `atomic_max_explicit`:
// `((intrusion_10nm << 32) | seg_id)`.
kernel void fdm_nozzle_cone_screen(
    constant GpuNozzleScreenParams& params          [[buffer(0)]],
    device const GpuZSlab*          z_slabs         [[buffer(1)]],
    device const uint*              slab_counts     [[buffer(2)]],
    device const uint*              row_max_z_10nm  [[buffer(3)]],
    device const GpuNozzleSample*   samples         [[buffer(4)]],
    device const GpuNozzleOffset*   offsets         [[buffer(5)]],
    device GpuNozzleCandidate*      candidates      [[buffer(6)]],
    device atomic_uint*             counters        [[buffer(7)]], // [0]=ovf_cells, [1]=ring_ovf, [2]=col_samp, [3]=tip, [4]=shroud, [5]=gantry, [6]=ring_head, [7]=gmax_z
    device atomic_ulong*            worst_collision [[buffer(8)]], // ((intrusion_10nm << 32) | seg_id)
    constant uint2&                 batch_info      [[buffer(9)]], // x=sample_offset, y=sample_count
    uint                            gid             [[thread_position_in_grid]]
) {
    if (gid >= batch_info.y) {
        return;
    }
    uint sid = batch_info.x + gid;
    GpuNozzleSample s = samples[sid];

    int cx = int(floor((s.x_mm - params.origin_x) / params.pitch_xy_mm));
    int cy = int(floor((s.y_mm - params.origin_y) / params.pitch_xy_mm));
    int nx_i = int(params.nx);
    int ny_i = int(params.ny);
    bool is_extrude = (s.flags & NOZZLE_SAMPLE_FLAG_EXTRUDE) != 0u;
    float tip_eps = is_extrude ? 0.02f : 0.0f;

    float best_pen = 0.0f;
    uint kind_flags = 0u;

    for (uint oi = 0u; oi < params.offset_count; ++oi) {
        GpuNozzleOffset off = offsets[oi];
        int xx = cx + off.dx;
        int yy = cy + off.dy;
        if (xx < 0 || xx >= nx_i || yy < 0 || yy >= ny_i) {
            continue;
        }
        uint cell_idx = uint(yy) * params.nx + uint(xx);
        uint cnt = slab_counts[cell_idx] & 0x7FFFFFFFu;
        if (cnt == 0u) {
            continue;
        }
        uint slab_base = cell_idx * FDM_Z_SLAB_K_MAX;

        if (off.kind == NOZZLE_OFFSET_KIND_TIP) {
            for (uint k = 0u; k < cnt; ++k) {
                GpuZSlab iv = z_slabs[slab_base + k];
                if (iv.min_step_id < s.cutoff_step) {
                    float z_eff = (s.max_prior_z_mm > 0.0f)
                        ? min(iv.z_hi_mm, s.max_prior_z_mm)
                        : iv.z_hi_mm;
                    if (iv.z_lo_mm <= s.tip_tol_z_mm && z_eff > s.tip_tol_z_mm + tip_eps) {
                        float pen = z_eff - s.tip_tol_z_mm;
                        kind_flags |= NOZZLE_RESULT_FLAG_TIP_COLLISION;
                        if (pen > best_pen) {
                            best_pen = pen;
                        }
                    }
                }
            }
        } else {
            for (uint k = 0u; k < cnt; ++k) {
                GpuZSlab iv = z_slabs[slab_base + k];
                if (iv.min_step_id < s.step_id) {
                    float z_eff = (s.max_prior_z_mm > 0.0f)
                        ? min(iv.z_hi_mm, s.max_prior_z_mm)
                        : iv.z_hi_mm;
                    if (iv.z_lo_mm <= z_eff) {
                        float pen = z_eff - (s.z_mm + off.clear_z_mm);
                        if (pen > 0.0f) {
                            if (off.kind == NOZZLE_OFFSET_KIND_SHROUD) {
                                kind_flags |= NOZZLE_RESULT_FLAG_SHROUD_COLLISION;
                            } else {
                                kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                            }
                            if (pen > best_pen) {
                                best_pen = pen;
                            }
                        }
                    }
                }
            }
        }
    }

    if (params.has_gantry_bar != 0u) {
        uint gmax_q = atomic_load_explicit(&counters[7], memory_order_relaxed);
        float gmax_z = params.origin_z + float(gmax_q) * 1e-5f;
        if (s.max_prior_z_mm > 0.0f) {
            gmax_z = min(gmax_z, s.max_prior_z_mm);
        }
        if (gmax_z > s.z_mm + params.gantry_bar_z_clearance_mm) {
            for (int dy = params.gantry_bar_dy_min; dy <= params.gantry_bar_dy_max; ++dy) {
                int yy = cy + dy;
                if (yy < 0 || yy >= ny_i) {
                    continue;
                }
                uint rmax_q = row_max_z_10nm[uint(yy)];
                if (rmax_q == 0u) {
                    continue;
                }
                float rmax_z = params.origin_z + float(rmax_q) * 1e-5f;
                if (s.max_prior_z_mm > 0.0f) {
                    rmax_z = min(rmax_z, s.max_prior_z_mm);
                }
                float pen = rmax_z - (s.z_mm + params.gantry_bar_z_clearance_mm);
                if (pen > 0.0f) {
                    kind_flags |= NOZZLE_RESULT_FLAG_GANTRY_COLLISION;
                    if (pen > best_pen) {
                        best_pen = pen;
                    }
                }
            }
        }
    }

    if (best_pen > 0.0f) {
        uint pen_10nm = uint(ceil(best_pen * 100000.0f));
        if (pen_10nm == 0u) {
            pen_10nm = 1u;
        }
        atomic_fetch_add_explicit(&counters[2], 1u, memory_order_relaxed);
        if ((kind_flags & NOZZLE_RESULT_FLAG_TIP_COLLISION) != 0u) {
            atomic_fetch_add_explicit(&counters[3], 1u, memory_order_relaxed);
        }
        if ((kind_flags & NOZZLE_RESULT_FLAG_SHROUD_COLLISION) != 0u) {
            atomic_fetch_add_explicit(&counters[4], 1u, memory_order_relaxed);
        }
        if ((kind_flags & NOZZLE_RESULT_FLAG_GANTRY_COLLISION) != 0u) {
            atomic_fetch_add_explicit(&counters[5], 1u, memory_order_relaxed);
        }
        ulong packed = (ulong(pen_10nm) << 32) | ulong(s.seg_id);
        atomic_max_explicit(worst_collision, packed, memory_order_relaxed);

        uint slot = atomic_fetch_add_explicit(&counters[6], 1u, memory_order_relaxed);
        if (slot < params.candidate_capacity) {
            GpuNozzleCandidate cand;
            cand.seg_id = s.seg_id;
            cand.sample_idx = sid;
            cand.intrusion_10nm = pen_10nm;
            cand.kind_flags = kind_flags;
            candidates[slot] = cand;
        } else {
            atomic_store_explicit(&counters[1], 1u, memory_order_relaxed);
        }
    }
}
