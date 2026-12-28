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

// Stadium-capsule cross-section area fraction at normalized radial offset r in [0, 1]
// for bead width w and height h: flat central core of width (w - h) plus semicircular
// endcaps of radius h/2. Returns effective local thickness in mm at radial distance d_xy.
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
    if (gid >= total) {
        return;
    }
    uint gy = gid / params.nx;
    uint gx = gid - gy * params.nx;

    float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_xy_mm;
    float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_xy_mm;
    float cell_area_mm2 = params.pitch_xy_mm * params.pitch_xy_mm;

    uint tile_nx = atomic_load_explicit(&counters[3], memory_order_relaxed);
    uint tile_idx = (gy / 64u) * tile_nx + (gx / 64u);

    uint end_bead = batch_info.x + batch_info.y;
    for (uint i = batch_info.x; i < end_bead; ++i) {
        GpuFdmBead b = beads[i];
        float half_w = 0.5f * b.width_mm;
        float min_x = min(b.ax, b.bx) - half_w;
        float max_x = max(b.ax, b.bx) + half_w;
        float min_y = min(b.ay, b.by) - half_w;
        float max_y = max(b.ay, b.by) + half_w;
        if (xc < min_x || xc > max_x || yc < min_y || yc > max_y) {
            continue;
        }

        float vx = b.bx - b.ax;
        float vy = b.by - b.ay;
        float vv = vx * vx + vy * vy;
        float d_xy = 0.0f;
        if (vv > 1e-12f) {
            float u = clamp(((xc - b.ax) * vx + (yc - b.ay) * vy) / vv, 0.0f, 1.0f);
            float dx = xc - (b.ax + u * vx);
            float dy = yc - (b.ay + u * vy);
            d_xy = sqrt(dx * dx + dy * dy);
        } else {
            float dx = xc - b.ax;
            float dy = yc - b.ay;
            d_xy = sqrt(dx * dx + dy * dy);
        }

        float local_h = stadium_local_height_mm(d_xy, b.width_mm, b.height_mm);
        if (local_h <= 0.0f) {
            continue;
        }

        // Convert deposited cell volume (mm^3) into 0.1 pL (1e-7 mm^3) integer units.
        float vol_mm3 = cell_area_mm2 * local_h;
        uint vol_0_1_pl = uint(rint(vol_mm3 * 10000000.0f));
        if (vol_0_1_pl > 0u) {
            atomic_fetch_add_explicit(&tile_vol[tile_idx], vol_0_1_pl, memory_order_relaxed);
            atomic_fetch_add_explicit(&counters[2], 1u, memory_order_relaxed);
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
