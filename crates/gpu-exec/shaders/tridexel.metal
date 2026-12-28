// Hiram Split-Trust Tri-Dexel & Task Certificate Kernels (MSL 3.1)
//
// Invariants enforced by this shader:
// 1. Dense exhaustive certificate buffer `certs[task_id]`: every thread writes
//    SLOT_EXCLUDED(n_sep) or SLOT_CANDIDATE; never leaves SLOT_UNSET.
// 2. Bounded candidate ring buffer: overflow sets `ring_meta[1] = 1` and
//    CERT_FLAG_RING_OVERFLOW so CPU recomputes affected tasks deterministically.
// 3. Tiled sparse 64x64 Tri-Dexel stock cuts in 10 nm `u32` fixed-point using
//    tear-free 64-bit `atomic_ulong` packing `((z_10nm << 32) | seg_id)`.
//    64-bit `atomic_min_explicit` is strictly commutative and records the
//    earliest causal `seg_id` on ties.

#include <metal_stdlib>
using namespace metal;

constant uint SLOT_UNSET     = 0u;
constant uint SLOT_CANDIDATE = 1u;
constant uint SLOT_EXCLUDED  = 2u;

constant uint CERT_FLAG_RING_OVERFLOW = 1u << 0;

struct GpuMeshBounds {
    float min_x, min_y, min_z, eps_chord_mm;
    float max_x, max_y, max_z, max_gouge_mm;
};

struct GpuTaskInput {
    uint  task_id;
    uint  flags;
    float min_x, min_y;
    float min_z, max_x;
    float max_y, max_z;
    float start_x, start_y, start_z, tool_radius_mm;
    float end_x, end_y, end_z, flute_length_mm;
    float stickout_mm, holder_radius_mm, holder_length_mm, pad0;
};

struct GpuTaskCert {
    uint  tag;
    uint  task_id;
    uint  candidate_count;
    uint  first_candidate;
    float n_sep_x;
    float n_sep_y;
    float n_sep_z;
    uint  flags;
};

struct GpuStockGridParams {
    float origin_x, origin_y, origin_z, pitch_mm;
    float max_z_mm;
    uint  nx, ny;
    uint  tile_nx, tile_ny;
    uint  active_tile_count;
    uint  seg_count;
    uint  init_z_10nm;
};

struct GpuTileCoord {
    uint tile_x;
    uint tile_y;
};

struct GpuCutSegment {
    uint  seg_id;
    uint  flags; // bit 0 = is_cutting
    float ax, ay, az;
    float bx, by, bz;
    float radius_mm;
    float flute_length_mm;
    float z_floor_mm;
    float chord_err_mm;
};

// Exhaustive per-task separating-plane screening against mesh bounds widened by eps_chord_mm.
// CPU always independently re-verifies every SLOT_EXCLUDED(n_sep) in IEEE-754 f64.
kernel void tridexel_screen_tasks(
    constant GpuMeshBounds&      bounds     [[buffer(0)]],
    device const GpuTaskInput*   tasks      [[buffer(1)]],
    device GpuTaskCert*          certs      [[buffer(2)]],
    device uint*                 cand_ring  [[buffer(3)]],
    device atomic_uint*          ring_meta  [[buffer(4)]], // [0]=head, [1]=overflow, [2]=cap
    constant uint2&              batch_info [[buffer(5)]], // x=offset, y=count
    uint                         gid        [[thread_position_in_grid]]
) {
    if (gid >= batch_info.y) {
        return;
    }
    uint idx = batch_info.x + gid;
    GpuTaskInput t = tasks[idx];

    // Conservative margin above eps_chord_mm so float32 rounding never emits a borderline false normal.
    float margin = bounds.eps_chord_mm + 1e-4f;

    float3 n_sep = float3(0.0f, 0.0f, 0.0f);
    bool separated = false;

    if (t.min_z > bounds.max_z + margin) {
        n_sep = float3(0.0f, 0.0f, -1.0f);
        separated = true;
    } else if (t.max_z < bounds.min_z - margin) {
        n_sep = float3(0.0f, 0.0f, 1.0f);
        separated = true;
    } else if (t.min_x > bounds.max_x + margin) {
        n_sep = float3(-1.0f, 0.0f, 0.0f);
        separated = true;
    } else if (t.max_x < bounds.min_x - margin) {
        n_sep = float3(1.0f, 0.0f, 0.0f);
        separated = true;
    } else if (t.min_y > bounds.max_y + margin) {
        n_sep = float3(0.0f, -1.0f, 0.0f);
        separated = true;
    } else if (t.max_y < bounds.min_y - margin) {
        n_sep = float3(0.0f, 1.0f, 0.0f);
        separated = true;
    }

    GpuTaskCert out;
    out.task_id = t.task_id;
    out.candidate_count = 0u;
    out.first_candidate = 0u;
    out.flags = 0u;

    if (separated) {
        out.tag = SLOT_EXCLUDED;
        out.n_sep_x = n_sep.x;
        out.n_sep_y = n_sep.y;
        out.n_sep_z = n_sep.z;
    } else {
        out.tag = SLOT_CANDIDATE;
        out.n_sep_x = 0.0f;
        out.n_sep_y = 0.0f;
        out.n_sep_z = 0.0f;

        uint cap = atomic_load_explicit(&ring_meta[2], memory_order_relaxed);
        uint slot = atomic_fetch_add_explicit(&ring_meta[0], 1u, memory_order_relaxed);
        if (slot < cap) {
            cand_ring[slot] = t.task_id;
            out.candidate_count = 1u;
            out.first_candidate = slot;
        } else {
            atomic_store_explicit(&ring_meta[1], 1u, memory_order_relaxed);
            out.flags |= CERT_FLAG_RING_OVERFLOW;
        }
    }

    certs[idx] = out;
}

inline uint encode_z_lo_10nm(float z_mm, float origin_z) {
    float delta = (z_mm - origin_z) * 100000.0f;
    if (delta <= 0.0f) {
        return 0u;
    }
    if (delta >= 4294967040.0f) {
        return 0xFFFFFFFFu;
    }
    return uint(floor(delta));
}

inline uint encode_z_hi_10nm(float z_mm, float origin_z) {
    float delta = (z_mm - origin_z) * 100000.0f;
    if (delta <= 0.0f) {
        return 0u;
    }
    if (delta >= 4294967040.0f) {
        return 0xFFFFFFFFu;
    }
    return uint(ceil(delta));
}

// Sparse 64x64 tiled dual-bound Z-dexel stock cut with tear-free 64-bit atomic_ulong
// packing ((z_10nm << 32) | seg_id). Maintains S_lo <= S <= S_hi across arbitrary execution order.
kernel void tridexel_stock_cut(
    constant GpuStockGridParams& params     [[buffer(0)]],
    device const GpuTileCoord*   tiles      [[buffer(1)]],
    device const GpuCutSegment*  segments   [[buffer(2)]],
    device atomic_ulong*         packed_lo  [[buffer(3)]],
    device atomic_ulong*         packed_hi  [[buffer(4)]],
    constant uint2&              batch_info [[buffer(5)]], // x=seg_offset, y=seg_count
    uint                         gid        [[thread_position_in_grid]]
) {
    uint tile_idx = gid / 4096u;
    if (tile_idx >= params.active_tile_count) {
        return;
    }
    uint local = gid - tile_idx * 4096u;
    uint ly = local / 64u;
    uint lx = local - ly * 64u;

    GpuTileCoord tc = tiles[tile_idx];
    uint gx = tc.tile_x * 64u + lx;
    uint gy = tc.tile_y * 64u + ly;
    if (gx >= params.nx || gy >= params.ny) {
        return;
    }

    float xc = params.origin_x + (float(gx) + 0.5f) * params.pitch_mm;
    float yc = params.origin_y + (float(gy) + 0.5f) * params.pitch_mm;
    float half_diag = 0.70710678f * params.pitch_mm;

    uint end_seg = batch_info.x + batch_info.y;
    for (uint s = batch_info.x; s < end_seg; ++s) {
        GpuCutSegment seg = segments[s];
        if ((seg.flags & 1u) == 0u) {
            continue;
        }
        float min_x = min(seg.ax, seg.bx) - seg.radius_mm - half_diag - seg.chord_err_mm;
        float max_x = max(seg.ax, seg.bx) + seg.radius_mm + half_diag + seg.chord_err_mm;
        float min_y = min(seg.ay, seg.by) - seg.radius_mm - half_diag - seg.chord_err_mm;
        float max_y = max(seg.ay, seg.by) + seg.radius_mm + half_diag + seg.chord_err_mm;
        if (xc < min_x || xc > max_x || yc < min_y || yc > max_y) {
            continue;
        }

        float vx = seg.bx - seg.ax;
        float vy = seg.by - seg.ay;
        float vv = vx * vx + vy * vy;
        float d_center = 0.0f;
        float z_at = min(seg.az, seg.bz);
        if (vv > 1e-12f) {
            float u = clamp(((xc - seg.ax) * vx + (yc - seg.ay) * vy) / vv, 0.0f, 1.0f);
            float dx = xc - (seg.ax + u * vx);
            float dy = yc - (seg.ay + u * vy);
            d_center = sqrt(dx * dx + dy * dy);
            z_at = seg.az + u * (seg.bz - seg.az);
        } else {
            float dx = xc - seg.ax;
            float dy = yc - seg.ay;
            d_center = sqrt(dx * dx + dy * dy);
        }

        // Possible cut C_hi -> lowers definite remaining stock S_lo.
        if (d_center - half_diag - seg.chord_err_mm <= seg.radius_mm) {
            float z_lo_mm = max(min(seg.az, seg.bz), seg.z_floor_mm);
            uint z_lo_q = encode_z_lo_10nm(z_lo_mm, params.origin_z);
            ulong packed = (ulong(z_lo_q) << 32) | ulong(seg.seg_id);
            atomic_min_explicit(&packed_lo[gid], packed, memory_order_relaxed);
        }

        // Definite cut C_lo -> lowers possible remaining stock S_hi ONLY when entire cell
        // lies inside swept disk AND flute top conservatively reaches `params.max_z_mm`.
        // Comparing against batch-invariant `params.max_z_mm` preserves strict commutativity
        // (fwd == rev bit-exact) and never invents cutting reach.
        if (d_center + half_diag + seg.chord_err_mm <= seg.radius_mm
            && params.max_z_mm <= z_at + seg.flute_length_mm)
        {
            float z_hi_mm = max(z_at, seg.z_floor_mm);
            uint z_hi_q = encode_z_hi_10nm(z_hi_mm, params.origin_z);
            ulong packed = (ulong(z_hi_q) << 32) | ulong(seg.seg_id);
            atomic_min_explicit(&packed_hi[gid], packed, memory_order_relaxed);
        }
    }
}
