#ifndef HIRAM_GPU_EXEC_METAL_SHIM_H
#define HIRAM_GPU_EXEC_METAL_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Return status codes from the Metal shim (fail-closed, never silent Pass).
enum HiramMetalStatus {
    HIRAM_METAL_OK = 0,
    HIRAM_METAL_DEVICE_UNAVAILABLE = 1,
    HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64 = 2,
    HIRAM_METAL_COMPILE_FAILED = 3,
    HIRAM_METAL_PIPELINE_FAILED = 4,
    HIRAM_METAL_DISPATCH_FAILED = 5,
    HIRAM_METAL_INVALID_ARG = 6,
    HIRAM_METAL_OUT_OF_MEMORY = 7,
    HIRAM_METAL_ARCHIVE_MISS = 8,
    HIRAM_METAL_TIMEOUT_OR_GPU_ERROR = 9
};

enum HiramCertTag {
    HIRAM_SLOT_UNSET = 0,
    HIRAM_SLOT_CANDIDATE = 1,
    HIRAM_SLOT_EXCLUDED = 2
};

enum HiramCertFlags {
    HIRAM_CERT_FLAG_RING_OVERFLOW = 1u << 0,
    HIRAM_CERT_FLAG_CAUSAL_STOCK_CLEAR = 1u << 1
};

typedef struct {
    int32_t  available;
    int32_t  supports_atomic_ulong;
    uint64_t registry_id;
    uint64_t recommended_max_working_set_bytes;
    uint64_t max_buffer_length_bytes;
    char     device_name[128];
    char     os_version[64];
} HiramMetalDeviceInfo;

typedef struct {
    float min_x, min_y, min_z, eps_chord_mm;
    float max_x, max_y, max_z, max_gouge_mm;
} HiramGpuMeshBounds;

typedef struct {
    uint32_t task_id;
    uint32_t flags;
    float    min_x, min_y;
    float    min_z, max_x;
    float    max_y, max_z;
    float    start_x, start_y, start_z, tool_radius_mm;
    float    end_x, end_y, end_z, flute_length_mm;
    float    stickout_mm, holder_radius_mm, holder_length_mm, pad0;
} HiramGpuTaskInput;

typedef struct {
    uint32_t tag;
    uint32_t task_id;
    uint32_t candidate_count;
    uint32_t first_candidate;
    float    n_sep_x;
    float    n_sep_y;
    float    n_sep_z;
    uint32_t flags;
} HiramGpuTaskCert;

typedef struct {
    float    origin_x, origin_y, origin_z, pitch_mm;
    float    max_z_mm;
    uint32_t nx, ny;
    uint32_t tile_nx, tile_ny;
    uint32_t active_tile_count;
    uint32_t seg_count;
    uint32_t init_z_10nm;
} HiramGpuStockGridParams;

typedef struct {
    uint32_t tile_x;
    uint32_t tile_y;
} HiramGpuTileCoord;

typedef struct {
    uint32_t seg_id;
    uint32_t flags;
    float    ax, ay, az;
    float    bx, by, bz;
    float    radius_mm;
    float    flute_length_mm;
    float    z_floor_mm;
    float    chord_err_mm;
} HiramGpuCutSegment;

typedef struct {
    float    origin_x, origin_y, origin_z, pitch_xy_mm;
    float    layer_height_mm;
    float    intrusion_tol_mm;
    uint32_t nx, ny;
    uint32_t bead_count;
    uint32_t sdf_nx, sdf_ny, sdf_nz;
} HiramGpuFdmParams;

typedef struct {
    uint32_t seg_id;
    uint32_t layer_idx;
    float    ax, ay, az;
    float    bx, by, bz;
    float    width_mm;
    float    height_mm;
    float    extrusion_mm3;
    float    pad0;
} HiramGpuFdmBead;

typedef struct {
    uint64_t total_volume_0_1_pl;
    uint32_t intrusion_voxels;
    uint32_t max_intrusion_10nm;
    uint64_t worst_intrusion_packed;
    uint32_t deposited_voxels;
    uint32_t pad0;
} HiramGpuFdmResult;

typedef struct {
    float    origin_x;
    float    origin_y;
    float    origin_z;
    float    pitch_xy_mm;
    uint32_t nx;
    uint32_t ny;
    uint32_t bead_count;
    uint32_t sample_count;
    uint32_t offset_count;
    uint32_t candidate_capacity;
    uint32_t has_gantry_bar;
    uint32_t pad0;
    float    gantry_bar_z_clearance_mm;
    int32_t  gantry_bar_dy_min;
    int32_t  gantry_bar_dy_max;
    float    pad1;
} HiramGpuNozzleScreenParams;

typedef struct {
    uint32_t seg_id;
    uint32_t step_id;
    float    ax, ay, az;
    float    bx, by, bz;
    float    width_mm;
    float    height_mm;
    float    pad0;
    float    pad1;
} HiramGpuFdmSlabBead;

typedef struct {
    uint32_t seg_id;
    uint32_t step_id;
    uint32_t cutoff_step;
    uint32_t flags;
    float    x_mm;
    float    y_mm;
    float    z_mm;
    float    tip_tol_z_mm;
    float    max_prior_z_mm;
} HiramGpuNozzleSample;

typedef struct {
    int32_t  dx;
    int32_t  dy;
    float    clear_z_mm;
    uint32_t kind;
} HiramGpuNozzleOffset;

typedef struct {
    uint32_t seg_id;
    uint32_t sample_idx;
    uint32_t intrusion_10nm;
    uint32_t kind_flags;
} HiramGpuNozzleCandidate;

typedef struct {
    uint64_t worst_collision_packed;
    uint32_t slab_overflow_cells;
    uint32_t collision_samples;
    uint32_t tip_collision_samples;
    uint32_t shroud_collision_samples;
    uint32_t gantry_collision_samples;
    uint32_t max_intrusion_10nm;
    uint32_t flags;
    uint32_t candidate_count;
    uint64_t pad0;
} HiramGpuNozzleScreenResult;

typedef struct {
    uint32_t binary_archive_hit;
    uint32_t command_buffer_count;
    uint64_t max_cb_elapsed_us;
    uint64_t total_gpu_elapsed_us;
    uint64_t peak_allocated_bytes;
    uint32_t ring_overflow;
    uint32_t ring_entries_written;
} HiramMetalDispatchStats;

// Query default Metal device info. Returns HIRAM_METAL_OK if a compatible device is visible,
// or HIRAM_METAL_DEVICE_UNAVAILABLE if MTLCopyAllDevices() returns 0 (e.g. Seatbelt sandbox).
int32_t hiram_metal_probe_device(HiramMetalDeviceInfo* out_info);

// Compile or warm-load compute pipelines using a serialized MTLBinaryArchive pinned at
// `archive_path` (which Rust keys by (registryID, osVersion, mslSourceSha256)).
// If `require_warm_hit != 0`, fails with HIRAM_METAL_ARCHIVE_MISS if archive misses.
int32_t hiram_metal_warmup_archive(
    const char* tridexel_msl,
    size_t tridexel_msl_len,
    const char* fdm_msl,
    size_t fdm_msl_len,
    const char* archive_path,
    int32_t require_warm_hit,
    uint32_t* out_archive_hit,
    char* err_buf,
    size_t err_buf_len
);

// Dispatch broad-phase task screening on Metal with <=250 ms command-buffer slicing.
int32_t hiram_metal_screen_tasks(
    const char* tridexel_msl,
    size_t tridexel_msl_len,
    const char* archive_path,
    const HiramGpuMeshBounds* bounds,
    const HiramGpuTaskInput* tasks,
    uint32_t task_count,
    uint32_t max_tasks_per_cb,
    uint32_t ring_capacity,
    uint64_t vram_budget_bytes,
    HiramGpuTaskCert* out_certs,
    uint32_t* out_candidate_ring,
    HiramMetalDispatchStats* out_stats,
    char* err_buf,
    size_t err_buf_len
);

// Dispatch sparse 64x64 tiled Tri-Dexel causal stock cutting (64-bit atomic_ulong).
int32_t hiram_metal_stock_cut(
    const char* tridexel_msl,
    size_t tridexel_msl_len,
    const char* archive_path,
    const HiramGpuStockGridParams* params,
    const HiramGpuTileCoord* active_tiles,
    uint32_t active_tile_count,
    const HiramGpuCutSegment* segments,
    uint32_t seg_count,
    uint32_t max_segs_per_cb,
    uint64_t vram_budget_bytes,
    uint64_t* inout_packed_lo,
    uint64_t* inout_packed_hi,
    HiramMetalDispatchStats* out_stats,
    char* err_buf,
    size_t err_buf_len
);

// Dispatch FDM stadium-capsule + CAD SDF diff (0.1 pL u32 atomic volume).
int32_t hiram_metal_fdm_bead(
    const char* fdm_msl,
    size_t fdm_msl_len,
    const char* archive_path,
    const HiramGpuFdmParams* params,
    const HiramGpuFdmBead* beads,
    uint32_t bead_count,
    const float* sdf_grid,
    uint32_t sdf_len,
    uint32_t max_beads_per_cb,
    uint64_t vram_budget_bytes,
    HiramGpuFdmResult* out_result,
    HiramMetalDispatchStats* out_stats,
    char* err_buf,
    size_t err_buf_len
);

// Dispatch additive FDM multi-slab (K_MAX=4) Z-occupancy + nozzle-cone/shroud/gantry screening.
int32_t hiram_metal_fdm_nozzle_screen(
    const char* fdm_msl,
    size_t fdm_msl_len,
    const char* archive_path,
    const HiramGpuNozzleScreenParams* params,
    const HiramGpuFdmSlabBead* beads,
    uint32_t bead_count,
    const HiramGpuNozzleSample* samples,
    uint32_t sample_count,
    const HiramGpuNozzleOffset* offsets,
    uint32_t offset_count,
    uint32_t max_beads_per_cb,
    uint32_t max_samples_per_cb,
    uint64_t vram_budget_bytes,
    HiramGpuNozzleCandidate* out_candidates,
    HiramGpuNozzleScreenResult* out_result,
    HiramMetalDispatchStats* out_stats,
    char* err_buf,
    size_t err_buf_len
);

#ifdef __cplusplus
}
#endif

#endif // HIRAM_GPU_EXEC_METAL_SHIM_H
