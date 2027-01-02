#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include "metal_shim.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

static void write_err(char* buf, size_t cap, NSString* msg) {
    if (!buf || cap == 0) {
        return;
    }
    const char* utf8 = msg ? [msg UTF8String] : "unknown metal error";
    if (!utf8) {
        utf8 = "unknown metal error";
    }
    std::snprintf(buf, cap, "%s", utf8);
}

static void write_err_cstr(char* buf, size_t cap, const char* msg) {
    if (!buf || cap == 0) {
        return;
    }
    std::snprintf(buf, cap, "%s", msg ? msg : "unknown metal error");
}

static id<MTLDevice> pick_metal_device() {
    NSArray<id<MTLDevice>>* devices = MTLCopyAllDevices();
    if (!devices || [devices count] == 0) {
        return nil;
    }
    // Prefer non-low-power non-headless GPU if multiple exist, else first visible Metal device.
    id<MTLDevice> selected = [devices objectAtIndex:0];
    for (id<MTLDevice> dev in devices) {
        if (![dev isLowPower]) {
            selected = dev;
            break;
        }
    }
    return selected;
}

static int32_t check_atomic_ulong_support(id<MTLDevice> dev) {
    if (!dev) {
        return 0;
    }
    if ([dev supportsFamily:MTLGPUFamilyMetal3]) {
        return 1;
    }
    if ([dev supportsFamily:MTLGPUFamilyApple7]) {
        return 1;
    }
    return 0;
}

static MTLCompileOptions* make_deterministic_compile_options() {
    MTLCompileOptions* opts = [[MTLCompileOptions alloc] init];
    opts.languageVersion = MTLLanguageVersion3_1;
#if defined(__MAC_15_0)
    if (@available(macOS 15.0, *)) {
        opts.mathMode = MTLMathModeSafe;
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        opts.fastMathEnabled = NO;
#pragma clang diagnostic pop
    }
#else
    opts.fastMathEnabled = NO;
#endif
    return opts;
}

static id<MTLLibrary> compile_msl31_library(
    id<MTLDevice> device,
    const char* src,
    size_t src_len,
    char* err_buf,
    size_t err_buf_len
) {
    if (!src || src_len == 0) {
        write_err_cstr(err_buf, err_buf_len, "empty MSL source");
        return nil;
    }
    NSString* sourceStr = [[NSString alloc] initWithBytes:src
                                                   length:src_len
                                                 encoding:NSUTF8StringEncoding];
    if (!sourceStr) {
        write_err_cstr(err_buf, err_buf_len, "invalid UTF-8 in MSL source");
        return nil;
    }
    MTLCompileOptions* opts = make_deterministic_compile_options();
    NSError* err = nil;
    id<MTLLibrary> lib = [device newLibraryWithSource:sourceStr options:opts error:&err];
    if (!lib) {
        write_err(err_buf, err_buf_len, err ? [err localizedDescription] : @"MSL 3.1 compile failed");
        return nil;
    }
    return lib;
}

static id<MTLComputePipelineState> load_or_build_pipeline(
    id<MTLDevice> device,
    id<MTLLibrary> library,
    NSString* fn_name,
    const char* archive_path,
    int32_t require_warm_hit,
    uint32_t* out_archive_hit,
    int32_t* out_status,
    char* err_buf,
    size_t err_buf_len
) {
    *out_archive_hit = 0;
    *out_status = HIRAM_METAL_OK;

    id<MTLFunction> fn = [library newFunctionWithName:fn_name];
    if (!fn) {
        write_err(err_buf, err_buf_len, [NSString stringWithFormat:@"missing MSL function %@", fn_name]);
        *out_status = HIRAM_METAL_PIPELINE_FAILED;
        return nil;
    }

    MTLComputePipelineDescriptor* desc = [[MTLComputePipelineDescriptor alloc] init];
    desc.computeFunction = fn;

    NSString* archivePathStr = (archive_path && archive_path[0] != '\0')
        ? [NSString stringWithUTF8String:archive_path]
        : nil;
    NSURL* archiveURL = archivePathStr ? [NSURL fileURLWithPath:archivePathStr] : nil;

    // 1. Warm path: load existing MTLBinaryArchive and enforce MTLPipelineOptionFailOnBinaryArchiveMiss.
    if (archiveURL && [[NSFileManager defaultManager] fileExistsAtPath:archivePathStr]) {
        MTLBinaryArchiveDescriptor* archDesc = [[MTLBinaryArchiveDescriptor alloc] init];
        archDesc.url = archiveURL;
        NSError* archErr = nil;
        id<MTLBinaryArchive> archive = [device newBinaryArchiveWithDescriptor:archDesc error:&archErr];
        if (archive) {
            desc.binaryArchives = @[archive];
            NSError* pipeErr = nil;
            id<MTLComputePipelineState> warmPso = [device
                newComputePipelineStateWithDescriptor:desc
                                              options:MTLPipelineOptionFailOnBinaryArchiveMiss
                                           reflection:nil
                                                error:&pipeErr];
            if (warmPso) {
                *out_archive_hit = 1;
                return warmPso;
            }
        }
        if (require_warm_hit) {
            write_err_cstr(err_buf, err_buf_len, "MTLBinaryArchive warm miss (MTLPipelineOptionFailOnBinaryArchiveMiss)");
            *out_status = HIRAM_METAL_ARCHIVE_MISS;
            return nil;
        }
    } else if (require_warm_hit) {
        write_err_cstr(err_buf, err_buf_len, "MTLBinaryArchive file absent on required warm load");
        *out_status = HIRAM_METAL_ARCHIVE_MISS;
        return nil;
    }

    // 2. Cold path: build PSO from compiled MSL 3.1 library and persist to MTLBinaryArchive atomically.
    desc.binaryArchives = nil;
    NSError* buildErr = nil;
    id<MTLComputePipelineState> pso = [device newComputePipelineStateWithDescriptor:desc
                                                                            options:MTLPipelineOptionNone
                                                                         reflection:nil
                                                                              error:&buildErr];
    if (!pso) {
        write_err(err_buf, err_buf_len, buildErr ? [buildErr localizedDescription] : @"compute pipeline build failed");
        *out_status = HIRAM_METAL_PIPELINE_FAILED;
        return nil;
    }

    if (archiveURL) {
        NSString* parentDir = [archivePathStr stringByDeletingLastPathComponent];
        if (parentDir && [parentDir length] > 0) {
            [[NSFileManager defaultManager] createDirectoryAtPath:parentDir
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:nil];
        }
        MTLBinaryArchiveDescriptor* newArchDesc = [[MTLBinaryArchiveDescriptor alloc] init];
        // If an existing archive is present (e.g. holding other kernels), append into it; else fresh.
        if ([[NSFileManager defaultManager] fileExistsAtPath:archivePathStr]) {
            newArchDesc.url = archiveURL;
        } else {
            newArchDesc.url = nil;
        }
        NSError* createErr = nil;
        id<MTLBinaryArchive> outArchive = [device newBinaryArchiveWithDescriptor:newArchDesc error:&createErr];
        if (!outArchive && newArchDesc.url != nil) {
            // Corrupt/incompatible prior archive: rebuild fresh.
            newArchDesc.url = nil;
            outArchive = [device newBinaryArchiveWithDescriptor:newArchDesc error:&createErr];
        }
        if (outArchive) {
            NSError* addErr = nil;
            if ([outArchive addComputePipelineFunctionsWithDescriptor:desc error:&addErr]) {
                NSString* tmpPath = [archivePathStr stringByAppendingString:@".tmp"];
                NSURL* tmpURL = [NSURL fileURLWithPath:tmpPath];
                NSError* serErr = nil;
                if ([outArchive serializeToURL:tmpURL error:&serErr]) {
                    std::rename([tmpPath UTF8String], [archivePathStr UTF8String]);
                } else {
                    [[NSFileManager defaultManager] removeItemAtPath:tmpPath error:nil];
                }
            }
        }
    }

    return pso;
}

static uint64_t elapsed_us_since(std::chrono::steady_clock::time_point t0) {
    auto dt = std::chrono::steady_clock::now() - t0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(dt).count());
}

} // namespace

extern "C" {

int32_t hiram_metal_probe_device(HiramMetalDeviceInfo* out_info) {
    if (!out_info) {
        return HIRAM_METAL_INVALID_ARG;
    }
    std::memset(out_info, 0, sizeof(*out_info));
    @autoreleasepool {
        NSString* osVer = [[NSProcessInfo processInfo] operatingSystemVersionString];
        if (osVer) {
            std::snprintf(out_info->os_version, sizeof(out_info->os_version), "%s", [osVer UTF8String]);
        }

        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            out_info->available = 0;
            out_info->supports_atomic_ulong = 0;
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }

        out_info->available = 1;
        out_info->supports_atomic_ulong = check_atomic_ulong_support(dev);
        out_info->registry_id = static_cast<uint64_t>([dev registryID]);
        out_info->recommended_max_working_set_bytes =
            static_cast<uint64_t>([dev recommendedMaxWorkingSetSize]);
        out_info->max_buffer_length_bytes = static_cast<uint64_t>([dev maxBufferLength]);
        NSString* name = [dev name];
        if (name) {
            std::snprintf(out_info->device_name, sizeof(out_info->device_name), "%s", [name UTF8String]);
        }
        if (!out_info->supports_atomic_ulong) {
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }
        return HIRAM_METAL_OK;
    }
}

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
) {
    if (out_archive_hit) {
        *out_archive_hit = 0;
    }
    @autoreleasepool {
        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            write_err_cstr(err_buf, err_buf_len, "device_unavailable: MTLCopyAllDevices() returned 0");
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }
        if (!check_atomic_ulong_support(dev)) {
            write_err_cstr(err_buf, err_buf_len, "Metal device lacks MSL 3.1 atomic_ulong support");
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }

        id<MTLLibrary> triLib = compile_msl31_library(dev, tridexel_msl, tridexel_msl_len, err_buf, err_buf_len);
        if (!triLib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }
        id<MTLLibrary> fdmLib = compile_msl31_library(dev, fdm_msl, fdm_msl_len, err_buf, err_buf_len);
        if (!fdmLib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }

        uint32_t hit1 = 0, hit2 = 0, hit3 = 0, hit4 = 0, hit5 = 0;
        int32_t st = HIRAM_METAL_OK;
        if (!load_or_build_pipeline(dev, triLib, @"tridexel_screen_tasks", archive_path, require_warm_hit, &hit1, &st, err_buf, err_buf_len)) {
            return st;
        }
        if (!load_or_build_pipeline(dev, triLib, @"tridexel_stock_cut", archive_path, require_warm_hit, &hit2, &st, err_buf, err_buf_len)) {
            return st;
        }
        if (!load_or_build_pipeline(dev, fdmLib, @"fdm_bead_deposit", archive_path, require_warm_hit, &hit3, &st, err_buf, err_buf_len)) {
            return st;
        }
        if (!load_or_build_pipeline(dev, fdmLib, @"fdm_slab_accumulate", archive_path, require_warm_hit, &hit4, &st, err_buf, err_buf_len)) {
            return st;
        }
        if (!load_or_build_pipeline(dev, fdmLib, @"fdm_nozzle_cone_screen", archive_path, require_warm_hit, &hit5, &st, err_buf, err_buf_len)) {
            return st;
        }
        if (out_archive_hit) {
            *out_archive_hit = (hit1 && hit2 && hit3 && hit4 && hit5) ? 1u : 0u;
        }
        return HIRAM_METAL_OK;
    }
}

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
) {
    if (!bounds || (!tasks && task_count > 0) || (!out_certs && task_count > 0) || !out_stats) {
        write_err_cstr(err_buf, err_buf_len, "invalid null argument");
        return HIRAM_METAL_INVALID_ARG;
    }
    std::memset(out_stats, 0, sizeof(*out_stats));
    if (task_count == 0) {
        return HIRAM_METAL_OK;
    }

    @autoreleasepool {
        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            write_err_cstr(err_buf, err_buf_len, "device_unavailable: MTLCopyAllDevices() returned 0");
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }
        if (!check_atomic_ulong_support(dev)) {
            write_err_cstr(err_buf, err_buf_len, "Metal device lacks MSL 3.1 atomic_ulong support");
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }

        uint64_t taskBytes = static_cast<uint64_t>(task_count) * sizeof(HiramGpuTaskInput);
        uint64_t certBytes = static_cast<uint64_t>(task_count) * sizeof(HiramGpuTaskCert);
        uint64_t ringBytes = static_cast<uint64_t>(std::max<uint32_t>(ring_capacity, 1)) * sizeof(uint32_t);
        uint64_t totalBytes = taskBytes + certBytes + ringBytes + sizeof(HiramGpuMeshBounds) + 64;
        if (vram_budget_bytes > 0 && totalBytes > vram_budget_bytes) {
            write_err_cstr(err_buf, err_buf_len, "vram_budget_exceeded");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        out_stats->peak_allocated_bytes = totalBytes;

        id<MTLLibrary> lib = compile_msl31_library(dev, tridexel_msl, tridexel_msl_len, err_buf, err_buf_len);
        if (!lib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }
        uint32_t archiveHit = 0;
        int32_t pipeStatus = HIRAM_METAL_OK;
        id<MTLComputePipelineState> pso = load_or_build_pipeline(
            dev, lib, @"tridexel_screen_tasks", archive_path, 0, &archiveHit, &pipeStatus, err_buf, err_buf_len
        );
        if (!pso) {
            return pipeStatus;
        }
        out_stats->binary_archive_hit = archiveHit;

        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) {
            write_err_cstr(err_buf, err_buf_len, "failed to create MTLCommandQueue");
            return HIRAM_METAL_DISPATCH_FAILED;
        }

        id<MTLBuffer> boundsBuf = [dev newBufferWithBytes:bounds
                                                   length:sizeof(HiramGpuMeshBounds)
                                                  options:MTLResourceStorageModeShared];
        id<MTLBuffer> taskBuf = [dev newBufferWithBytes:tasks
                                                 length:static_cast<NSUInteger>(taskBytes)
                                                options:MTLResourceStorageModeShared];
        id<MTLBuffer> certBuf = [dev newBufferWithLength:static_cast<NSUInteger>(certBytes)
                                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> ringBuf = [dev newBufferWithLength:static_cast<NSUInteger>(ringBytes)
                                                 options:MTLResourceStorageModeShared];
        // ringMeta[0] = ring_head, ringMeta[1] = ring_overflow, ringMeta[2] = ring_capacity, ringMeta[3] = batch_offset
        uint32_t ringMetaInit[4] = {0u, 0u, ring_capacity, 0u};
        id<MTLBuffer> ringMetaBuf = [dev newBufferWithBytes:ringMetaInit
                                                     length:sizeof(ringMetaInit)
                                                    options:MTLResourceStorageModeShared];
        if (!boundsBuf || !taskBuf || !certBuf || !ringBuf || !ringMetaBuf) {
            write_err_cstr(err_buf, err_buf_len, "failed to allocate Metal buffers");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        std::memset([certBuf contents], 0, static_cast<size_t>(certBytes));
        std::memset([ringBuf contents], 0, static_cast<size_t>(ringBytes));

        uint32_t step = max_tasks_per_cb > 0 ? max_tasks_per_cb : task_count;
        uint32_t offset = 0;
        NSUInteger tgWidth = std::min<NSUInteger>([pso maxTotalThreadsPerThreadgroup], 256);

        while (offset < task_count) {
            uint32_t count = std::min<uint32_t>(step, task_count - offset);
            uint32_t batchInfo[2] = {offset, count};

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso];
            [enc setBuffer:boundsBuf offset:0 atIndex:0];
            [enc setBuffer:taskBuf offset:0 atIndex:1];
            [enc setBuffer:certBuf offset:0 atIndex:2];
            [enc setBuffer:ringBuf offset:0 atIndex:3];
            [enc setBuffer:ringMetaBuf offset:0 atIndex:4];
            [enc setBytes:batchInfo length:sizeof(batchInfo) atIndex:5];

            MTLSize grid = MTLSizeMake(count, 1, 1);
            MTLSize tg = MTLSizeMake(std::min<NSUInteger>(tgWidth, count), 1, 1);
            [enc dispatchThreads:grid threadsPerThreadgroup:tg];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            uint64_t cbUs = elapsed_us_since(t0);
            out_stats->command_buffer_count += 1;
            out_stats->total_gpu_elapsed_us += cbUs;
            if (cbUs > out_stats->max_cb_elapsed_us) {
                out_stats->max_cb_elapsed_us = cbUs;
            }
            if ([cb status] != MTLCommandBufferStatusCompleted) {
                NSError* cbErr = [cb error];
                write_err(err_buf, err_buf_len, cbErr ? [cbErr localizedDescription] : @"Metal CB error");
                return HIRAM_METAL_TIMEOUT_OR_GPU_ERROR;
            }
            // Adaptive <=250 ms command-buffer cap: halve slice size if CB approached 200 ms.
            if (cbUs > 200000 && step > 1024) {
                step = std::max<uint32_t>(1024, step / 2);
            }
            offset += count;
        }

        std::memcpy(out_certs, [certBuf contents], static_cast<size_t>(certBytes));
        uint32_t* metaPtr = static_cast<uint32_t*>([ringMetaBuf contents]);
        uint32_t written = std::min<uint32_t>(metaPtr[0], ring_capacity);
        out_stats->ring_entries_written = written;
        out_stats->ring_overflow = metaPtr[1];
        if (out_candidate_ring && written > 0) {
            std::memcpy(out_candidate_ring, [ringBuf contents], static_cast<size_t>(written) * sizeof(uint32_t));
        }
        return HIRAM_METAL_OK;
    }
}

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
) {
    if (!params || !out_stats || (active_tile_count > 0 && (!active_tiles || !inout_packed_lo || !inout_packed_hi))) {
        write_err_cstr(err_buf, err_buf_len, "invalid null argument");
        return HIRAM_METAL_INVALID_ARG;
    }
    std::memset(out_stats, 0, sizeof(*out_stats));
    if (active_tile_count == 0 || seg_count == 0) {
        return HIRAM_METAL_OK;
    }

    @autoreleasepool {
        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            write_err_cstr(err_buf, err_buf_len, "device_unavailable: MTLCopyAllDevices() returned 0");
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }
        if (!check_atomic_ulong_support(dev)) {
            write_err_cstr(err_buf, err_buf_len, "Metal device lacks MSL 3.1 atomic_ulong support");
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }

        uint64_t totalCells = static_cast<uint64_t>(active_tile_count) * 4096ULL;
        uint64_t dexelBytes = totalCells * sizeof(uint64_t);
        uint64_t tileBytes = static_cast<uint64_t>(active_tile_count) * sizeof(HiramGpuTileCoord);
        uint64_t segBytes = static_cast<uint64_t>(seg_count) * sizeof(HiramGpuCutSegment);
        uint64_t totalBytes = dexelBytes * 2 + tileBytes + segBytes + sizeof(HiramGpuStockGridParams);
        if (vram_budget_bytes > 0 && totalBytes > vram_budget_bytes) {
            write_err_cstr(err_buf, err_buf_len, "vram_budget_exceeded");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        out_stats->peak_allocated_bytes = totalBytes;

        id<MTLLibrary> lib = compile_msl31_library(dev, tridexel_msl, tridexel_msl_len, err_buf, err_buf_len);
        if (!lib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }
        uint32_t archiveHit = 0;
        int32_t pipeStatus = HIRAM_METAL_OK;
        id<MTLComputePipelineState> pso = load_or_build_pipeline(
            dev, lib, @"tridexel_stock_cut", archive_path, 0, &archiveHit, &pipeStatus, err_buf, err_buf_len
        );
        if (!pso) {
            return pipeStatus;
        }
        out_stats->binary_archive_hit = archiveHit;

        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) {
            write_err_cstr(err_buf, err_buf_len, "failed to create MTLCommandQueue");
            return HIRAM_METAL_DISPATCH_FAILED;
        }

        id<MTLBuffer> paramBuf = [dev newBufferWithBytes:params
                                                  length:sizeof(HiramGpuStockGridParams)
                                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> tileBuf = [dev newBufferWithBytes:active_tiles
                                                 length:static_cast<NSUInteger>(tileBytes)
                                                options:MTLResourceStorageModeShared];
        id<MTLBuffer> segBuf = [dev newBufferWithBytes:segments
                                                length:static_cast<NSUInteger>(segBytes)
                                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> loBuf = [dev newBufferWithBytes:inout_packed_lo
                                               length:static_cast<NSUInteger>(dexelBytes)
                                              options:MTLResourceStorageModeShared];
        id<MTLBuffer> hiBuf = [dev newBufferWithBytes:inout_packed_hi
                                               length:static_cast<NSUInteger>(dexelBytes)
                                              options:MTLResourceStorageModeShared];
        if (!paramBuf || !tileBuf || !segBuf || !loBuf || !hiBuf) {
            write_err_cstr(err_buf, err_buf_len, "failed to allocate Metal stock buffers");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }

        uint32_t step = max_segs_per_cb > 0 ? max_segs_per_cb : seg_count;
        uint32_t segOffset = 0;
        NSUInteger tgWidth = std::min<NSUInteger>([pso maxTotalThreadsPerThreadgroup], 256);

        while (segOffset < seg_count) {
            uint32_t batchSegs = std::min<uint32_t>(step, seg_count - segOffset);
            uint32_t batchInfo[2] = {segOffset, batchSegs};

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso];
            [enc setBuffer:paramBuf offset:0 atIndex:0];
            [enc setBuffer:tileBuf offset:0 atIndex:1];
            [enc setBuffer:segBuf offset:0 atIndex:2];
            [enc setBuffer:loBuf offset:0 atIndex:3];
            [enc setBuffer:hiBuf offset:0 atIndex:4];
            [enc setBytes:batchInfo length:sizeof(batchInfo) atIndex:5];

            MTLSize grid = MTLSizeMake(static_cast<NSUInteger>(totalCells), 1, 1);
            MTLSize tg = MTLSizeMake(std::min<NSUInteger>(tgWidth, static_cast<NSUInteger>(totalCells)), 1, 1);
            [enc dispatchThreads:grid threadsPerThreadgroup:tg];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            uint64_t cbUs = elapsed_us_since(t0);
            out_stats->command_buffer_count += 1;
            out_stats->total_gpu_elapsed_us += cbUs;
            if (cbUs > out_stats->max_cb_elapsed_us) {
                out_stats->max_cb_elapsed_us = cbUs;
            }
            if ([cb status] != MTLCommandBufferStatusCompleted) {
                NSError* cbErr = [cb error];
                write_err(err_buf, err_buf_len, cbErr ? [cbErr localizedDescription] : @"Metal CB error");
                return HIRAM_METAL_TIMEOUT_OR_GPU_ERROR;
            }
            if (cbUs > 200000 && step > 64) {
                step = std::max<uint32_t>(64, step / 2);
            }
            segOffset += batchSegs;
        }

        std::memcpy(inout_packed_lo, [loBuf contents], static_cast<size_t>(dexelBytes));
        std::memcpy(inout_packed_hi, [hiBuf contents], static_cast<size_t>(dexelBytes));
        return HIRAM_METAL_OK;
    }
}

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
) {
    if (!params || !out_result || !out_stats || (bead_count > 0 && !beads)) {
        write_err_cstr(err_buf, err_buf_len, "invalid null argument");
        return HIRAM_METAL_INVALID_ARG;
    }
    std::memset(out_result, 0, sizeof(*out_result));
    std::memset(out_stats, 0, sizeof(*out_stats));
    out_result->worst_intrusion_packed = 0xFFFFFFFFULL;
    if (bead_count == 0 || params->nx == 0 || params->ny == 0) {
        return HIRAM_METAL_OK;
    }

    @autoreleasepool {
        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            write_err_cstr(err_buf, err_buf_len, "device_unavailable: MTLCopyAllDevices() returned 0");
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }
        if (!check_atomic_ulong_support(dev)) {
            write_err_cstr(err_buf, err_buf_len, "Metal device lacks MSL 3.1 atomic_ulong support");
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }

        uint32_t tileNx = (params->nx + 63u) / 64u;
        uint32_t tileNy = (params->ny + 63u) / 64u;
        uint32_t tileCount = std::max<uint32_t>(1u, tileNx * tileNy);
        uint64_t totalCells = static_cast<uint64_t>(params->nx) * static_cast<uint64_t>(params->ny);

        uint64_t beadBytes = static_cast<uint64_t>(bead_count) * sizeof(HiramGpuFdmBead);
        uint64_t sdfBytes = static_cast<uint64_t>(std::max<uint32_t>(sdf_len, 1u)) * sizeof(float);
        uint64_t tileVolBytes = static_cast<uint64_t>(tileCount) * sizeof(uint32_t);
        uint64_t totalBytes = beadBytes + sdfBytes + tileVolBytes + 256;
        if (vram_budget_bytes > 0 && totalBytes > vram_budget_bytes) {
            write_err_cstr(err_buf, err_buf_len, "vram_budget_exceeded");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        out_stats->peak_allocated_bytes = totalBytes;

        id<MTLLibrary> lib = compile_msl31_library(dev, fdm_msl, fdm_msl_len, err_buf, err_buf_len);
        if (!lib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }
        uint32_t archiveHit = 0;
        int32_t pipeStatus = HIRAM_METAL_OK;
        id<MTLComputePipelineState> pso = load_or_build_pipeline(
            dev, lib, @"fdm_bead_deposit", archive_path, 0, &archiveHit, &pipeStatus, err_buf, err_buf_len
        );
        if (!pso) {
            return pipeStatus;
        }
        out_stats->binary_archive_hit = archiveHit;

        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) {
            write_err_cstr(err_buf, err_buf_len, "failed to create MTLCommandQueue");
            return HIRAM_METAL_DISPATCH_FAILED;
        }

        id<MTLBuffer> paramBuf = [dev newBufferWithBytes:params
                                                  length:sizeof(HiramGpuFdmParams)
                                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> beadBuf = [dev newBufferWithBytes:beads
                                                 length:static_cast<NSUInteger>(beadBytes)
                                                options:MTLResourceStorageModeShared];
        float dummySdf = 1000.0f;
        id<MTLBuffer> sdfBuf = [dev newBufferWithBytes:(sdf_grid && sdf_len > 0 ? sdf_grid : &dummySdf)
                                                length:static_cast<NSUInteger>(sdfBytes)
                                               options:MTLResourceStorageModeShared];
        id<MTLBuffer> tileVolBuf = [dev newBufferWithLength:static_cast<NSUInteger>(tileVolBytes)
                                                    options:MTLResourceStorageModeShared];
        // counters[0] = intrusion_voxels, counters[1] = max_intrusion_10nm, counters[2] = deposited_voxels, counters[3] = tile_nx
        uint32_t countersInit[4] = {0u, 0u, 0u, tileNx};
        id<MTLBuffer> countersBuf = [dev newBufferWithBytes:countersInit
                                                     length:sizeof(countersInit)
                                                    options:MTLResourceStorageModeShared];
        uint64_t worstInit = 0ULL;
        id<MTLBuffer> worstBuf = [dev newBufferWithBytes:&worstInit
                                                  length:sizeof(worstInit)
                                                 options:MTLResourceStorageModeShared];
        if (!paramBuf || !beadBuf || !sdfBuf || !tileVolBuf || !countersBuf || !worstBuf) {
            write_err_cstr(err_buf, err_buf_len, "failed to allocate Metal FDM buffers");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        std::memset([tileVolBuf contents], 0, static_cast<size_t>(tileVolBytes));

        uint32_t step = max_beads_per_cb > 0 ? max_beads_per_cb : bead_count;
        uint32_t beadOffset = 0;
        NSUInteger tgWidth = std::min<NSUInteger>([pso maxTotalThreadsPerThreadgroup], 256);

        while (beadOffset < bead_count) {
            uint32_t batchBeads = std::min<uint32_t>(step, bead_count - beadOffset);
            uint32_t batchInfo[2] = {beadOffset, batchBeads};

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso];
            [enc setBuffer:paramBuf offset:0 atIndex:0];
            [enc setBuffer:beadBuf offset:0 atIndex:1];
            [enc setBuffer:sdfBuf offset:0 atIndex:2];
            [enc setBuffer:tileVolBuf offset:0 atIndex:3];
            [enc setBuffer:countersBuf offset:0 atIndex:4];
            [enc setBuffer:worstBuf offset:0 atIndex:5];
            [enc setBytes:batchInfo length:sizeof(batchInfo) atIndex:6];

            MTLSize grid = MTLSizeMake(static_cast<NSUInteger>(totalCells), 1, 1);
            MTLSize tg = MTLSizeMake(std::min<NSUInteger>(tgWidth, static_cast<NSUInteger>(totalCells)), 1, 1);
            [enc dispatchThreads:grid threadsPerThreadgroup:tg];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            uint64_t cbUs = elapsed_us_since(t0);
            out_stats->command_buffer_count += 1;
            out_stats->total_gpu_elapsed_us += cbUs;
            if (cbUs > out_stats->max_cb_elapsed_us) {
                out_stats->max_cb_elapsed_us = cbUs;
            }
            if ([cb status] != MTLCommandBufferStatusCompleted) {
                NSError* cbErr = [cb error];
                write_err(err_buf, err_buf_len, cbErr ? [cbErr localizedDescription] : @"Metal CB error");
                return HIRAM_METAL_TIMEOUT_OR_GPU_ERROR;
            }
            if (cbUs > 200000 && step > 64) {
                step = std::max<uint32_t>(64, step / 2);
            }
            beadOffset += batchBeads;
        }

        const uint32_t* tileVols = static_cast<const uint32_t*>([tileVolBuf contents]);
        uint64_t sumVol = 0;
        for (uint32_t i = 0; i < tileCount; ++i) {
            sumVol += static_cast<uint64_t>(tileVols[i]);
        }
        const uint32_t* cnt = static_cast<const uint32_t*>([countersBuf contents]);
        const uint64_t* worstPtr = static_cast<const uint64_t*>([worstBuf contents]);

        out_result->total_volume_0_1_pl = sumVol;
        out_result->intrusion_voxels = cnt[0];
        out_result->max_intrusion_10nm = cnt[1];
        out_result->deposited_voxels = cnt[2];
        out_result->worst_intrusion_packed = *worstPtr;
        return HIRAM_METAL_OK;
    }
}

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
) {
    if (!params || !out_result || !out_stats
        || (bead_count > 0 && !beads)
        || (sample_count > 0 && !samples)
        || (offset_count > 0 && !offsets)
        || (params->candidate_capacity > 0 && !out_candidates))
    {
        write_err_cstr(err_buf, err_buf_len, "invalid null argument");
        return HIRAM_METAL_INVALID_ARG;
    }
    std::memset(out_result, 0, sizeof(*out_result));
    std::memset(out_stats, 0, sizeof(*out_stats));
    if (params->nx == 0 || params->ny == 0 || bead_count == 0 || sample_count == 0) {
        return HIRAM_METAL_OK;
    }
    if (params->pitch_xy_mm <= 0.0f) {
        write_err_cstr(err_buf, err_buf_len, "invalid pitch_xy_mm");
        return HIRAM_METAL_INVALID_ARG;
    }

    @autoreleasepool {
        id<MTLDevice> dev = pick_metal_device();
        if (!dev) {
            write_err_cstr(err_buf, err_buf_len, "device_unavailable: MTLCopyAllDevices() returned 0");
            return HIRAM_METAL_DEVICE_UNAVAILABLE;
        }
        if (!check_atomic_ulong_support(dev)) {
            write_err_cstr(err_buf, err_buf_len, "Metal device lacks MSL 3.1 atomic_ulong support");
            return HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64;
        }

        uint64_t totalCells = static_cast<uint64_t>(params->nx) * static_cast<uint64_t>(params->ny);
        if (totalCells > 4000000ULL) {
            write_err_cstr(err_buf, err_buf_len, "vram_budget_exceeded: nozzle grid exceeds 4M cells");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        uint64_t zSlabsBytes = totalCells * 4ULL * 16ULL; // K_MAX=4 * sizeof(GpuZSlab)
        uint64_t slabCountsBytes = totalCells * sizeof(uint32_t);
        uint64_t rowMaxBytes = static_cast<uint64_t>(params->ny) * sizeof(uint32_t);
        uint64_t beadBytes = static_cast<uint64_t>(bead_count) * sizeof(HiramGpuFdmSlabBead);
        uint64_t sampleBytes = static_cast<uint64_t>(sample_count) * sizeof(HiramGpuNozzleSample);
        uint64_t offsetBytes = static_cast<uint64_t>(std::max<uint32_t>(offset_count, 1u)) * sizeof(HiramGpuNozzleOffset);
        uint64_t candCap = std::max<uint32_t>(params->candidate_capacity, 1u);
        uint64_t candBytes = candCap * sizeof(HiramGpuNozzleCandidate);
        uint64_t totalBytes = zSlabsBytes + slabCountsBytes + rowMaxBytes + beadBytes
            + sampleBytes + offsetBytes + candBytes + 256ULL;

        uint64_t maxBufLen = static_cast<uint64_t>([dev maxBufferLength]);
        if ((vram_budget_bytes > 0 && totalBytes > vram_budget_bytes) || zSlabsBytes > maxBufLen) {
            write_err_cstr(err_buf, err_buf_len, "vram_budget_exceeded");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        out_stats->peak_allocated_bytes = totalBytes;

        id<MTLLibrary> lib = compile_msl31_library(dev, fdm_msl, fdm_msl_len, err_buf, err_buf_len);
        if (!lib) {
            return HIRAM_METAL_COMPILE_FAILED;
        }
        uint32_t hit1 = 0, hit2 = 0;
        int32_t pipeStatus = HIRAM_METAL_OK;
        id<MTLComputePipelineState> psoAccum = load_or_build_pipeline(
            dev, lib, @"fdm_slab_accumulate", archive_path, 0, &hit1, &pipeStatus, err_buf, err_buf_len
        );
        if (!psoAccum) {
            return pipeStatus;
        }
        id<MTLComputePipelineState> psoScreen = load_or_build_pipeline(
            dev, lib, @"fdm_nozzle_cone_screen", archive_path, 0, &hit2, &pipeStatus, err_buf, err_buf_len
        );
        if (!psoScreen) {
            return pipeStatus;
        }
        out_stats->binary_archive_hit = (hit1 && hit2) ? 1u : 0u;

        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) {
            write_err_cstr(err_buf, err_buf_len, "failed to create MTLCommandQueue");
            return HIRAM_METAL_DISPATCH_FAILED;
        }

        id<MTLBuffer> paramBuf = [dev newBufferWithBytes:params
                                                  length:sizeof(HiramGpuNozzleScreenParams)
                                                 options:MTLResourceStorageModeShared];
        id<MTLBuffer> beadBuf = [dev newBufferWithBytes:beads
                                                 length:static_cast<NSUInteger>(beadBytes)
                                                options:MTLResourceStorageModeShared];
        id<MTLBuffer> sampleBuf = [dev newBufferWithBytes:samples
                                                   length:static_cast<NSUInteger>(sampleBytes)
                                                  options:MTLResourceStorageModeShared];
        HiramGpuNozzleOffset dummyOff = {0, 0, 0.0f, 0u};
        id<MTLBuffer> offsetBuf = [dev newBufferWithBytes:(offsets && offset_count > 0 ? offsets : &dummyOff)
                                                   length:static_cast<NSUInteger>(offsetBytes)
                                                  options:MTLResourceStorageModeShared];
        id<MTLBuffer> zSlabsBuf = [dev newBufferWithLength:static_cast<NSUInteger>(zSlabsBytes)
                                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> slabCountsBuf = [dev newBufferWithLength:static_cast<NSUInteger>(slabCountsBytes)
                                                       options:MTLResourceStorageModeShared];
        id<MTLBuffer> rowMaxBuf = [dev newBufferWithLength:static_cast<NSUInteger>(rowMaxBytes)
                                                   options:MTLResourceStorageModeShared];
        id<MTLBuffer> candBuf = [dev newBufferWithLength:static_cast<NSUInteger>(candBytes)
                                                 options:MTLResourceStorageModeShared];
        uint32_t countersInit[8] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
        id<MTLBuffer> countersBuf = [dev newBufferWithBytes:countersInit
                                                     length:sizeof(countersInit)
                                                    options:MTLResourceStorageModeShared];
        uint64_t worstInit = 0ULL;
        id<MTLBuffer> worstBuf = [dev newBufferWithBytes:&worstInit
                                                  length:sizeof(worstInit)
                                                 options:MTLResourceStorageModeShared];
        if (!paramBuf || !beadBuf || !sampleBuf || !offsetBuf || !zSlabsBuf
            || !slabCountsBuf || !rowMaxBuf || !candBuf || !countersBuf || !worstBuf)
        {
            write_err_cstr(err_buf, err_buf_len, "failed to allocate Metal nozzle-screen buffers");
            return HIRAM_METAL_OUT_OF_MEMORY;
        }
        std::memset([zSlabsBuf contents], 0, static_cast<size_t>(zSlabsBytes));
        std::memset([slabCountsBuf contents], 0, static_cast<size_t>(slabCountsBytes));
        std::memset([rowMaxBuf contents], 0, static_cast<size_t>(rowMaxBytes));
        std::memset([candBuf contents], 0, static_cast<size_t>(candBytes));

        // Pass 1: Accumulate multi-slab Z occupancy (<=250 ms CB slicing).
        uint32_t beadStep = max_beads_per_cb > 0 ? max_beads_per_cb : bead_count;
        uint32_t beadOffset = 0;
        NSUInteger tgAccum = std::min<NSUInteger>([psoAccum maxTotalThreadsPerThreadgroup], 256);
        while (beadOffset < bead_count) {
            uint32_t batchCount = std::min<uint32_t>(beadStep, bead_count - beadOffset);
            uint32_t batchInfo[2] = {beadOffset, batchCount};

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:psoAccum];
            [enc setBuffer:paramBuf offset:0 atIndex:0];
            [enc setBuffer:beadBuf offset:0 atIndex:1];
            [enc setBuffer:zSlabsBuf offset:0 atIndex:2];
            [enc setBuffer:slabCountsBuf offset:0 atIndex:3];
            [enc setBuffer:rowMaxBuf offset:0 atIndex:4];
            [enc setBuffer:countersBuf offset:0 atIndex:5];
            [enc setBytes:batchInfo length:sizeof(batchInfo) atIndex:6];

            MTLSize grid = MTLSizeMake(static_cast<NSUInteger>(totalCells), 1, 1);
            MTLSize tg = MTLSizeMake(std::min<NSUInteger>(tgAccum, static_cast<NSUInteger>(totalCells)), 1, 1);
            [enc dispatchThreads:grid threadsPerThreadgroup:tg];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            uint64_t cbUs = elapsed_us_since(t0);
            out_stats->command_buffer_count += 1;
            out_stats->total_gpu_elapsed_us += cbUs;
            if (cbUs > out_stats->max_cb_elapsed_us) {
                out_stats->max_cb_elapsed_us = cbUs;
            }
            if ([cb status] != MTLCommandBufferStatusCompleted) {
                NSError* cbErr = [cb error];
                write_err(err_buf, err_buf_len, cbErr ? [cbErr localizedDescription] : @"Metal CB error");
                return HIRAM_METAL_TIMEOUT_OR_GPU_ERROR;
            }
            if (cbUs > 200000 && beadStep > 64) {
                beadStep = std::max<uint32_t>(64, beadStep / 2);
            }
            beadOffset += batchCount;
        }

        // Pass 2: Sample-parallel nozzle cone/shroud/gantry collision screening.
        uint32_t sampleStep = max_samples_per_cb > 0 ? max_samples_per_cb : sample_count;
        uint32_t sampleOffset = 0;
        NSUInteger tgScreen = std::min<NSUInteger>([psoScreen maxTotalThreadsPerThreadgroup], 256);
        while (sampleOffset < sample_count) {
            uint32_t batchCount = std::min<uint32_t>(sampleStep, sample_count - sampleOffset);
            uint32_t batchInfo[2] = {sampleOffset, batchCount};

            auto t0 = std::chrono::steady_clock::now();
            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:psoScreen];
            [enc setBuffer:paramBuf offset:0 atIndex:0];
            [enc setBuffer:zSlabsBuf offset:0 atIndex:1];
            [enc setBuffer:slabCountsBuf offset:0 atIndex:2];
            [enc setBuffer:rowMaxBuf offset:0 atIndex:3];
            [enc setBuffer:sampleBuf offset:0 atIndex:4];
            [enc setBuffer:offsetBuf offset:0 atIndex:5];
            [enc setBuffer:candBuf offset:0 atIndex:6];
            [enc setBuffer:countersBuf offset:0 atIndex:7];
            [enc setBuffer:worstBuf offset:0 atIndex:8];
            [enc setBytes:batchInfo length:sizeof(batchInfo) atIndex:9];

            MTLSize grid = MTLSizeMake(batchCount, 1, 1);
            MTLSize tg = MTLSizeMake(std::min<NSUInteger>(tgScreen, batchCount), 1, 1);
            [enc dispatchThreads:grid threadsPerThreadgroup:tg];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            uint64_t cbUs = elapsed_us_since(t0);
            out_stats->command_buffer_count += 1;
            out_stats->total_gpu_elapsed_us += cbUs;
            if (cbUs > out_stats->max_cb_elapsed_us) {
                out_stats->max_cb_elapsed_us = cbUs;
            }
            if ([cb status] != MTLCommandBufferStatusCompleted) {
                NSError* cbErr = [cb error];
                write_err(err_buf, err_buf_len, cbErr ? [cbErr localizedDescription] : @"Metal CB error");
                return HIRAM_METAL_TIMEOUT_OR_GPU_ERROR;
            }
            if (cbUs > 200000 && sampleStep > 256) {
                sampleStep = std::max<uint32_t>(256, sampleStep / 2);
            }
            sampleOffset += batchCount;
        }

        const uint32_t* cnt = static_cast<const uint32_t*>([countersBuf contents]);
        const uint64_t* worstPtr = static_cast<const uint64_t*>([worstBuf contents]);
        uint32_t written = std::min<uint32_t>(cnt[6], params->candidate_capacity);
        if (out_candidates && written > 0) {
            std::memcpy(
                out_candidates,
                [candBuf contents],
                static_cast<size_t>(written) * sizeof(HiramGpuNozzleCandidate)
            );
        }

        uint32_t resFlags = 0u;
        if (cnt[0] > 0u) resFlags |= (1u << 0);
        if (cnt[1] > 0u) resFlags |= (1u << 1);
        if (cnt[3] > 0u) resFlags |= (1u << 2);
        if (cnt[4] > 0u) resFlags |= (1u << 3);
        if (cnt[5] > 0u) resFlags |= (1u << 4);

        out_result->worst_collision_packed = *worstPtr;
        out_result->slab_overflow_cells = cnt[0];
        out_result->collision_samples = cnt[2];
        out_result->tip_collision_samples = cnt[3];
        out_result->shroud_collision_samples = cnt[4];
        out_result->gantry_collision_samples = cnt[5];
        out_result->max_intrusion_10nm = static_cast<uint32_t>((*worstPtr) >> 32);
        out_result->flags = resFlags;
        out_result->candidate_count = written;
        out_result->pad0 = 0ULL;

        out_stats->ring_overflow = cnt[1];
        out_stats->ring_entries_written = written;
        return HIRAM_METAL_OK;
    }
}

} // extern "C"
