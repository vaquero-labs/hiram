//! Comprehensive tests for `hiram-gpu-exec` (`DEVICE` — `G9`):
//! - Linux cgroup `dmem.{max,current}` parsing & VRAM clamping
//! - NVIDIA MIG acceptance vs forbidden CUDA MPS fail-closed rejection
//! - `<=250 ms` command-buffer batch slicing
//! - Software Vulkan ICD (`lvp_icd.json`) & `VK_PHYSICAL_DEVICE_TYPE_CPU` / `VIRTUAL_GPU` fail-closed rejection
//! - `VK_KHR_shader_atomic_int64` fail-closed requirement (under `--features vulkan`)
//! - `MTLBinaryArchive` cache key pinning `(registryID, osVersion, mslSourceSha256)` & live/sandbox Metal probe
//! - Sparse 64x64 Tri-Dexel 64-bit `((z_10nm << 32) | seg_id)` forward == reverse bit-exactness
//! - FDM stadium-capsule + CAD SDF diff `0.1 pL` `u32` atomic accuracy & forward == reverse bit-exactness
//! - All 4 `G9` fault-injection hooks + `InfiniteLoopTimeout`
//! - Supervised headless binary `hiram-gpu-exec` length-framed stdio IPC round-trip

use hiram_gpu_exec::cpu_ref::{
    cpu_fdm_bead, cpu_fdm_nozzle_screen, cpu_screen_tasks, cpu_stock_cut,
};
use hiram_gpu_exec::fault::FaultInjection;
use hiram_gpu_exec::ipc::{
    CERT_FLAG_RING_OVERFLOW, FdmBeadRequest, FdmNozzleScreenRequest, GantryClearanceUm,
    GpuCutSegment, GpuFdmBead, GpuFdmParams, GpuFdmSlabBead, GpuMeshBounds, GpuNozzleSample,
    GpuNozzleScreenParams, GpuStockGridParams, GpuTaskInput, GpuTileCoord,
    NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW, NOZZLE_RESULT_FLAG_GANTRY_COLLISION,
    NOZZLE_RESULT_FLAG_SHROUD_COLLISION, NOZZLE_RESULT_FLAG_SLAB_OVERFLOW,
    NOZZLE_SAMPLE_FLAG_EXTRUDE, NOZZLE_SAMPLE_FLAG_TRAVEL, OP_FDM_BEAD, OP_FDM_NOZZLE_SCREEN,
    OP_PROBE_DEVICE, OP_SCREEN_TASKS, OP_STOCK_CUT, PrintheadEnvelope, SLOT_CANDIDATE,
    SLOT_EXCLUDED, SLOT_UNSET, STATUS_DEVICE_UNAVAILABLE, STATUS_OK,
    STATUS_SOFTWARE_ADAPTER_REJECTED, STATUS_TIMEOUT_OR_GPU_ERROR, STATUS_VRAM_BUDGET_EXCEEDED,
    ScreenTasksRequest, StockCutRequest, decode_fdm_response, decode_nozzle_screen_response,
    decode_screen_response, decode_stock_response, encode_fdm_request,
    encode_nozzle_screen_request, encode_screen_request, encode_stock_request, encode_z_hi_10nm,
    pack_stock_cell, read_frame, unpack_nozzle_collision, unpack_stock_cell, write_frame,
};
use hiram_gpu_exec::limits::{
    DEFAULT_DMEM_MARGIN_BYTES, DEFAULT_VRAM_CAP_BYTES, ExecutionMode, GpuIsolationMode, LimitError,
    MAX_COMMAND_BUFFER_MS, PhysicalDeviceType, REQUIRED_VK_LOADER_DRIVERS_DISABLE,
    clamp_vram_budget, detect_multi_tenant_isolation_from_env, loader_disables_lavapipe,
    read_cgroup_dmem_from_dir, slice_batches_for_deadline, validate_vulkan_adapter,
    validate_vulkan_icd_env,
};
use hiram_gpu_exec::metal::{
    binary_archive_cache_path, msl_bundle_sha256, probe_device, warmup_binary_archive,
};
use hiram_gpu_exec::sha256::sha256_hex;
use hiram_gpu_exec::{ExecutorConfig, GpuExecutor};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn unique_temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "hiram_gpu_exec_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn sha256_matches_fips_test_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(msl_bundle_sha256().len(), 64);
}

#[test]
fn cgroup_dmem_max_and_current_clamp_vram_budget() {
    let dir = unique_temp_dir("dmem");
    fs::write(
        dir.join("dmem.max"),
        "drm/card0 region=vram 2147483648\ndrm/card1 region=vram max\n",
    )
    .unwrap();
    fs::write(
        dir.join("dmem.current"),
        "drm/card0 region=vram 268435456\n",
    )
    .unwrap();

    let lim = read_cgroup_dmem_from_dir(&dir, Some("drm/card0")).unwrap();
    assert_eq!(lim.max_bytes, Some(2 * 1024 * 1024 * 1024));
    assert_eq!(lim.current_bytes, 256 * 1024 * 1024);

    // Heap budget is 8 GiB, hard cap is 4 GiB, dmem.max is 2 GiB, current is 256 MiB, margin is 256 MiB
    // => effective budget MUST clamp to 2 GiB - 256 MiB - 256 MiB = 1.5 GiB!
    let eff = clamp_vram_budget(
        8 * 1024 * 1024 * 1024,
        Some(&lim),
        DEFAULT_DMEM_MARGIN_BYTES,
        DEFAULT_VRAM_CAP_BYTES,
    );
    assert_eq!(eff, 1536 * 1024 * 1024);

    // Unbounded `max` entry clamps to min(heap_budget, hard_cap).
    let lim_max = read_cgroup_dmem_from_dir(&dir, Some("drm/card1")).unwrap();
    assert_eq!(lim_max.max_bytes, None);
    let eff_max = clamp_vram_budget(
        8 * 1024 * 1024 * 1024,
        Some(&lim_max),
        DEFAULT_DMEM_MARGIN_BYTES,
        DEFAULT_VRAM_CAP_BYTES,
    );
    assert_eq!(eff_max, DEFAULT_VRAM_CAP_BYTES);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mig_allowed_and_cuda_mps_rejected_fail_closed() {
    assert_eq!(
        detect_multi_tenant_isolation_from_env([], None).unwrap(),
        GpuIsolationMode::Dedicated
    );

    let mig = detect_multi_tenant_isolation_from_env(
        [("CUDA_VISIBLE_DEVICES", "MIG-4f2b8a10-0001-0002-0003-abcdef012345")],
        None,
    )
    .unwrap();
    assert!(matches!(mig, GpuIsolationMode::NvidiaMig(_)));

    let err_env = detect_multi_tenant_isolation_from_env(
        [("CUDA_MPS_PIPE_DIRECTORY", "/tmp/nvidia-mps")],
        None,
    )
    .unwrap_err();
    assert!(matches!(err_env, LimitError::ForbiddenMpsActive { .. }));

    let err_proc = detect_multi_tenant_isolation_from_env(
        [],
        Some("101 root nvidia-cuda-mps-control -d\n"),
    )
    .unwrap_err();
    assert!(matches!(err_proc, LimitError::ForbiddenMpsActive { .. }));
}

#[test]
fn command_buffer_batch_slicer_enforces_250ms_ceiling() {
    // Reject >250 ms or 0 ms budgets fail-closed.
    assert!(matches!(
        slice_batches_for_deadline(1000, 100, 251, 1024),
        Err(LimitError::InvalidCommandBufferBudget { requested_ms: 251 })
    ));
    assert!(matches!(
        slice_batches_for_deadline(1000, 100, 0, 1024),
        Err(LimitError::InvalidCommandBufferBudget { requested_ms: 0 })
    ));

    // 10,000 items at 100 us/item = 1,000 ms total -> must split into >= 4 slices each <= 250 ms.
    let slices = slice_batches_for_deadline(10_000, 100, MAX_COMMAND_BUFFER_MS, 100_000).unwrap();
    assert_eq!(slices.len(), 4);
    let mut covered = 0usize;
    for s in &slices {
        assert_eq!(s.start, covered);
        assert!(s.estimated_ms <= MAX_COMMAND_BUFFER_MS);
        covered += s.len;
    }
    assert_eq!(covered, 10_000);
}

#[test]
fn software_vulkan_icd_and_cpu_or_virtual_adapters_rejected_fail_closed() {
    // 1. VK_DRIVER_FILES pointing to Lavapipe lvp_icd.json -> MUST reject fail-closed!
    for (var, val) in [
        ("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json"),
        ("VK_ICD_FILENAMES", "/etc/vulkan/icd.d/lavapipe_icd.json"),
        ("VK_DRIVER_FILES", "/opt/swiftshader/vk_swiftshader_icd.json"),
    ] {
        let err = validate_vulkan_icd_env([(var, val)]).unwrap_err();
        assert!(
            matches!(err, LimitError::SoftwareIcdRejected { .. }),
            "{var}={val} must be rejected: {err}"
        );
    }

    assert!(loader_disables_lavapipe(REQUIRED_VK_LOADER_DRIVERS_DISABLE));
    assert!(!loader_disables_lavapipe(""));

    // 2. VK_PHYSICAL_DEVICE_TYPE_CPU and VIRTUAL_GPU -> MUST reject fail-closed!
    for (ty, name) in [
        (PhysicalDeviceType::Cpu, "llvmpipe (LLVM 18.1.3, 256 bits)"),
        (PhysicalDeviceType::VirtualGpu, "VirtIO-GPU Venus"),
        (PhysicalDeviceType::Other, "Unknown Software Device"),
        (PhysicalDeviceType::DiscreteGpu, "Lavapipe Fake Discrete"),
    ] {
        let err = validate_vulkan_adapter(ty, name, None, true).unwrap_err();
        assert!(
            matches!(err, LimitError::SoftwareOrVirtualAdapterRejected { .. }),
            "{name} must be rejected: {err}"
        );
    }

    // 3. Hardware GPU missing VK_KHR_shader_atomic_int64 -> MUST reject fail-closed!
    let err_a64 = validate_vulkan_adapter(
        PhysicalDeviceType::DiscreteGpu,
        "NVIDIA RTX PRO 6000 Blackwell",
        Some("NVIDIA"),
        false,
    )
    .unwrap_err();
    assert!(matches!(err_a64, LimitError::MissingAtomicInt64Support { .. }));

    // 4. Hardware discrete GPU WITH shaderBufferInt64Atomics -> ACCEPTED.
    assert!(
        validate_vulkan_adapter(
            PhysicalDeviceType::DiscreteGpu,
            "NVIDIA RTX PRO 6000 Blackwell",
            Some("NVIDIA"),
            true,
        )
        .is_ok()
    );
}

#[cfg(feature = "vulkan")]
#[test]
fn vulkan_feature_selector_enforces_atomic64_and_rejects_lavapipe() {
    use hiram_gpu_exec::limits::DmemLimits;
    use hiram_gpu_exec::vulkan::{
        VulkanAdapterCandidate, VulkanError, plan_vulkan_command_buffers,
        select_qualified_vulkan_adapter,
    };

    let lvp = VulkanAdapterCandidate {
        vendor_id: 0x10005,
        device_id: 0,
        api_version: (1 << 22) | (3 << 12),
        device_type: PhysicalDeviceType::Cpu,
        device_name: "llvmpipe (LLVM 18.1, 256 bits)".to_owned(),
        driver_name: Some("llvmpipe".to_owned()),
        shader_buffer_int64_atomics: true,
        shader_float64: true,
        device_local_heap_bytes: 8 * 1024 * 1024 * 1024,
        compute_queue_family: Some(0),
    };
    let no_a64 = VulkanAdapterCandidate {
        vendor_id: 0x10DE,
        device_id: 0x2684,
        api_version: (1 << 22) | (3 << 12),
        device_type: PhysicalDeviceType::DiscreteGpu,
        device_name: "Legacy Discrete GPU".to_owned(),
        driver_name: Some("nvidia".to_owned()),
        shader_buffer_int64_atomics: false,
        shader_float64: true,
        device_local_heap_bytes: 8 * 1024 * 1024 * 1024,
        compute_queue_family: Some(0),
    };
    let good_gpu = VulkanAdapterCandidate {
        vendor_id: 0x10DE,
        device_id: 0x2BB1,
        api_version: (1 << 22) | (3 << 12),
        device_type: PhysicalDeviceType::DiscreteGpu,
        device_name: "NVIDIA RTX PRO 6000 Blackwell".to_owned(),
        driver_name: Some("NVIDIA".to_owned()),
        shader_buffer_int64_atomics: true,
        shader_float64: true,
        device_local_heap_bytes: 16 * 1024 * 1024 * 1024,
        compute_queue_family: Some(0),
    };

    // Only Lavapipe available -> rejected fail-closed.
    let err = select_qualified_vulkan_adapter(
        [("VK_LOADER_DRIVERS_DISABLE", REQUIRED_VK_LOADER_DRIVERS_DISABLE)],
        std::slice::from_ref(&lvp),
        None,
        DEFAULT_VRAM_CAP_BYTES,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VulkanError::PolicyRejected(LimitError::SoftwareOrVirtualAdapterRejected { .. })
    ));

    // Only GPU lacking atomic int64 -> rejected fail-closed.
    let err2 = select_qualified_vulkan_adapter(
        [("VK_LOADER_DRIVERS_DISABLE", REQUIRED_VK_LOADER_DRIVERS_DISABLE)],
        std::slice::from_ref(&no_a64),
        None,
        DEFAULT_VRAM_CAP_BYTES,
    )
    .unwrap_err();
    assert!(matches!(
        err2,
        VulkanError::PolicyRejected(LimitError::MissingAtomicInt64Support { .. })
    ));

    // VK_DRIVER_FILES=lvp_icd.json -> rejected even if good GPU is present.
    let err3 = select_qualified_vulkan_adapter(
        [
            ("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.json"),
            ("VK_LOADER_DRIVERS_DISABLE", REQUIRED_VK_LOADER_DRIVERS_DISABLE),
        ],
        std::slice::from_ref(&good_gpu),
        None,
        DEFAULT_VRAM_CAP_BYTES,
    )
    .unwrap_err();
    assert!(matches!(
        err3,
        VulkanError::PolicyRejected(LimitError::SoftwareIcdRejected { .. })
    ));

    // Mixed list picks qualified hardware GPU and clamps VRAM to dmem.max - margin.
    let dmem = DmemLimits {
        cgroup_dir: PathBuf::from("/sys/fs/cgroup/hiram"),
        device_key: "drm/card0 region=vram".to_owned(),
        max_bytes: Some(2 * 1024 * 1024 * 1024),
        current_bytes: 0,
    };
    let chosen = select_qualified_vulkan_adapter(
        [("VK_LOADER_DRIVERS_DISABLE", REQUIRED_VK_LOADER_DRIVERS_DISABLE)],
        &[lvp, no_a64, good_gpu],
        Some(&dmem),
        DEFAULT_VRAM_CAP_BYTES,
    )
    .unwrap();
    assert_eq!(chosen.adapter.device_name, "NVIDIA RTX PRO 6000 Blackwell");
    assert_eq!(
        chosen.effective_vram_budget_bytes,
        2 * 1024 * 1024 * 1024 - DEFAULT_DMEM_MARGIN_BYTES
    );

    let cbs = plan_vulkan_command_buffers(50_000, 10, 250, 100_000).unwrap();
    assert!(cbs.len() >= 2);
    assert!(cbs.iter().all(|s| s.estimated_ms <= 250));
}

#[test]
fn metal_probe_and_binary_archive_key_handle_live_or_sandbox_honestly() {
    let dir = unique_temp_dir("metal_cache");
    let sha = msl_bundle_sha256();
    let p1 = binary_archive_cache_path(&dir, 0x1000_0001, "Version 27.2.1", &sha);
    let p2 = binary_archive_cache_path(&dir, 0x1000_0002, "Version 27.2.1", &sha);
    let p3 = binary_archive_cache_path(&dir, 0x1000_0001, "Version 27.3.0", &sha);
    let p4 = binary_archive_cache_path(&dir, 0x1000_0001, "Version 27.2.1", "0000000000000000");
    assert_ne!(p1, p2, "cache key must pin registryID");
    assert_ne!(p1, p3, "cache key must pin osVersion");
    assert_ne!(p1, p4, "cache key must pin mslSourceSha256");

    let info = probe_device();
    if info.available && info.supports_atomic_ulong {
        // Live Metal GPU visible! Test cold build -> serialized archive -> warm load with
        // MTLPipelineOptionFailOnBinaryArchiveMiss (must hit!).
        let (_, path, cold_hit) = warmup_binary_archive(&dir, false).unwrap();
        assert!(!cold_hit, "first archive build must be cold");
        assert!(path.is_file(), "MTLBinaryArchive file must be persisted");
        let (_, _, warm_hit) = warmup_binary_archive(&dir, true).unwrap();
        assert!(warm_hit, "warm load must hit serialized MTLBinaryArchive");
    } else {
        // Sandboxed / headless host (MTLCopyAllDevices() == 0): MUST fail closed with
        // explicit device_unavailable — NEVER silent fake Pass!
        let err = warmup_binary_archive(&dir, false).unwrap_err();
        assert!(
            err.to_string().contains("device_unavailable"),
            "expected explicit device_unavailable, got {err}"
        );
        let exec = GpuExecutor::new(ExecutorConfig {
            default_mode: ExecutionMode::AutoGpu,
            cache_dir: Some(dir.clone()),
            ..Default::default()
        });
        let resp = exec.execute_screen_tasks(&ScreenTasksRequest {
            mode: ExecutionMode::MetalOnly,
            fault: FaultInjection::None,
            max_cb_ms: 250,
            ring_capacity: 64,
            vram_budget_bytes: 64 * 1024 * 1024,
            bounds: GpuMeshBounds::default(),
            tasks: vec![GpuTaskInput::default()],
        });
        assert_eq!(resp.status, STATUS_DEVICE_UNAVAILABLE);
        assert!(resp.certs.is_empty());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tridexel_64bit_packed_stock_cut_is_tear_free_and_order_invariant() {
    let params = GpuStockGridParams {
        origin_x: 0.0,
        origin_y: 0.0,
        origin_z: -20.0,
        pitch_mm: 0.5,
        max_z_mm: 0.0,
        nx: 64,
        ny: 64,
        tile_nx: 1,
        tile_ny: 1,
        active_tile_count: 1,
        seg_count: 3,
        init_z_10nm: encode_z_hi_10nm(0.0, -20.0),
    };
    let tiles = vec![GpuTileCoord { tile_x: 0, tile_y: 0 }];
    let segs_fwd = vec![
        GpuCutSegment {
            seg_id: 1,
            flags: 1,
            ax: 4.0,
            ay: 16.0,
            az: -4.0,
            bx: 28.0,
            by: 16.0,
            bz: -4.0,
            radius_mm: 4.0,
            flute_length_mm: 15.0,
            z_floor_mm: -20.0,
            chord_err_mm: 0.0,
        },
        GpuCutSegment {
            seg_id: 2,
            flags: 1,
            ax: 4.0,
            ay: 16.0,
            az: -6.0,
            bx: 28.0,
            by: 16.0,
            bz: -6.0,
            radius_mm: 4.0,
            flute_length_mm: 15.0,
            z_floor_mm: -20.0,
            chord_err_mm: 0.0,
        },
        GpuCutSegment {
            seg_id: 5,
            flags: 1,
            ax: 4.0,
            ay: 16.0,
            az: -6.0,
            bx: 28.0,
            by: 16.0,
            bz: -6.0,
            radius_mm: 4.0,
            flute_length_mm: 15.0,
            z_floor_mm: -20.0,
            chord_err_mm: 0.0,
        },
    ];
    let mut segs_rev = segs_fwd.clone();
    segs_rev.reverse();

    let (lo_fwd, hi_fwd, _) = cpu_stock_cut(&params, &tiles, &segs_fwd, 250, 64 << 20);
    let (lo_rev, hi_rev, _) = cpu_stock_cut(&params, &tiles, &segs_rev, 250, 64 << 20);
    assert_eq!(lo_fwd, lo_rev, "S_lo must be bit-identical under segment reversal");
    assert_eq!(hi_fwd, hi_rev, "S_hi must be bit-identical under segment reversal");

    // Center cell (gx=32 -> x=16.25, gy=32 -> y=16.25) is strictly inside the Z=-6.0 cut.
    // Earliest causal seg_id reaching Z=-6.0 is seg_id=2 (NOT 5!).
    let center = 32 * 64 + 32;
    let (z_hi_q, seg_hi) = unpack_stock_cell(hi_fwd[center]);
    let (z_lo_q, seg_lo) = unpack_stock_cell(lo_fwd[center]);
    assert!(z_lo_q <= z_hi_q, "dual-bound invariant S_lo <= S_hi");
    assert_eq!(z_hi_q, encode_z_hi_10nm(-6.0, -20.0));
    assert_eq!(seg_hi, 2, "must record earliest causal seg_id on tie");
    assert_eq!(seg_lo, 2);

    // If live Metal is visible, assert Metal GPU output is 100% BIT-IDENTICAL to CPU fixed-point!
    if probe_device().available {
        let dir = unique_temp_dir("metal_stock");
        let exec = GpuExecutor::new(ExecutorConfig {
            default_mode: ExecutionMode::MetalOnly,
            cache_dir: Some(dir.clone()),
            ..Default::default()
        });
        let resp = exec.execute_stock_cut(&StockCutRequest {
            mode: ExecutionMode::MetalOnly,
            fault: FaultInjection::None,
            max_cb_ms: 250,
            vram_budget_bytes: 64 << 20,
            params,
            active_tiles: tiles,
            segments: segs_fwd,
        });
        assert_eq!(resp.status, STATUS_OK, "{}", resp.error);
        assert_eq!(resp.packed_lo, lo_fwd);
        assert_eq!(resp.packed_hi, hi_fwd);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn fdm_bead_stadium_capsule_is_commutative_and_detects_bore_intrusion() {
    let nx = 64u32;
    let ny = 64u32;
    let pitch = 0.25f32; // 16 mm x 16 mm grid
    let params = GpuFdmParams {
        origin_x: 0.0,
        origin_y: 0.0,
        origin_z: 0.0,
        pitch_xy_mm: pitch,
        layer_height_mm: 0.2,
        intrusion_tol_mm: 0.01,
        nx,
        ny,
        bead_count: 2,
        sdf_nx: nx,
        sdf_ny: ny,
        sdf_nz: 2,
    };

    // Build CAD SDF with a forbidden circular bore centered at (8.0, 8.0) radius 2.0 mm on layer 1.
    let mut sdf = vec![10.0f32; (nx * ny * 2) as usize];
    for gy in 0..ny {
        let y = (gy as f32 + 0.5) * pitch;
        for gx in 0..nx {
            let x = (gx as f32 + 0.5) * pitch;
            let d_bore = ((x - 8.0).hypot(y - 8.0)) - 2.0; // negative inside bore!
            let idx_l1 = ((ny + gy) * nx + gx) as usize;
            sdf[idx_l1] = d_bore;
        }
    }

    let beads_fwd = vec![
        GpuFdmBead {
            seg_id: 10,
            layer_idx: 0,
            ax: 2.0,
            ay: 3.0,
            az: 0.2,
            bx: 14.0,
            by: 3.0,
            bz: 0.2,
            width_mm: 0.45,
            height_mm: 0.20,
            extrusion_mm3: 1.0,
            pad0: 0.0,
        },
        GpuFdmBead {
            seg_id: 50,
            layer_idx: 1,
            ax: 2.0,
            ay: 8.0,
            az: 0.4,
            bx: 14.0,
            by: 8.0,
            bz: 0.4,
            width_mm: 0.45,
            height_mm: 0.20,
            extrusion_mm3: 1.0,
            pad0: 0.0,
        },
    ];
    let mut beads_rev = beads_fwd.clone();
    beads_rev.reverse();

    let (r_fwd, _) = cpu_fdm_bead(&params, &beads_fwd, &sdf, 250, 64 << 20);
    let (r_rev, _) = cpu_fdm_bead(&params, &beads_rev, &sdf, 250, 64 << 20);
    assert_eq!(r_fwd.total_volume_0_1_pl, r_rev.total_volume_0_1_pl);
    assert_eq!(r_fwd.intrusion_voxels, r_rev.intrusion_voxels);
    assert_eq!(r_fwd.max_intrusion_10nm, r_rev.max_intrusion_10nm);
    assert_eq!(r_fwd.worst_intrusion_packed, r_rev.worst_intrusion_packed);
    assert!(r_fwd.total_volume_0_1_pl > 0);
    assert!(r_fwd.intrusion_voxels > 0, "must catch layer-1 bore intrusion");
    assert_eq!((r_fwd.worst_intrusion_packed & 0xFFFF_FFFF) as u32, 50);

    if probe_device().available {
        let dir = unique_temp_dir("metal_fdm");
        let exec = GpuExecutor::new(ExecutorConfig {
            default_mode: ExecutionMode::MetalOnly,
            cache_dir: Some(dir.clone()),
            ..Default::default()
        });
        let resp = exec.execute_fdm_bead(&FdmBeadRequest {
            mode: ExecutionMode::MetalOnly,
            fault: FaultInjection::None,
            max_cb_ms: 250,
            vram_budget_bytes: 64 << 20,
            params,
            beads: beads_fwd,
            sdf_grid: sdf,
        });
        assert_eq!(resp.status, STATUS_OK, "{}", resp.error);
        assert_eq!(resp.result.total_volume_0_1_pl, r_fwd.total_volume_0_1_pl);
        assert_eq!(resp.result.intrusion_voxels, r_fwd.intrusion_voxels);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn fault_injection_hooks_and_subprocess_ipc_work_deterministically() {
    let bin = env!("CARGO_BIN_EXE_hiram-gpu-exec");

    // 1. Subprocess `doctor` returns valid JSON capability payload.
    let doc = Command::new(bin).args(["doctor", "--cpu-only"]).output().unwrap();
    assert!(doc.status.success());
    let doc_str = String::from_utf8(doc.stdout).unwrap();
    assert!(doc_str.contains("\"kind\":\"gpu-exec.doctor.v1\""));
    assert!(doc_str.contains("\"mode\":\"cpu-only\""));

    // 2. Subprocess length-framed IPC round-trip with --cpu-only AND all 4 G9 faults + timeout.
    let bounds = GpuMeshBounds {
        min_x: 0.0,
        min_y: 0.0,
        min_z: -20.0,
        eps_chord_mm: 0.005,
        max_x: 100.0,
        max_y: 80.0,
        max_z: -2.0,
        max_gouge_mm: 0.05,
    };
    let tasks = vec![
        // Task 0: strictly above Z=-2 -> EXCLUDED
        GpuTaskInput {
            task_id: 0,
            min_x: 5.0,
            min_y: 5.0,
            min_z: 5.0,
            max_x: 15.0,
            max_y: 15.0,
            max_z: 35.0,
            ..Default::default()
        },
        // Task 1: intersects mesh -> CANDIDATE
        GpuTaskInput {
            task_id: 1,
            min_x: 10.0,
            min_y: 10.0,
            min_z: -5.0,
            max_x: 20.0,
            max_y: 20.0,
            max_z: 25.0,
            ..Default::default()
        },
    ];

    let run_ipc = |extra_args: &[&str], op: u8, payload: &[u8]| -> Vec<u8> {
        let mut child = Command::new(bin)
            .arg("exec")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            write_frame(&mut stdin, op, payload).unwrap();
        }
        let mut stdout = child.stdout.take().unwrap();
        let (rep_op, rep_payload) = read_frame(&mut stdout).unwrap().unwrap();
        assert_eq!(rep_op, op);
        assert!(child.wait().unwrap().success());
        rep_payload
    };

    // Clean --cpu-only screen
    let clean_req = ScreenTasksRequest {
        mode: ExecutionMode::CpuOnly,
        fault: FaultInjection::None,
        max_cb_ms: 250,
        ring_capacity: 16,
        vram_budget_bytes: 64 << 20,
        bounds,
        tasks: tasks.clone(),
    };
    let clean_bytes = run_ipc(&["--cpu-only"], OP_SCREEN_TASKS, &encode_screen_request(&clean_req));
    let clean_resp = decode_screen_response(&clean_bytes).unwrap();
    assert_eq!(clean_resp.status, STATUS_OK);
    assert_eq!(clean_resp.certs.len(), 2);
    assert_eq!(clean_resp.certs[0].tag, SLOT_EXCLUDED);
    assert_eq!(clean_resp.certs[1].tag, SLOT_CANDIDATE);

    // Fault 1: DropSlot(1) -> cert[1].tag == SLOT_UNSET
    let drop_bytes = run_ipc(
        &["--cpu-only", "--fault=drop-slot:1"],
        OP_SCREEN_TASKS,
        &encode_screen_request(&clean_req),
    );
    let drop_resp = decode_screen_response(&drop_bytes).unwrap();
    assert_eq!(drop_resp.certs[1].tag, SLOT_UNSET);

    // Fault 2: ForgeExclusionNormal(1) -> cert[1].tag == SLOT_EXCLUDED with forged normal
    let forge_bytes = run_ipc(
        &["--cpu-only", "--fault=forge-normal:1,0,0,1"],
        OP_SCREEN_TASKS,
        &encode_screen_request(&clean_req),
    );
    let forge_resp = decode_screen_response(&forge_bytes).unwrap();
    assert_eq!(forge_resp.certs[1].tag, SLOT_EXCLUDED);
    assert_eq!(forge_resp.certs[1].n_sep_z, 1.0);

    // Fault 3: OverflowCandidateRing(0) -> ring_overflow == true & CERT_FLAG_RING_OVERFLOW set
    let ovf_bytes = run_ipc(
        &["--cpu-only", "--fault=overflow-ring:0"],
        OP_SCREEN_TASKS,
        &encode_screen_request(&clean_req),
    );
    let ovf_resp = decode_screen_response(&ovf_bytes).unwrap();
    assert!(ovf_resp.telemetry.ring_overflow);
    assert_ne!(ovf_resp.certs[1].flags & CERT_FLAG_RING_OVERFLOW, 0);

    // Fault 4: ForgeStockCut via IPC
    let stock_req = StockCutRequest {
        mode: ExecutionMode::CpuOnly,
        fault: FaultInjection::ForgeStockCut {
            cell_index: 5,
            forged_z_hi_10nm: 0,
            forged_seg_id: 999,
        },
        max_cb_ms: 250,
        vram_budget_bytes: 64 << 20,
        params: GpuStockGridParams {
            origin_x: 0.0,
            origin_y: 0.0,
            origin_z: -20.0,
            pitch_mm: 1.0,
            max_z_mm: 0.0,
            nx: 64,
            ny: 64,
            tile_nx: 1,
            tile_ny: 1,
            active_tile_count: 1,
            seg_count: 0,
            init_z_10nm: encode_z_hi_10nm(0.0, -20.0),
        },
        active_tiles: vec![GpuTileCoord { tile_x: 0, tile_y: 0 }],
        segments: Vec::new(),
    };
    let stock_bytes = run_ipc(&["--cpu-only"], OP_STOCK_CUT, &encode_stock_request(&stock_req));
    let stock_resp = decode_stock_response(&stock_bytes).unwrap();
    assert_eq!(stock_resp.status, STATUS_OK);
    assert_eq!(stock_resp.packed_hi[5], pack_stock_cell(0, 999));

    // Fault 5: InfiniteLoopTimeout -> returns STATUS_TIMEOUT_OR_GPU_ERROR
    let mut timeout_req = clean_req.clone();
    timeout_req.fault = FaultInjection::InfiniteLoopTimeout { sleep_ms: 10 };
    let to_bytes = run_ipc(&["--cpu-only"], OP_SCREEN_TASKS, &encode_screen_request(&timeout_req));
    let to_resp = decode_screen_response(&to_bytes).unwrap();
    assert_eq!(to_resp.status, STATUS_TIMEOUT_OR_GPU_ERROR);

    // Subprocess software Vulkan ICD env injection -> STATUS_SOFTWARE_ADAPTER_REJECTED!
    let mut lvp_child = Command::new(bin)
        .arg("exec")
        .env("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/lvp_icd.json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = lvp_child.stdin.take().unwrap();
        let mut gpu_req = clean_req.clone();
        gpu_req.mode = ExecutionMode::AutoGpu;
        write_frame(&mut stdin, OP_SCREEN_TASKS, &encode_screen_request(&gpu_req)).unwrap();
    }
    let mut lvp_out = lvp_child.stdout.take().unwrap();
    let (_, lvp_payload) = read_frame(&mut lvp_out).unwrap().unwrap();
    assert!(lvp_child.wait().unwrap().success());
    let lvp_resp = decode_screen_response(&lvp_payload).unwrap();
    assert_eq!(lvp_resp.status, STATUS_SOFTWARE_ADAPTER_REJECTED);

    // Probe op & FDM op IPC sanity
    let probe_bytes = run_ipc(&["--cpu-only"], OP_PROBE_DEVICE, &[]);
    assert!(String::from_utf8(probe_bytes).unwrap().contains("gpu-exec.doctor.v1"));

    let fdm_req = FdmBeadRequest {
        mode: ExecutionMode::CpuOnly,
        fault: FaultInjection::None,
        max_cb_ms: 250,
        vram_budget_bytes: 64 << 20,
        params: GpuFdmParams {
            origin_x: 0.0,
            origin_y: 0.0,
            origin_z: 0.0,
            pitch_xy_mm: 0.25,
            layer_height_mm: 0.2,
            intrusion_tol_mm: 0.01,
            nx: 32,
            ny: 32,
            bead_count: 1,
            sdf_nx: 0,
            sdf_ny: 0,
            sdf_nz: 0,
        },
        beads: vec![GpuFdmBead {
            seg_id: 0,
            layer_idx: 0,
            ax: 1.0,
            ay: 4.0,
            az: 0.2,
            bx: 7.0,
            by: 4.0,
            bz: 0.2,
            width_mm: 0.5,
            height_mm: 0.2,
            extrusion_mm3: 0.5,
            pad0: 0.0,
        }],
        sdf_grid: Vec::new(),
    };
    let fdm_bytes = run_ipc(&["--cpu-only"], OP_FDM_BEAD, &encode_fdm_request(&fdm_req));
    let fdm_resp = decode_fdm_response(&fdm_bytes).unwrap();
    assert_eq!(fdm_resp.status, STATUS_OK);
    assert!(fdm_resp.result.total_volume_0_1_pl > 0);
    // Double-check cpu_screen_tasks direct call matches IPC output bit-for-bit.
    let (direct_certs, direct_ring, _) =
        cpu_screen_tasks(&bounds, &tasks, 250, 16, 64 << 20);
    assert_eq!(direct_certs, clean_resp.certs);
    assert_eq!(direct_ring, clean_resp.candidate_ring);
}

#[test]
fn printhead_envelope_presets_and_asymmetric_gantry_fusion_take_conservative_min() {
    let a1 = PrintheadEnvelope::bambu_a1_mini();
    let p1s = PrintheadEnvelope::bambu_p1s();
    let voron = PrintheadEnvelope::voron_24();
    let mk4 = PrintheadEnvelope::prusa_mk4();
    let cc2 = PrintheadEnvelope::elegoo_cc2();

    assert_eq!((a1.tip_radius_mm, a1.shroud_clearance_z_mm, a1.shroud_radius_mm), (0.5, 2.6, 22.0));
    assert_eq!((p1s.shroud_clearance_z_mm, p1s.shroud_radius_mm), (2.8, 25.0));
    assert_eq!((voron.tip_radius_mm, voron.cone_angle_deg, voron.shroud_clearance_z_mm), (0.6, 45.0, 3.5));
    assert_eq!(mk4, PrintheadEnvelope::default());
    assert_eq!(cc2.shroud_radius_mm, 24.0);

    // At nozzle tip, clearance is 0; inside cone it ramps linearly; in shroud plateau it clamps.
    assert_eq!(a1.clearance_z(0.25, 0.25), 0.0);
    let cone_1_5 = a1.clearance_z(1.5, 0.0);
    assert!((cone_1_5 - 42.0_f64.to_radians().tan()).abs() < 1e-9);
    assert_eq!(a1.clearance_z(10.0, 0.0), 2.6);
    assert_eq!(a1.clearance_z(30.0, 0.0), 18.0);

    // Fuse Bambu A1 mini with asymmetric GantryClearanceUm (front reach 30 mm > 22 mm shroud,
    // back reach 25 mm > 22 mm shroud, nozzle_cone_clearance_z = 10 mm < 18 mm gantry_z).
    let fused = a1.with_gantry(GantryClearanceUm::standard_desktop());
    // Inside shroud: conical 2.6 mm is tighter than gantry's 10.0 mm.
    assert_eq!(fused.clearance_z(10.0, 0.0), 2.6);
    // At dy = -27 mm (front overhang, r = 27 > 22 mm shroud, inside front = 30 mm):
    // gantry tightens clearance from 18.0 mm down to 10.0 mm!
    assert_eq!(fused.clearance_z(0.0, -27.0), 10.0);
    // At dy = +27 mm (back, outside back = 25 mm and outside X-bar ±20 mm): remains 18.0 mm.
    assert_eq!(fused.clearance_z(0.0, 27.0), 18.0);

    // X-gantry bar tighter than printhead gantry_clearance_z takes min inside Y-band only.
    let low_bar = GantryClearanceUm {
        gantry_bar_z_clearance_um: 14_000,
        ..GantryClearanceUm::standard_desktop()
    };
    let fused_bar = a1.with_gantry(low_bar);
    assert_eq!(fused_bar.clearance_z(100.0, 5.0), 14.0);
    assert_eq!(fused_bar.clearance_z(100.0, 30.0), 18.0);

    let from_g = PrintheadEnvelope::from_gantry(GantryClearanceUm::standard_desktop());
    assert_eq!(from_g.shroud_clearance_z_mm, 10.0);
    assert_eq!(from_g.shroud_radius_mm, 30.0);
    assert_eq!(from_g.gantry_clearance_z_mm, 35.0);
}

#[test]
fn fdm_nozzle_screen_detects_stepped_tower_and_arch_cavity_and_kmax4_overflow() {
    let cell = 0.45f32;
    let env = PrintheadEnvelope::bambu_a1_mini();
    let offsets = env.build_kernel_offsets(cell as f64, 0.25);
    assert!(!offsets.is_empty());

    // 1. Stepped tower (b05-style): 6 mm tower at X=[98..108], Y=[85..95], then nozzle at (93, 90, 0.2).
    let mut tower_beads = Vec::new();
    let mut step = 1u32;
    for l in 1..=30u32 {
        let z = l as f32 * 0.20;
        tower_beads.push(GpuFdmSlabBead {
            seg_id: l,
            step_id: step,
            ax: 98.0,
            ay: 85.0,
            az: z,
            bx: 98.0,
            by: 95.0,
            bz: z,
            width_mm: 0.42,
            height_mm: 0.20,
            pad0: 0.0,
            pad1: 0.0,
        });
        step += 1;
    }
    let samples = vec![
        // Safe sample far from tower (X=60 -> 38 mm away > 22 mm shroud)
        GpuNozzleSample {
            seg_id: 100,
            step_id: step + 10,
            cutoff_step: step + 5,
            flags: NOZZLE_SAMPLE_FLAG_EXTRUDE,
            x_mm: 60.0,
            y_mm: 90.0,
            z_mm: 0.20,
            tip_tol_z_mm: 0.30,
            max_prior_z_mm: 6.0,
        },
        // Colliding sample 5 mm from 6 mm tower (5 mm < 22 mm shroud; 6.0 > 0.2 + 2.6 + 0.25 = 3.05)
        GpuNozzleSample {
            seg_id: 200,
            step_id: step + 20,
            cutoff_step: step + 15,
            flags: NOZZLE_SAMPLE_FLAG_EXTRUDE,
            x_mm: 93.0,
            y_mm: 90.0,
            z_mm: 0.20,
            tip_tol_z_mm: 0.30,
            max_prior_z_mm: 6.0,
        },
    ];
    let params = GpuNozzleScreenParams {
        origin_x: 50.0,
        origin_y: 55.0,
        origin_z: 0.0,
        pitch_xy_mm: cell,
        nx: 160,
        ny: 160,
        bead_count: tower_beads.len() as u32,
        sample_count: samples.len() as u32,
        offset_count: offsets.len() as u32,
        candidate_capacity: 64,
        has_gantry_bar: 0,
        pad0: 0,
        gantry_bar_z_clearance_mm: 0.0,
        gantry_bar_dy_min: 0,
        gantry_bar_dy_max: 0,
        pad1: 0.0,
    };

    let (res, cands, _) =
        cpu_fdm_nozzle_screen(&params, &tower_beads, &samples, &offsets, 250, 64 << 20).unwrap();
    assert_eq!(res.slab_overflow_cells, 0);
    assert_eq!(res.flags & NOZZLE_RESULT_FLAG_SLAB_OVERFLOW, 0);
    assert_ne!(res.flags & NOZZLE_RESULT_FLAG_SHROUD_COLLISION, 0);
    assert_eq!(res.collision_samples, 1);
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].seg_id, 200);
    let (worst_10nm, worst_seg) = unpack_nozzle_collision(res.worst_collision_packed);
    assert_eq!(worst_seg, 200);
    let worst_mm = (worst_10nm as f64) * 1e-5;
    assert!(
        (worst_mm - 2.95).abs() < 0.05,
        "expected ~2.95 mm shroud intrusion, got {worst_mm:.4} mm"
    );

    // 2. Arch air cavity: floor [0.0, 0.2] + arch roof [1.2, 1.4]; travel tip at Z=1.05 (tip_tol=1.15)
    //    must PASS cleanly with zero collisions (proving multi-slab avoids heightfield false positives).
    let arch_beads = vec![
        GpuFdmSlabBead {
            seg_id: 1,
            step_id: 1,
            ax: 80.0,
            ay: 90.0,
            az: 0.20,
            bx: 100.0,
            by: 90.0,
            bz: 0.20,
            width_mm: 0.42,
            height_mm: 0.20,
            pad0: 0.0,
            pad1: 0.0,
        },
        GpuFdmSlabBead {
            seg_id: 2,
            step_id: 2,
            ax: 80.0,
            ay: 90.0,
            az: 1.40,
            bx: 100.0,
            by: 90.0,
            bz: 1.40,
            width_mm: 0.42,
            height_mm: 0.20,
            pad0: 0.0,
            pad1: 0.0,
        },
    ];
    let arch_samples = vec![GpuNozzleSample {
        seg_id: 10,
        step_id: 50,
        cutoff_step: 50,
        flags: NOZZLE_SAMPLE_FLAG_TRAVEL,
        x_mm: 90.0,
        y_mm: 90.0,
        z_mm: 1.05,
        tip_tol_z_mm: 1.15,
        max_prior_z_mm: 1.40,
    }];
    let arch_params = GpuNozzleScreenParams {
        bead_count: arch_beads.len() as u32,
        sample_count: arch_samples.len() as u32,
        ..params
    };
    let (arch_res, arch_cands, _) =
        cpu_fdm_nozzle_screen(&arch_params, &arch_beads, &arch_samples, &offsets, 250, 64 << 20)
            .unwrap();
    assert_eq!(arch_res.slab_overflow_cells, 0);
    assert_eq!(arch_res.collision_samples, 0);
    assert!(arch_cands.is_empty());

    // 3. K_MAX = 4 slab overflow: 5 disjoint Z intervals at the same XY segment MUST set overflow flag!
    let mut ovf_beads = Vec::new();
    for (idx, z) in [0.20f32, 0.80, 1.40, 2.00, 2.60].iter().enumerate() {
        ovf_beads.push(GpuFdmSlabBead {
            seg_id: idx as u32 + 1,
            step_id: idx as u32 + 1,
            ax: 88.0,
            ay: 90.0,
            az: *z,
            bx: 92.0,
            by: 90.0,
            bz: *z,
            width_mm: 0.42,
            height_mm: 0.20,
            pad0: 0.0,
            pad1: 0.0,
        });
    }
    let ovf_params = GpuNozzleScreenParams {
        bead_count: ovf_beads.len() as u32,
        sample_count: arch_samples.len() as u32,
        ..params
    };
    let (ovf_res, _, _) =
        cpu_fdm_nozzle_screen(&ovf_params, &ovf_beads, &arch_samples, &offsets, 250, 64 << 20)
            .unwrap();
    assert!(ovf_res.slab_overflow_cells > 0, "5 disjoint Z slabs must overflow K_MAX=4");
    assert_ne!(ovf_res.flags & NOZZLE_RESULT_FLAG_SLAB_OVERFLOW, 0);

    // 4. Full-width X-gantry bar collision far in X within Y-band.
    let bar_beads = vec![GpuFdmSlabBead {
        seg_id: 1,
        step_id: 1,
        ax: 55.0,
        ay: 90.0,
        az: 45.0,
        bx: 58.0,
        by: 90.0,
        bz: 45.0,
        width_mm: 0.42,
        height_mm: 0.20,
        pad0: 0.0,
        pad1: 0.0,
    }];
    let bar_samples = vec![GpuNozzleSample {
        seg_id: 77,
        step_id: 20,
        cutoff_step: 20,
        flags: NOZZLE_SAMPLE_FLAG_EXTRUDE,
        x_mm: 115.0, // 57 mm away in X -> clear of nozzle shroud, hit by full-width X-bar!
        y_mm: 90.0,
        z_mm: 0.20,
        tip_tol_z_mm: 0.30,
        max_prior_z_mm: 45.0,
    }];
    let bar_params = GpuNozzleScreenParams {
        bead_count: bar_beads.len() as u32,
        sample_count: bar_samples.len() as u32,
        has_gantry_bar: 1,
        gantry_bar_z_clearance_mm: 35.0,
        gantry_bar_dy_min: -45,
        gantry_bar_dy_max: 45,
        ..params
    };
    let (bar_res, bar_cands, _) =
        cpu_fdm_nozzle_screen(&bar_params, &bar_beads, &bar_samples, &offsets, 250, 64 << 20)
            .unwrap();
    assert_ne!(bar_res.flags & NOZZLE_RESULT_FLAG_GANTRY_COLLISION, 0);
    assert_eq!(bar_cands.len(), 1);
    assert_eq!(bar_cands[0].seg_id, 77);

    // 5. Subprocess IPC round-trip (OP_FDM_NOZZLE_SCREEN) + candidate overflow + VRAM cap.
    let bin = env!("CARGO_BIN_EXE_hiram-gpu-exec");
    let run_ipc = |extra_args: &[&str], req: &FdmNozzleScreenRequest| {
        let mut child = Command::new(bin)
            .arg("exec")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            write_frame(
                &mut stdin,
                OP_FDM_NOZZLE_SCREEN,
                &encode_nozzle_screen_request(req),
            )
            .unwrap();
        }
        let mut stdout = child.stdout.take().unwrap();
        let (rep_op, rep_payload) = read_frame(&mut stdout).unwrap().unwrap();
        assert_eq!(rep_op, OP_FDM_NOZZLE_SCREEN);
        assert!(child.wait().unwrap().success());
        decode_nozzle_screen_response(&rep_payload).unwrap()
    };

    let ipc_req = FdmNozzleScreenRequest {
        mode: ExecutionMode::CpuOnly,
        fault: FaultInjection::None,
        max_cb_ms: 250,
        vram_budget_bytes: 64 << 20,
        params,
        beads: tower_beads.clone(),
        samples: samples.clone(),
        offsets: offsets.clone(),
    };
    let ipc_resp = run_ipc(&["--cpu-only"], &ipc_req);
    assert_eq!(ipc_resp.status, STATUS_OK);
    assert_eq!(ipc_resp.result, res);
    assert_eq!(ipc_resp.candidates, cands);

    // Candidate ring overflow fault sets NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW.
    let mut ring_ovf_req = ipc_req.clone();
    ring_ovf_req.fault = FaultInjection::OverflowCandidateRing { max_entries: 0 };
    let ring_ovf_resp = run_ipc(&["--cpu-only"], &ring_ovf_req);
    assert_eq!(ring_ovf_resp.status, STATUS_OK);
    assert!(ring_ovf_resp.telemetry.ring_overflow);
    assert_ne!(ring_ovf_resp.result.flags & NOZZLE_RESULT_FLAG_CANDIDATE_OVERFLOW, 0);
    assert!(ring_ovf_resp.candidates.is_empty());

    // Tight VRAM budget fails closed with STATUS_VRAM_BUDGET_EXCEEDED.
    let mut tiny_vram_req = ipc_req.clone();
    tiny_vram_req.vram_budget_bytes = 1024;
    let tiny_vram_resp = run_ipc(&["--cpu-only"], &tiny_vram_req);
    assert_eq!(tiny_vram_resp.status, STATUS_VRAM_BUDGET_EXCEEDED);

    // Live Metal parity when visible (outside Seatbelt sandbox).
    if probe_device().available {
        let dir = unique_temp_dir("metal_nozzle");
        let exec = GpuExecutor::new(ExecutorConfig {
            default_mode: ExecutionMode::MetalOnly,
            cache_dir: Some(dir.clone()),
            ..Default::default()
        });
        let metal_resp = exec.execute_fdm_nozzle_screen(&FdmNozzleScreenRequest {
            mode: ExecutionMode::MetalOnly,
            ..ipc_req
        });
        assert_eq!(metal_resp.status, STATUS_OK, "{}", metal_resp.error);
        assert_eq!(metal_resp.result, res);
        assert_eq!(metal_resp.candidates, cands);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn fdm_bead_short_dense_segments_conserve_exact_volume_without_endcap_drift_or_u32_wrap() {
    let pitch = 0.20f32;

    // 1. 180 short contiguous 0.216 mm zig-zag micro-segments (`b02` pattern) with pad0=0.0:
    //    previously inflated 2.66x from unnormalized semicircular endcaps.
    let mut b02_beads = Vec::with_capacity(180);
    let mut x = 50.0f32;
    let mut y = 90.0f32;
    let ext_b02 = 0.018_183_93f32; // ~0.00756 mm filament * 2.4053 mm^2
    let mut expected_b02_ticks = 0u64;
    for i in 0..180u32 {
        let nx = x + 0.12f32;
        let ny = if i % 2 == 0 { 90.09f32 } else { 89.91f32 };
        b02_beads.push(GpuFdmBead {
            seg_id: i,
            layer_idx: 0,
            ax: x,
            ay: y,
            az: 0.2,
            bx: nx,
            by: ny,
            bz: 0.2,
            width_mm: 0.464,
            height_mm: 0.20,
            extrusion_mm3: ext_b02,
            pad0: 0.0,
        });
        expected_b02_ticks += (ext_b02 * 10_000_000.0f32).round_ties_even() as u64;
        x = nx;
        y = ny;
    }
    let b02_params = GpuFdmParams {
        origin_x: 48.0,
        origin_y: 88.0,
        origin_z: 0.0,
        pitch_xy_mm: pitch,
        layer_height_mm: 0.2,
        intrusion_tol_mm: 0.01,
        nx: 140,
        ny: 24,
        bead_count: b02_beads.len() as u32,
        sdf_nx: 0,
        sdf_ny: 0,
        sdf_nz: 0,
    };

    let mut b02_rev = b02_beads.clone();
    b02_rev.reverse();
    let (r_b02_fwd, _) = cpu_fdm_bead(&b02_params, &b02_beads, &[], 250, 64 << 20);
    let (r_b02_rev, _) = cpu_fdm_bead(&b02_params, &b02_rev, &[], 250, 64 << 20);
    assert_eq!(r_b02_fwd.total_volume_0_1_pl, expected_b02_ticks);
    assert_eq!(r_b02_fwd.total_volume_0_1_pl, r_b02_rev.total_volume_0_1_pl);
    assert_eq!(r_b02_fwd.deposited_voxels, r_b02_rev.deposited_voxels);

    // Subprocess `--cpu-only` IPC parity on short dense segments.
    let bin = env!("CARGO_BIN_EXE_hiram-gpu-exec");
    let run_fdm_ipc = |req: &FdmBeadRequest| {
        let mut child = Command::new(bin)
            .args(["exec", "--cpu-only"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            write_frame(&mut stdin, OP_FDM_BEAD, &encode_fdm_request(req)).unwrap();
        }
        let mut stdout = child.stdout.take().unwrap();
        let (rep_op, rep_payload) = read_frame(&mut stdout).unwrap().unwrap();
        assert_eq!(rep_op, OP_FDM_BEAD);
        assert!(child.wait().unwrap().success());
        decode_fdm_response(&rep_payload).unwrap()
    };
    let ipc_b02 = run_fdm_ipc(&FdmBeadRequest {
        mode: ExecutionMode::CpuOnly,
        fault: FaultInjection::None,
        max_cb_ms: 250,
        vram_budget_bytes: 64 << 20,
        params: b02_params,
        beads: b02_beads.clone(),
        sdf_grid: Vec::new(),
    });
    assert_eq!(ipc_b02.status, STATUS_OK);
    assert_eq!(ipc_b02.result, r_b02_fwd);

    // 2. Dense 50-layer x 999 x 0.5 mm zig-zag (`bench_50009` pattern, 49,950 beads):
    //    Exceeds u32::MAX (429.5 mm^3) per 64x64 tile (~546 mm^3/tile) and MUST NOT wrap u32!
    let mut dense_beads = Vec::with_capacity(49_950);
    let ext_50k = 0.041_996_2f32;
    let mut expected_50k_ticks = 0u64;
    let mut seg_id = 0u32;
    for layer in 0..50u32 {
        let z = (layer as f32 + 1.0) * 0.20;
        let mut cx = 40.0f32;
        let mut cy = 40.0f32;
        let mut dir = 1.0f32;
        for step in 0..999usize {
            let (nx, ny) = if step > 0 && step % 100 == 0 {
                dir = -dir;
                (cx, cy + 0.5f32)
            } else {
                (cx + 0.5f32 * dir, cy)
            };
            dense_beads.push(GpuFdmBead {
                seg_id,
                layer_idx: layer,
                ax: cx,
                ay: cy,
                az: z,
                bx: nx,
                by: ny,
                bz: z,
                width_mm: 0.464,
                height_mm: 0.20,
                extrusion_mm3: ext_50k,
                pad0: 0.0,
            });
            expected_50k_ticks += (ext_50k * 10_000_000.0f32).round_ties_even() as u64;
            seg_id += 1;
            cx = nx;
            cy = ny;
        }
    }
    let dense_params = GpuFdmParams {
        origin_x: 38.768,
        origin_y: 38.768,
        origin_z: 0.0,
        pitch_xy_mm: pitch,
        layer_height_mm: 0.2,
        intrusion_tol_mm: 0.01,
        nx: 264,
        ny: 36,
        bead_count: dense_beads.len() as u32,
        sdf_nx: 0,
        sdf_ny: 0,
        sdf_nz: 0,
    };
    let (r_dense, _) = cpu_fdm_bead(&dense_params, &dense_beads, &[], 250, 256 << 20);
    assert!(
        r_dense.total_volume_0_1_pl > u64::from(u32::MAX),
        "fixture must exceed single-tile u32::MAX to verify 64-bit tile accumulation"
    );
    assert_eq!(
        r_dense.total_volume_0_1_pl, expected_50k_ticks,
        "49,950 short beads must conserve exact 0.1 pL ticks without u32 wraparound"
    );

    // 3. Unrasterized / off-grid and zero-width beads MUST deposit 0 volume (even with bogus pad0),
    //    ensuring true volume-conservation loss is never masked.
    let miss_beads = vec![
        GpuFdmBead {
            seg_id: 1,
            layer_idx: 0,
            ax: 500.0,
            ay: 500.0,
            az: 0.2,
            bx: 505.0,
            by: 500.0,
            bz: 0.2,
            width_mm: 0.42,
            height_mm: 0.20,
            extrusion_mm3: 0.5,
            pad0: 1.0, // bogus pad0 on an off-grid bead MUST still deposit 0!
        },
        GpuFdmBead {
            seg_id: 2,
            layer_idx: 0,
            ax: 55.0,
            ay: 90.0,
            az: 0.2,
            bx: 60.0,
            by: 90.0,
            bz: 0.2,
            width_mm: 0.0,
            height_mm: 0.20,
            extrusion_mm3: 0.5,
            pad0: 1.0,
        },
    ];
    let miss_params = GpuFdmParams {
        bead_count: miss_beads.len() as u32,
        ..b02_params
    };
    let (r_miss, _) = cpu_fdm_bead(&miss_params, &miss_beads, &[], 250, 64 << 20);
    assert_eq!(r_miss.total_volume_0_1_pl, 0);
    assert_eq!(r_miss.deposited_voxels, 0);

    // 4. Live Metal 1:1 bit-exact parity (when Metal is visible outside sandbox).
    if probe_device().available {
        let dir = unique_temp_dir("metal_fdm_short_dense");
        let exec = GpuExecutor::new(ExecutorConfig {
            default_mode: ExecutionMode::MetalOnly,
            cache_dir: Some(dir.clone()),
            ..Default::default()
        });
        let m_b02 = exec.execute_fdm_bead(&FdmBeadRequest {
            mode: ExecutionMode::MetalOnly,
            fault: FaultInjection::None,
            max_cb_ms: 250,
            vram_budget_bytes: 64 << 20,
            params: b02_params,
            beads: b02_beads,
            sdf_grid: Vec::new(),
        });
        assert_eq!(m_b02.status, STATUS_OK, "{}", m_b02.error);
        assert_eq!(m_b02.result, r_b02_fwd);

        let m_miss = exec.execute_fdm_bead(&FdmBeadRequest {
            mode: ExecutionMode::MetalOnly,
            fault: FaultInjection::None,
            max_cb_ms: 250,
            vram_budget_bytes: 64 << 20,
            params: miss_params,
            beads: miss_beads,
            sdf_grid: Vec::new(),
        });
        assert_eq!(m_miss.status, STATUS_OK, "{}", m_miss.error);
        assert_eq!(m_miss.result.total_volume_0_1_pl, 0);
        assert_eq!(m_miss.result.deposited_voxels, 0);

        // Chunk 49,950 beads in 3 volume-safe slices (matching verify_gpu.rs <250 mm^3/tile)
        // and verify summed live Metal 0.1 pL total matches cpu_fdm_bead bit-for-bit!
        let mut metal_dense_vol = 0u64;
        for chunk in dense_beads.chunks(17_000) {
            let chunk_params = GpuFdmParams {
                bead_count: chunk.len() as u32,
                ..dense_params
            };
            let m_chunk = exec.execute_fdm_bead(&FdmBeadRequest {
                mode: ExecutionMode::MetalOnly,
                fault: FaultInjection::None,
                max_cb_ms: 250,
                vram_budget_bytes: 128 << 20,
                params: chunk_params,
                beads: chunk.to_vec(),
                sdf_grid: Vec::new(),
            });
            assert_eq!(m_chunk.status, STATUS_OK, "{}", m_chunk.error);
            metal_dense_vol += m_chunk.result.total_volume_0_1_pl;
        }
        assert_eq!(metal_dense_vol, r_dense.total_volume_0_1_pl);
        let _ = fs::remove_dir_all(&dir);
    }
}
