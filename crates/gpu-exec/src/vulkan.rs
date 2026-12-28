//! Opt-in Linux Vulkan compute backend (`#[cfg(feature = "vulkan")]`).
//!
//! Compiles with ZERO external Rust crates by using the stable Vulkan 1.2 C ABI via
//! dynamic `dlopen("libvulkan.so.1")` on Linux, while enforcing ALL `G9` fail-closed guards:
//! - Sets/validates `VK_LOADER_DRIVERS_DISABLE=*lvp*,*lavapipe*`
//! - Rejects `VK_DRIVER_FILES` / `VK_ICD_FILENAMES` pointing to Lavapipe/llvmpipe/SwiftShader
//! - Rejects `VK_PHYSICAL_DEVICE_TYPE_CPU`, `VIRTUAL_GPU`, and `OTHER` fail-closed
//! - Verifies `VK_KHR_shader_atomic_int64` (`VkPhysicalDeviceShaderAtomicInt64Features::shaderBufferInt64Atomics`)
//! - Clamps VRAM budget to `min(heapBudget, dmem.max - margin, 4 GiB)`
//! - Enforces `<=250 ms` command-buffer batch slicing via `limits::slice_batches_for_deadline`

use crate::limits::{
    BatchSlice, DEFAULT_DMEM_MARGIN_BYTES, DEFAULT_VRAM_CAP_BYTES, DmemLimits, LimitError,
    MAX_COMMAND_BUFFER_MS, PhysicalDeviceType, REQUIRED_VK_LOADER_DRIVERS_DISABLE,
    clamp_vram_budget, detect_multi_tenant_isolation, loader_disables_lavapipe,
    read_self_cgroup_dmem, slice_batches_for_deadline, validate_vulkan_adapter,
    validate_vulkan_icd_env,
};
use std::fmt;

/// Required Vulkan 1.2 device extension for tear-free 64-bit `((z_hi_10nm << 32) | seg_id)` atomics.
pub const VK_KHR_SHADER_ATOMIC_INT64_EXTENSION: &str = "VK_KHR_shader_atomic_int64";

/// Descriptor for a candidate Vulkan physical device evaluated by the fail-closed selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VulkanAdapterCandidate {
    pub vendor_id: u32,
    pub device_id: u32,
    pub api_version: u32,
    pub device_type: PhysicalDeviceType,
    pub device_name: String,
    pub driver_name: Option<String>,
    pub shader_buffer_int64_atomics: bool,
    pub shader_float64: bool,
    pub device_local_heap_bytes: u64,
    pub compute_queue_family: Option<u32>,
}

/// Qualified Vulkan compute device ready for `<=250 ms` sliced dispatches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualifiedVulkanDevice {
    pub adapter: VulkanAdapterCandidate,
    pub effective_vram_budget_bytes: u64,
    pub dmem_limits: Option<DmemLimits>,
    pub loader_disable_filter: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VulkanError {
    LoaderUnavailable(String),
    NoQualifiedDevice(String),
    PolicyRejected(LimitError),
    DispatchFailed(String),
}

impl fmt::Display for VulkanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoaderUnavailable(s) => write!(f, "device_unavailable: {s}"),
            Self::NoQualifiedDevice(s) => write!(f, "device_unavailable: {s}"),
            Self::PolicyRejected(e) => write!(f, "{e}"),
            Self::DispatchFailed(s) => write!(f, "vulkan_dispatch_failed: {s}"),
        }
    }
}

impl std::error::Error for VulkanError {}

impl From<LimitError> for VulkanError {
    fn from(value: LimitError) -> Self {
        Self::PolicyRejected(value)
    }
}

/// Select the best qualified hardware Vulkan compute adapter from `candidates` under
/// strict `G9` fail-closed rules:
/// 1. Validates ICD environment variables (rejects `lvp_icd.json` / `lavapipe` / `swiftshader`).
/// 2. Rejects every `VK_PHYSICAL_DEVICE_TYPE_CPU`, `VIRTUAL_GPU`, `OTHER`, or software adapter.
/// 3. Rejects devices lacking `VK_KHR_shader_atomic_int64` (`shaderBufferInt64Atomics == true`).
/// 4. Requires a compute queue family and non-zero effective VRAM budget after `dmem.max` clamping.
/// 5. Prefers `DiscreteGpu` over `IntegratedGpu` deterministically.
pub fn select_qualified_vulkan_adapter<'a, I>(
    env_pairs: I,
    candidates: &[VulkanAdapterCandidate],
    dmem: Option<&DmemLimits>,
    vram_hard_cap_bytes: u64,
) -> Result<QualifiedVulkanDevice, VulkanError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let env_vec: Vec<(&'a str, &'a str)> = env_pairs.into_iter().collect();
    validate_vulkan_icd_env(env_vec.iter().copied())?;

    let loader_disable = env_vec
        .iter()
        .find(|(k, _)| *k == "VK_LOADER_DRIVERS_DISABLE")
        .map(|(_, v)| (*v).to_owned())
        .unwrap_or_else(|| REQUIRED_VK_LOADER_DRIVERS_DISABLE.to_owned());
    if !loader_disables_lavapipe(&loader_disable) {
        return Err(VulkanError::PolicyRejected(LimitError::SoftwareIcdRejected {
            env_var: "VK_LOADER_DRIVERS_DISABLE".to_owned(),
            value: loader_disable,
        }));
    }

    let mut first_rejection: Option<LimitError> = None;
    let mut best: Option<QualifiedVulkanDevice> = None;

    for cand in candidates {
        if let Err(err) = validate_vulkan_adapter(
            cand.device_type,
            &cand.device_name,
            cand.driver_name.as_deref(),
            cand.shader_buffer_int64_atomics,
        ) {
            if first_rejection.is_none() {
                first_rejection = Some(err);
            }
            continue;
        }
        if cand.compute_queue_family.is_none() {
            continue;
        }
        let budget = clamp_vram_budget(
            cand.device_local_heap_bytes,
            dmem,
            DEFAULT_DMEM_MARGIN_BYTES,
            vram_hard_cap_bytes.min(DEFAULT_VRAM_CAP_BYTES),
        );
        if budget == 0 {
            if first_rejection.is_none() {
                first_rejection = Some(LimitError::VramBudgetExhausted {
                    requested_bytes: 1,
                    budget_bytes: 0,
                });
            }
            continue;
        }
        let qualified = QualifiedVulkanDevice {
            adapter: cand.clone(),
            effective_vram_budget_bytes: budget,
            dmem_limits: dmem.cloned(),
            loader_disable_filter: loader_disable.clone(),
        };
        let replace = match &best {
            None => true,
            Some(cur) => {
                (cand.device_type == PhysicalDeviceType::DiscreteGpu
                    && cur.adapter.device_type != PhysicalDeviceType::DiscreteGpu)
                    || (cand.device_type == cur.adapter.device_type
                        && budget > cur.effective_vram_budget_bytes)
            }
        };
        if replace {
            best = Some(qualified);
        }
    }

    if let Some(dev) = best {
        Ok(dev)
    } else if let Some(err) = first_rejection {
        Err(VulkanError::PolicyRejected(err))
    } else {
        Err(VulkanError::NoQualifiedDevice(
            "no hardware Vulkan compute device found".to_owned(),
        ))
    }
}

/// Plan `<=250 ms` Vulkan compute command-buffer slices for a workload.
pub fn plan_vulkan_command_buffers(
    total_items: usize,
    estimated_us_per_item: u64,
    max_cb_ms: u64,
    max_items_per_cb: usize,
) -> Result<Vec<BatchSlice>, VulkanError> {
    let clamped = max_cb_ms.min(MAX_COMMAND_BUFFER_MS);
    slice_batches_for_deadline(total_items, estimated_us_per_item, clamped, max_items_per_cb)
        .map_err(VulkanError::from)
}

/// Live host Vulkan probe: enforces MIG/MPS policy, ICD validation, Linux cgroup `dmem.max`
/// reading, and dynamic `libvulkan.so.1` discovery on Linux (returns fail-closed
/// `LoaderUnavailable` on macOS/non-Vulkan hosts).
pub fn probe_host_vulkan(vram_hard_cap_bytes: u64) -> Result<QualifiedVulkanDevice, VulkanError> {
    detect_multi_tenant_isolation()?;
    let vars: Vec<(String, String)> = std::env::vars().collect();
    let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    validate_vulkan_icd_env(pairs.iter().copied())?;

    let dmem = read_self_cgroup_dmem(None);
    #[cfg(target_os = "linux")]
    {
        let cands = linux_loader::enumerate_physical_devices()?;
        let mut effective_env: Vec<(&str, &str)> = pairs;
        if !effective_env
            .iter()
            .any(|(k, _)| *k == "VK_LOADER_DRIVERS_DISABLE")
        {
            effective_env.push((
                "VK_LOADER_DRIVERS_DISABLE",
                REQUIRED_VK_LOADER_DRIVERS_DISABLE,
            ));
        }
        select_qualified_vulkan_adapter(
            effective_env,
            &cands,
            dmem.as_ref(),
            vram_hard_cap_bytes,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dmem, vram_hard_cap_bytes);
        Err(VulkanError::LoaderUnavailable(
            "native Vulkan compute backend targets Linux (use Metal on macOS)".to_owned(),
        ))
    }
}

#[cfg(target_os = "linux")]
mod linux_loader {
    use super::*;
    use std::ffi::{CStr, c_char, c_int, c_void};

    const RTLD_NOW: c_int = 2;
    const VK_SUCCESS: i32 = 0;
    const VK_STRUCTURE_TYPE_APPLICATION_INFO: u32 = 0;
    const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: u32 = 1;
    const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2: u32 = 1000059000;
    const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_ATOMIC_INT64_FEATURES: u32 = 1000180000;
    const VK_API_VERSION_1_2: u32 = (1 << 22) | (2 << 12);
    const VK_QUEUE_COMPUTE_BIT: u32 = 0x2;
    const VK_MEMORY_HEAP_DEVICE_LOCAL_BIT: u32 = 0x1;

    type VkInstance = *mut c_void;
    type VkPhysicalDevice = *mut c_void;
    type PfnVkVoidFunction = *const c_void;

    #[repr(C)]
    struct VkApplicationInfo {
        s_type: u32,
        p_next: *const c_void,
        p_application_name: *const c_char,
        application_version: u32,
        p_engine_name: *const c_char,
        engine_version: u32,
        api_version: u32,
    }

    #[repr(C)]
    struct VkInstanceCreateInfo {
        s_type: u32,
        p_next: *const c_void,
        flags: u32,
        p_application_info: *const VkApplicationInfo,
        enabled_layer_count: u32,
        pp_enabled_layer_names: *const *const c_char,
        enabled_extension_count: u32,
        pp_enabled_extension_names: *const *const c_char,
    }

    #[repr(C)]
    struct VkPhysicalDeviceProperties {
        api_version: u32,
        driver_version: u32,
        vendor_id: u32,
        device_id: u32,
        device_type: u32,
        device_name: [c_char; 256],
        pipeline_cache_uuid: [u8; 16],
        _limits_and_sparse: [u8; 544],
    }

    #[repr(C)]
    struct VkPhysicalDeviceShaderAtomicInt64Features {
        s_type: u32,
        p_next: *mut c_void,
        shader_buffer_int64_atomics: u32,
        shader_shared_int64_atomics: u32,
    }

    #[repr(C)]
    struct VkPhysicalDeviceFeatures2 {
        s_type: u32,
        p_next: *mut c_void,
        features: [u32; 55],
    }

    #[repr(C)]
    struct VkQueueFamilyProperties {
        queue_flags: u32,
        queue_count: u32,
        timestamp_valid_bits: u32,
        min_image_transfer_granularity: [u32; 3],
    }

    #[repr(C)]
    struct VkMemoryType {
        property_flags: u32,
        heap_index: u32,
    }

    #[repr(C)]
    struct VkMemoryHeap {
        size: u64,
        flags: u32,
        _pad: u32,
    }

    #[repr(C)]
    struct VkPhysicalDeviceMemoryProperties {
        memory_type_count: u32,
        memory_types: [VkMemoryType; 32],
        memory_heap_count: u32,
        memory_heaps: [VkMemoryHeap; 16],
    }

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    pub fn enumerate_physical_devices() -> Result<Vec<VulkanAdapterCandidate>, VulkanError> {
        // SAFETY: dlopen/dlsym follow POSIX C ABI against system libvulkan.so.1.
        unsafe {
            let lib = dlopen(c"libvulkan.so.1".as_ptr(), RTLD_NOW);
            if lib.is_null() {
                return Err(VulkanError::LoaderUnavailable(
                    "libvulkan.so.1 not found".to_owned(),
                ));
            }
            struct LibGuard(*mut c_void);
            impl Drop for LibGuard {
                fn drop(&mut self) {
                    unsafe {
                        dlclose(self.0);
                    }
                }
            }
            let _guard = LibGuard(lib);

            let get_proc_ptr = dlsym(lib, c"vkGetInstanceProcAddr".as_ptr());
            if get_proc_ptr.is_null() {
                return Err(VulkanError::LoaderUnavailable(
                    "missing vkGetInstanceProcAddr".to_owned(),
                ));
            }
            let vk_get_instance_proc_addr: extern "C" fn(
                VkInstance,
                *const c_char,
            ) -> PfnVkVoidFunction = std::mem::transmute(get_proc_ptr);

            let create_inst_ptr =
                vk_get_instance_proc_addr(std::ptr::null_mut(), c"vkCreateInstance".as_ptr());
            if create_inst_ptr.is_null() {
                return Err(VulkanError::LoaderUnavailable(
                    "missing vkCreateInstance".to_owned(),
                ));
            }
            let vk_create_instance: extern "C" fn(
                *const VkInstanceCreateInfo,
                *const c_void,
                *mut VkInstance,
            ) -> i32 = std::mem::transmute(create_inst_ptr);

            let app_info = VkApplicationInfo {
                s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
                p_next: std::ptr::null(),
                p_application_name: c"hiram-gpu-exec".as_ptr(),
                application_version: 1,
                p_engine_name: c"hiram".as_ptr(),
                engine_version: 1,
                api_version: VK_API_VERSION_1_2,
            };
            let create_info = VkInstanceCreateInfo {
                s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                p_next: std::ptr::null(),
                flags: 0,
                p_application_info: &app_info,
                enabled_layer_count: 0,
                pp_enabled_layer_names: std::ptr::null(),
                enabled_extension_count: 0,
                pp_enabled_extension_names: std::ptr::null(),
            };
            let mut instance: VkInstance = std::ptr::null_mut();
            if vk_create_instance(&create_info, std::ptr::null(), &mut instance) != VK_SUCCESS
                || instance.is_null()
            {
                return Err(VulkanError::LoaderUnavailable(
                    "vkCreateInstance failed".to_owned(),
                ));
            }

            let destroy_inst_ptr =
                vk_get_instance_proc_addr(instance, c"vkDestroyInstance".as_ptr());
            struct InstGuard(
                VkInstance,
                Option<extern "C" fn(VkInstance, *const c_void)>,
            );
            impl Drop for InstGuard {
                fn drop(&mut self) {
                    if let Some(f) = self.1 {
                        f(self.0, std::ptr::null());
                    }
                }
            }
            let _inst_guard = InstGuard(
                instance,
                if destroy_inst_ptr.is_null() {
                    None
                } else {
                    Some(std::mem::transmute(destroy_inst_ptr))
                },
            );

            let enum_ptr =
                vk_get_instance_proc_addr(instance, c"vkEnumeratePhysicalDevices".as_ptr());
            let props_ptr =
                vk_get_instance_proc_addr(instance, c"vkGetPhysicalDeviceProperties".as_ptr());
            let feat2_ptr =
                vk_get_instance_proc_addr(instance, c"vkGetPhysicalDeviceFeatures2".as_ptr());
            let qfam_ptr = vk_get_instance_proc_addr(
                instance,
                c"vkGetPhysicalDeviceQueueFamilyProperties".as_ptr(),
            );
            let mem_ptr = vk_get_instance_proc_addr(
                instance,
                c"vkGetPhysicalDeviceMemoryProperties".as_ptr(),
            );
            if enum_ptr.is_null()
                || props_ptr.is_null()
                || feat2_ptr.is_null()
                || qfam_ptr.is_null()
                || mem_ptr.is_null()
            {
                return Err(VulkanError::LoaderUnavailable(
                    "missing required Vulkan 1.2 device query symbols".to_owned(),
                ));
            }

            let vk_enum: extern "C" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> i32 =
                std::mem::transmute(enum_ptr);
            let vk_props: extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceProperties) =
                std::mem::transmute(props_ptr);
            let vk_feat2: extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceFeatures2) =
                std::mem::transmute(feat2_ptr);
            let vk_qfam: extern "C" fn(
                VkPhysicalDevice,
                *mut u32,
                *mut VkQueueFamilyProperties,
            ) = std::mem::transmute(qfam_ptr);
            let vk_mem: extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceMemoryProperties) =
                std::mem::transmute(mem_ptr);

            let mut dev_count = 0u32;
            if vk_enum(instance, &mut dev_count, std::ptr::null_mut()) != VK_SUCCESS
                || dev_count == 0
            {
                return Ok(Vec::new());
            }
            let mut devs = vec![std::ptr::null_mut(); dev_count as usize];
            if vk_enum(instance, &mut dev_count, devs.as_mut_ptr()) != VK_SUCCESS {
                return Err(VulkanError::LoaderUnavailable(
                    "vkEnumeratePhysicalDevices failed".to_owned(),
                ));
            }

            let mut out = Vec::with_capacity(devs.len());
            for dev in devs {
                let mut props: VkPhysicalDeviceProperties = std::mem::zeroed();
                vk_props(dev, &mut props);
                let name = CStr::from_ptr(props.device_name.as_ptr())
                    .to_string_lossy()
                    .into_owned();

                let mut atomic64 = VkPhysicalDeviceShaderAtomicInt64Features {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_ATOMIC_INT64_FEATURES,
                    p_next: std::ptr::null_mut(),
                    shader_buffer_int64_atomics: 0,
                    shader_shared_int64_atomics: 0,
                };
                let mut feat2 = VkPhysicalDeviceFeatures2 {
                    s_type: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
                    p_next: (&mut atomic64 as *mut VkPhysicalDeviceShaderAtomicInt64Features).cast(),
                    features: [0u32; 55],
                };
                vk_feat2(dev, &mut feat2);

                let mut q_count = 0u32;
                vk_qfam(dev, &mut q_count, std::ptr::null_mut());
                let mut qfams: Vec<VkQueueFamilyProperties> =
                    (0..q_count).map(|_| std::mem::zeroed()).collect();
                if q_count > 0 {
                    vk_qfam(dev, &mut q_count, qfams.as_mut_ptr());
                }
                let compute_queue_family = qfams
                    .iter()
                    .position(|q| (q.queue_flags & VK_QUEUE_COMPUTE_BIT) != 0 && q.queue_count > 0)
                    .map(|i| i as u32);

                let mut mem: VkPhysicalDeviceMemoryProperties = std::mem::zeroed();
                vk_mem(dev, &mut mem);
                let mut device_local_heap_bytes = 0u64;
                let hc = (mem.memory_heap_count as usize).min(mem.memory_heaps.len());
                for heap in &mem.memory_heaps[..hc] {
                    if (heap.flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) != 0 {
                        device_local_heap_bytes = device_local_heap_bytes.max(heap.size);
                    }
                }

                // features[14] in VkPhysicalDeviceFeatures is `shaderFloat64`.
                let shader_float64 = feat2.features[14] != 0;

                out.push(VulkanAdapterCandidate {
                    vendor_id: props.vendor_id,
                    device_id: props.device_id,
                    api_version: props.api_version,
                    device_type: PhysicalDeviceType::from_vk_raw(props.device_type),
                    device_name: name,
                    driver_name: None,
                    shader_buffer_int64_atomics: atomic64.shader_buffer_int64_atomics != 0,
                    shader_float64,
                    device_local_heap_bytes,
                    compute_queue_family,
                });
            }
            Ok(out)
        }
    }
}
