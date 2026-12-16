#include "../common/gpu_driver_desc.hpp"

#include <dlfcn.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>

namespace {

// Exact AOSP hardware/hardware.h & hardware/hwvulkan.h ABI layout on aarch64 (sizeof(hw_module_t) == 248)
constexpr uint32_t kHardwareModuleTag = 0x48574D54;  // 'HWMT'
constexpr uint32_t kHardwareDeviceTag = 0x48574454;  // 'HWDT'
constexpr uint16_t kVulkanModuleAPIVersion = 0x0100;
constexpr uint32_t kVulkanDeviceAPIVersion01 = 0x0001;
constexpr uintptr_t kHwVulkanDispatchMagic = 0x01CDC0DEu;

struct HwModule;
struct HwDevice;

struct HwModuleMethods {
    int (*open)(const HwModule* module, const char* id, HwDevice** device);
};

struct HwModule {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char* id;
    const char* name;
    const char* author;
    HwModuleMethods* methods;
    void* dso;
    uint64_t reserved[32 - 7];
};

static_assert(sizeof(HwModule) == 248, "HwModule must match AOSP hw_module_t 248-byte ABI on arm64");

struct HwDevice {
    uint32_t tag;
    uint32_t version;
    HwModule* module;
    uint64_t reserved[12];
    int (*close)(HwDevice* device);
};

struct HwVulkanDevice {
    HwDevice common;
    PFN_vkEnumerateInstanceExtensionProperties EnumerateInstanceExtensionProperties;
    PFN_vkCreateInstance CreateInstance;
    PFN_vkGetInstanceProcAddr GetInstanceProcAddr;
};

struct WrappedHwVulkanDevice {
    HwVulkanDevice device;
    HwVulkanDevice* realDevice;
};

std::mutex gVulkanMutex;
void* gRealVulkanHandle = nullptr;
HwModule* gRealHMI = nullptr;
PFN_vkGetInstanceProcAddr gRealGetInstanceProcAddr = nullptr;
PFN_vkGetPhysicalDeviceProperties gRealGetProps = nullptr;
PFN_vkGetPhysicalDeviceProperties2 gRealGetProps2 = nullptr;

void applyVulkanSpoof(VkPhysicalDeviceProperties* props) {
    if (props == nullptr) {
        return;
    }
    const auto& cfg = qti_gpu::loadDriverDescriptor();
    if (!cfg.loaded) {
        return;
    }
    props->vendorID = cfg.desc.vulkanVendorID;
    props->deviceID = cfg.desc.vulkanDeviceID;
    props->driverVersion = cfg.desc.vulkanDriverVersion;
    props->deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
    std::memset(props->deviceName, 0, VK_MAX_PHYSICAL_DEVICE_NAME_SIZE);
    std::strncpy(props->deviceName, cfg.desc.vulkanDeviceName, VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1);
}

VKAPI_ATTR void VKAPI_CALL spoofedGetPhysicalDeviceProperties(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceProperties* pProperties
) {
    PFN_vkGetPhysicalDeviceProperties realFn = nullptr;
    {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        realFn = gRealGetProps;
    }
    if (realFn != nullptr) {
        realFn(physicalDevice, pProperties);
    }
    applyVulkanSpoof(pProperties);
}

void applyDriverPropertiesSpoof(
    VkDriverId& driverID,
    char driverName[VK_MAX_DRIVER_NAME_SIZE],
    char driverInfo[VK_MAX_DRIVER_INFO_SIZE],
    VkConformanceVersion& conformanceVersion,
    uint32_t vendorID,
    uint32_t driverVersion
) {
    std::memset(driverName, 0, VK_MAX_DRIVER_NAME_SIZE);
    std::memset(driverInfo, 0, VK_MAX_DRIVER_INFO_SIZE);
    conformanceVersion.major = 1;
    conformanceVersion.minor = 3;
    conformanceVersion.subminor = 6;
    conformanceVersion.patch = 0;
    const uint32_t drvMajor = (driverVersion >> 22) & 0x7Fu;
    const uint32_t drvMinor = (driverVersion >> 12) & 0x3FFu;
    const uint32_t drvPatch = driverVersion & 0xFFFu;
#ifdef MADDROID_MALI_HAL
    (void)vendorID;
    driverID = VK_DRIVER_ID_ARM_PROPRIETARY;
    std::strncpy(driverName, "ARM", VK_MAX_DRIVER_NAME_SIZE - 1);
    if (drvMajor > 0) {
        std::snprintf(driverInfo, VK_MAX_DRIVER_INFO_SIZE, "%u.%u.%u", drvMajor, drvMinor, drvPatch);
    } else {
        std::strncpy(driverInfo, "44.0.0", VK_MAX_DRIVER_INFO_SIZE - 1);
    }
#else
    if (vendorID == 0x5143u) {
        driverID = VK_DRIVER_ID_QUALCOMM_PROPRIETARY;
        std::strncpy(driverName, "Qualcomm Technologies Inc. Adreno Vulkan Driver", VK_MAX_DRIVER_NAME_SIZE - 1);
        std::strncpy(driverInfo, "0762.12", VK_MAX_DRIVER_INFO_SIZE - 1);
    } else {
        driverID = VK_DRIVER_ID_ARM_PROPRIETARY;
        std::strncpy(driverName, "ARM", VK_MAX_DRIVER_NAME_SIZE - 1);
        if (drvMajor > 0) {
            std::snprintf(driverInfo, VK_MAX_DRIVER_INFO_SIZE, "%u.%u.%u", drvMajor, drvMinor, drvPatch);
        } else {
            std::strncpy(driverInfo, "44.0.0", VK_MAX_DRIVER_INFO_SIZE - 1);
        }
    }
#endif
}

void applyVulkanSpoof2(VkPhysicalDeviceProperties2* pProperties) {
    if (pProperties == nullptr) {
        return;
    }
    applyVulkanSpoof(&pProperties->properties);
    const auto& cfg = qti_gpu::loadDriverDescriptor();
    if (!cfg.loaded) {
        return;
    }
    VkBaseOutStructure* node = reinterpret_cast<VkBaseOutStructure*>(pProperties->pNext);
    int depth = 0;
    while (node != nullptr && depth < 32) {
        if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES) {
            auto* dp = reinterpret_cast<VkPhysicalDeviceDriverProperties*>(node);
            applyDriverPropertiesSpoof(dp->driverID, dp->driverName, dp->driverInfo, dp->conformanceVersion, cfg.desc.vulkanVendorID, cfg.desc.vulkanDriverVersion);
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES) {
            auto* v12 = reinterpret_cast<VkPhysicalDeviceVulkan12Properties*>(node);
            applyDriverPropertiesSpoof(v12->driverID, v12->driverName, v12->driverInfo, v12->conformanceVersion, cfg.desc.vulkanVendorID, cfg.desc.vulkanDriverVersion);
        }
        node = node->pNext;
        ++depth;
    }
}

VKAPI_ATTR void VKAPI_CALL spoofedGetPhysicalDeviceProperties2(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceProperties2* pProperties
) {
    PFN_vkGetPhysicalDeviceProperties2 realFn = nullptr;
    {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        realFn = gRealGetProps2;
    }
    if (realFn != nullptr) {
        realFn(physicalDevice, pProperties);
    }
    applyVulkanSpoof2(pProperties);
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL wrappedGetInstanceProcAddr(
    VkInstance instance,
    const char* pName
) {
    PFN_vkGetInstanceProcAddr realGipa = nullptr;
    {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        realGipa = gRealGetInstanceProcAddr;
    }
    if (realGipa == nullptr || pName == nullptr) {
        return nullptr;
    }

    PFN_vkVoidFunction realSym = realGipa(instance, pName);
    if (realSym == nullptr) {
        return nullptr;
    }

    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        gRealGetProps = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(realSym);
        return reinterpret_cast<PFN_vkVoidFunction>(spoofedGetPhysicalDeviceProperties);
    }

    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        gRealGetProps2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(realSym);
        return reinterpret_cast<PFN_vkVoidFunction>(spoofedGetPhysicalDeviceProperties2);
    }

    return realSym;
}

int wrappedClose(HwDevice* dev) {
    if (dev == nullptr) {
        return 0;
    }
    auto* wrapper = reinterpret_cast<WrappedHwVulkanDevice*>(dev);
    int rc = 0;
    if (wrapper->realDevice != nullptr && wrapper->realDevice->common.close != nullptr) {
        rc = wrapper->realDevice->common.close(&wrapper->realDevice->common);
    }
    delete wrapper;
    return rc;
}

// Standalone Vulkan ICD used when running on standalone QEMU HVF (zero goldfish_pipe / kgsl-3d0 host transport).
// Exposes profile-driven OEM physical device & VK_KHR_driver_properties through Android's standard hwvulkan ABI.
struct StandaloneVkPhysicalDevice {
    uintptr_t dispatchMagic;
};

struct StandaloneVkInstance {
    uintptr_t dispatchMagic;
    StandaloneVkPhysicalDevice physicalDevice;
};

constexpr VkExtensionProperties kStandaloneInstanceExts[] = {
    {"VK_KHR_surface", 25},
    {"VK_KHR_android_surface", 6},
    {"VK_KHR_get_physical_device_properties2", 2},
    {"VK_KHR_external_memory_capabilities", 1},
    {"VK_KHR_external_semaphore_capabilities", 1},
    {"VK_KHR_external_fence_capabilities", 1},
};

constexpr VkExtensionProperties kStandaloneDeviceExts[] = {
    {"VK_KHR_16bit_storage", 1},
    {"VK_KHR_8bit_storage", 1},
#ifndef MADDROID_MALI_HAL
    {"VK_KHR_acceleration_structure", 13},
#endif
    {"VK_KHR_bind_memory2", 1},
    {"VK_KHR_buffer_device_address", 1},
    {"VK_KHR_copy_commands2", 1},
    {"VK_KHR_create_renderpass2", 1},
    {"VK_KHR_dedicated_allocation", 3},
#ifndef MADDROID_MALI_HAL
    {"VK_KHR_deferred_host_operations", 4},
#endif
    {"VK_KHR_depth_stencil_resolve", 1},
    {"VK_KHR_descriptor_update_template", 1},
    {"VK_KHR_device_group", 4},
    {"VK_KHR_draw_indirect_count", 1},
    {"VK_KHR_driver_properties", 1},
    {"VK_KHR_dynamic_rendering", 1},
    {"VK_KHR_dynamic_rendering_local_read", 1},
    {"VK_KHR_external_fence", 1},
    {"VK_KHR_external_fence_fd", 1},
    {"VK_KHR_external_memory", 1},
    {"VK_KHR_external_memory_fd", 1},
    {"VK_KHR_external_semaphore", 1},
    {"VK_KHR_external_semaphore_fd", 1},
    {"VK_KHR_format_feature_flags2", 2},
    {"VK_KHR_fragment_shading_rate", 2},
    {"VK_KHR_get_memory_requirements2", 1},
    {"VK_KHR_global_priority", 1},
    {"VK_KHR_image_format_list", 1},
    {"VK_KHR_imageless_framebuffer", 1},
    {"VK_KHR_incremental_present", 2},
    {"VK_KHR_index_type_uint8", 1},
    {"VK_KHR_line_rasterization", 1},
    {"VK_KHR_load_store_op_none", 1},
    {"VK_KHR_maintenance1", 2},
    {"VK_KHR_maintenance2", 1},
    {"VK_KHR_maintenance3", 1},
    {"VK_KHR_maintenance4", 2},
    {"VK_KHR_maintenance5", 1},
    {"VK_KHR_map_memory2", 1},
    {"VK_KHR_multiview", 1},
    {"VK_KHR_pipeline_library", 1},
    {"VK_KHR_push_descriptor", 2},
#ifndef MADDROID_MALI_HAL
    {"VK_KHR_ray_query", 1},
#endif
    {"VK_KHR_relaxed_block_layout", 1},
    {"VK_KHR_sampler_mirror_clamp_to_edge", 3},
    {"VK_KHR_sampler_ycbcr_conversion", 14},
    {"VK_KHR_separate_depth_stencil_layouts", 1},
    {"VK_KHR_shader_clock", 1},
    {"VK_KHR_shader_draw_parameters", 1},
    {"VK_KHR_shader_float16_int8", 1},
    {"VK_KHR_shader_float_controls", 4},
    {"VK_KHR_shader_float_controls2", 1},
    {"VK_KHR_shader_integer_dot_product", 1},
    {"VK_KHR_shader_non_semantic_info", 1},
    {"VK_KHR_shader_subgroup_extended_types", 1},
    {"VK_KHR_shader_subgroup_uniform_control_flow", 1},
    {"VK_KHR_shader_terminate_invocation", 1},
    {"VK_KHR_spirv_1_4", 1},
    {"VK_KHR_storage_buffer_storage_class", 1},
    {"VK_KHR_swapchain", 70},
    {"VK_KHR_swapchain_mutable_format", 1},
    {"VK_KHR_synchronization2", 1},
    {"VK_KHR_timeline_semaphore", 2},
    {"VK_KHR_uniform_buffer_standard_layout", 1},
    {"VK_KHR_variable_pointers", 1},
    {"VK_KHR_vertex_attribute_divisor", 1},
    {"VK_KHR_vulkan_memory_model", 3},
    {"VK_KHR_workgroup_memory_explicit_layout", 1},
    {"VK_KHR_zero_initialize_workgroup_memory", 1},
    {"VK_EXT_4444_formats", 1},
    {"VK_EXT_astc_decode_mode", 1},
    {"VK_EXT_border_color_swizzle", 1},
    {"VK_EXT_calibrated_timestamps", 2},
    {"VK_EXT_color_write_enable", 1},
    {"VK_EXT_custom_border_color", 12},
    {"VK_EXT_depth_clip_control", 1},
    {"VK_EXT_depth_clip_enable", 1},
    {"VK_EXT_descriptor_indexing", 2},
    {"VK_EXT_extended_dynamic_state", 1},
    {"VK_EXT_extended_dynamic_state2", 1},
    {"VK_EXT_extended_dynamic_state3", 2},
    {"VK_EXT_external_memory_dma_buf", 1},
    {"VK_EXT_fragment_density_map", 2},
    {"VK_EXT_global_priority", 2},
    {"VK_EXT_global_priority_query", 1},
    {"VK_EXT_host_query_reset", 1},
    {"VK_EXT_image_2d_view_of_3d", 1},
    {"VK_EXT_image_drm_format_modifier", 2},
    {"VK_EXT_image_robustness", 1},
    {"VK_EXT_index_type_uint8", 1},
    {"VK_EXT_inline_uniform_block", 1},
    {"VK_EXT_line_rasterization", 1},
    {"VK_EXT_load_store_op_none", 1},
    {"VK_EXT_multi_draw", 1},
    {"VK_EXT_non_seamless_cube_map", 1},
    {"VK_EXT_pipeline_creation_cache_control", 3},
    {"VK_EXT_pipeline_creation_feedback", 1},
    {"VK_EXT_primitive_topology_list_restart", 1},
    {"VK_EXT_primitives_generated_query", 1},
    {"VK_EXT_private_data", 1},
    {"VK_EXT_provoking_vertex", 1},
    {"VK_EXT_queue_family_foreign", 1},
    {"VK_EXT_rasterization_order_attachment_access", 1},
    {"VK_EXT_robustness2", 1},
    {"VK_EXT_sample_locations", 1},
    {"VK_EXT_sampler_filter_minmax", 2},
    {"VK_EXT_scalar_block_layout", 1},
    {"VK_EXT_separate_stencil_usage", 1},
    {"VK_EXT_shader_demote_to_helper_invocation", 1},
    {"VK_EXT_shader_stencil_export", 1},
    {"VK_EXT_shader_subgroup_ballot", 1},
    {"VK_EXT_shader_subgroup_vote", 1},
    {"VK_EXT_subgroup_size_control", 2},
    {"VK_EXT_texel_buffer_alignment", 1},
    {"VK_EXT_texture_compression_astc_hdr", 1},
    {"VK_EXT_transform_feedback", 1},
    {"VK_EXT_vertex_attribute_divisor", 3},
    {"VK_EXT_ycbcr_2plane_444_formats", 1},
    {"VK_GOOGLE_decorate_string", 1},
    {"VK_GOOGLE_display_timing", 1},
    {"VK_GOOGLE_hlsl_functionality1", 1},
#ifdef MADDROID_MALI_HAL
    {"VK_ARM_rasterization_order_attachment_access", 1},
    {"VK_ARM_render_pass_striped", 1},
    {"VK_ARM_scheduling_controls", 1},
    {"VK_ARM_shader_core_builtins", 2},
    {"VK_ARM_shader_core_properties", 1},
#else
    {"VK_QCOM_fragment_density_map_offset", 1},
    {"VK_QCOM_render_pass_shader_resolve", 4},
    {"VK_QCOM_render_pass_store_ops", 2},
    {"VK_QCOM_render_pass_transform", 3},
    {"VK_QCOM_rotated_copy_commands", 1},
#endif
    {"VK_ANDROID_external_memory_android_hardware_buffer", 4},
};

uint64_t queryDeviceLocalHeapBytes() {
    // Use sysconf(_SC_PHYS_PAGES) so gpuservice never touches /proc/meminfo (zero SELinux AVC denial)
    // and dynamically scales unified mobile GPU heap (~75% of system RAM) across 8/12/16 GB profiles.
    const long pages = sysconf(_SC_PHYS_PAGES);
    const long pageSize = sysconf(_SC_PAGESIZE);
    if (pages > 0 && pageSize > 0) {
        const uint64_t totalBytes = static_cast<uint64_t>(pages) * static_cast<uint64_t>(pageSize);
        const uint64_t gpuBytes = ((totalBytes * 3ULL) / 4ULL) & ~((64ULL << 20) - 1ULL);
        if (gpuBytes >= (2ULL << 30)) {
            return gpuBytes;
        }
    }
    return 6ULL * 1024ULL * 1024ULL * 1024ULL;
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneEnumerateInstanceExtensionProperties(
    const char* pLayerName,
    uint32_t* pPropertyCount,
    VkExtensionProperties* pProperties
) {
    if (pLayerName != nullptr && pLayerName[0] != '\0') {
        if (pPropertyCount != nullptr) *pPropertyCount = 0;
        return VK_SUCCESS;
    }
    if (pPropertyCount == nullptr) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    const uint32_t total = static_cast<uint32_t>(sizeof(kStandaloneInstanceExts) / sizeof(kStandaloneInstanceExts[0]));
    if (pProperties == nullptr) {
        *pPropertyCount = total;
        return VK_SUCCESS;
    }
    const uint32_t copyCount = std::min(*pPropertyCount, total);
    for (uint32_t i = 0; i < copyCount; ++i) {
        pProperties[i] = kStandaloneInstanceExts[i];
    }
    *pPropertyCount = copyCount;
    return (copyCount < total) ? VK_INCOMPLETE : VK_SUCCESS;
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneCreateInstance(
    const VkInstanceCreateInfo* /*pCreateInfo*/,
    const VkAllocationCallbacks* /*pAllocator*/,
    VkInstance* pInstance
) {
    if (pInstance == nullptr) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    auto* inst = new StandaloneVkInstance();
    inst->dispatchMagic = kHwVulkanDispatchMagic;
    inst->physicalDevice.dispatchMagic = kHwVulkanDispatchMagic;
    *pInstance = reinterpret_cast<VkInstance>(inst);
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL standaloneDestroyInstance(
    VkInstance instance,
    const VkAllocationCallbacks* /*pAllocator*/
) {
    if (instance != VK_NULL_HANDLE) {
        delete reinterpret_cast<StandaloneVkInstance*>(instance);
    }
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneEnumeratePhysicalDevices(
    VkInstance instance,
    uint32_t* pPhysicalDeviceCount,
    VkPhysicalDevice* pPhysicalDevices
) {
    if (instance == VK_NULL_HANDLE || pPhysicalDeviceCount == nullptr) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (pPhysicalDevices == nullptr) {
        *pPhysicalDeviceCount = 1;
        return VK_SUCCESS;
    }
    if (*pPhysicalDeviceCount == 0) {
        return VK_INCOMPLETE;
    }
    auto* inst = reinterpret_cast<StandaloneVkInstance*>(instance);
    pPhysicalDevices[0] = reinterpret_cast<VkPhysicalDevice>(&inst->physicalDevice);
    *pPhysicalDeviceCount = 1;
    return VK_SUCCESS;
}

uint64_t splitMix64(uint64_t& state) {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void fillDeterministicUUID(uint8_t out[VK_UUID_SIZE], uint64_t seed) {
    uint64_t s = seed;
    uint64_t lo = splitMix64(s);
    uint64_t hi = splitMix64(s);
    for (uint32_t i = 0; i < 8; ++i) {
        out[i] = static_cast<uint8_t>((lo >> (i * 8)) & 0xFFu);
        out[i + 8] = static_cast<uint8_t>((hi >> (i * 8)) & 0xFFu);
    }
}

uint32_t preferredSubgroupSize(uint32_t vendorID) {
    // ARM Mali Valhall uses 16-wide warps; Qualcomm Adreno 7xx uses 64-wide fibers
    return (vendorID == 0x5143u) ? 64u : 16u;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceProperties(
    VkPhysicalDevice /*physicalDevice*/,
    VkPhysicalDeviceProperties* pProperties
) {
    if (pProperties == nullptr) {
        return;
    }
    std::memset(pProperties, 0, sizeof(*pProperties));
    pProperties->apiVersion = VK_MAKE_API_VERSION(0, 1, 3, 275);
    pProperties->deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;

    auto& L = pProperties->limits;
    L.maxImageDimension1D = 16384;
    L.maxImageDimension2D = 16384;
    L.maxImageDimension3D = 2048;
    L.maxImageDimensionCube = 16384;
    L.maxImageArrayLayers = 2048;
    L.maxTexelBufferElements = 134217728;
    L.maxUniformBufferRange = 65536;
    L.maxStorageBufferRange = 0x7FFFFFFFu;
    L.maxPushConstantsSize = 256;
    L.maxMemoryAllocationCount = 4096;
    L.maxSamplerAllocationCount = 4000;
    L.bufferImageGranularity = 64;
    L.sparseAddressSpaceSize = 0;
    L.maxBoundDescriptorSets = 4;
    L.maxPerStageDescriptorSamplers = 64;
    L.maxPerStageDescriptorUniformBuffers = 128;
    L.maxPerStageDescriptorStorageBuffers = 128;
    L.maxPerStageDescriptorSampledImages = 128;
    L.maxPerStageDescriptorStorageImages = 64;
    L.maxPerStageDescriptorInputAttachments = 8;
    L.maxPerStageResources = 256;
    L.maxDescriptorSetSamplers = 256;
    L.maxDescriptorSetUniformBuffers = 512;
    L.maxDescriptorSetUniformBuffersDynamic = 16;
    L.maxDescriptorSetStorageBuffers = 512;
    L.maxDescriptorSetStorageBuffersDynamic = 16;
    L.maxDescriptorSetSampledImages = 512;
    L.maxDescriptorSetStorageImages = 256;
    L.maxDescriptorSetInputAttachments = 8;
    L.maxVertexInputAttributes = 16;
    L.maxVertexInputBindings = 16;
    L.maxVertexInputAttributeOffset = 2047;
    L.maxVertexInputBindingStride = 2048;
    L.maxVertexOutputComponents = 64;
    L.maxTessellationGenerationLevel = 64;
    L.maxTessellationPatchSize = 32;
    L.maxTessellationControlPerVertexInputComponents = 64;
    L.maxTessellationControlPerVertexOutputComponents = 64;
    L.maxTessellationControlPerPatchOutputComponents = 120;
    L.maxTessellationControlTotalOutputComponents = 2048;
    L.maxTessellationEvaluationInputComponents = 64;
    L.maxTessellationEvaluationOutputComponents = 64;
    L.maxGeometryShaderInvocations = 32;
    L.maxGeometryInputComponents = 64;
    L.maxGeometryOutputComponents = 64;
    L.maxGeometryOutputVertices = 256;
    L.maxGeometryTotalOutputComponents = 1024;
    L.maxFragmentInputComponents = 64;
    L.maxFragmentOutputAttachments = 8;
    L.maxFragmentDualSrcAttachments = 1;
    L.maxFragmentCombinedOutputResources = 16;
    L.maxComputeSharedMemorySize = 32768;
    L.maxComputeWorkGroupCount[0] = 65535;
    L.maxComputeWorkGroupCount[1] = 65535;
    L.maxComputeWorkGroupCount[2] = 65535;
    L.maxComputeWorkGroupInvocations = 1024;
    L.maxComputeWorkGroupSize[0] = 1024;
    L.maxComputeWorkGroupSize[1] = 1024;
    L.maxComputeWorkGroupSize[2] = 64;
    L.subPixelPrecisionBits = 8;
    L.subTexelPrecisionBits = 8;
    L.mipmapPrecisionBits = 8;
    L.maxDrawIndexedIndexValue = 0xFFFFFFFFu;
    L.maxDrawIndirectCount = 0xFFFFFFFFu;
    L.maxSamplerLodBias = 16.0f;
    L.maxSamplerAnisotropy = 16.0f;
    L.maxViewports = 16;
    L.maxViewportDimensions[0] = 16384;
    L.maxViewportDimensions[1] = 16384;
    L.viewportBoundsRange[0] = -32768.0f;
    L.viewportBoundsRange[1] = 32768.0f;
    L.viewportSubPixelBits = 8;
    L.minMemoryMapAlignment = 64;
    L.minTexelBufferOffsetAlignment = 16;
    L.minUniformBufferOffsetAlignment = 256;
    L.minStorageBufferOffsetAlignment = 16;
    L.minTexelOffset = -8;
    L.maxTexelOffset = 7;
    L.minTexelGatherOffset = -8;
    L.maxTexelGatherOffset = 7;
    L.minInterpolationOffset = -0.5f;
    L.maxInterpolationOffset = 0.5f;
    L.subPixelInterpolationOffsetBits = 4;
    L.maxFramebufferWidth = 16384;
    L.maxFramebufferHeight = 16384;
    L.maxFramebufferLayers = 2048;
    L.framebufferColorSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.framebufferDepthSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.framebufferStencilSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.framebufferNoAttachmentsSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.maxColorAttachments = 8;
    L.sampledImageColorSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.sampledImageIntegerSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.sampledImageDepthSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.sampledImageStencilSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    L.storageImageSampleCounts = VK_SAMPLE_COUNT_1_BIT;
    L.maxSampleMaskWords = 1;
    L.timestampComputeAndGraphics = VK_TRUE;
    L.timestampPeriod = 41.666668f;
    L.maxClipDistances = 8;
    L.maxCullDistances = 8;
    L.maxCombinedClipAndCullDistances = 8;
    L.discreteQueuePriorities = 2;
    L.pointSizeRange[0] = 1.0f;
    L.pointSizeRange[1] = 1024.0f;
    L.lineWidthRange[0] = 1.0f;
    L.lineWidthRange[1] = 64.0f;
    L.pointSizeGranularity = 0.125f;
    L.lineWidthGranularity = 0.125f;
    L.strictLines = VK_FALSE;
    L.standardSampleLocations = VK_TRUE;
    L.optimalBufferCopyOffsetAlignment = 16;
    L.optimalBufferCopyRowPitchAlignment = 16;
    L.nonCoherentAtomSize = 64;

    applyVulkanSpoof(pProperties);
    // Align GPU counter timestampPeriod with OEM clock domain (24.576 MHz ARM Mali Tensor/Valhall vs 19.2 MHz Qualcomm Adreno)
    pProperties->limits.timestampPeriod = (pProperties->vendorID == 0x5143u) ? 52.083332f : 40.690105f;
    const uint64_t uuidSeed =
        (static_cast<uint64_t>(pProperties->vendorID) << 32) ^
        static_cast<uint64_t>(pProperties->deviceID) ^
        (static_cast<uint64_t>(pProperties->driverVersion) * 0x9E3779B97F4A7C15ULL);
    fillDeterministicUUID(pProperties->pipelineCacheUUID, uuidSeed);
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceProperties2(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceProperties2* pProperties
) {
    if (pProperties == nullptr) {
        return;
    }
    standaloneGetPhysicalDeviceProperties(physicalDevice, &pProperties->properties);
    applyVulkanSpoof2(pProperties);

    const uint32_t vendorID = pProperties->properties.vendorID;
    const uint32_t deviceID = pProperties->properties.deviceID;
    const uint32_t driverVer = pProperties->properties.driverVersion;
    const uint32_t sgSize = preferredSubgroupSize(vendorID);
    const VkSubgroupFeatureFlags sgOps =
        VK_SUBGROUP_FEATURE_BASIC_BIT |
        VK_SUBGROUP_FEATURE_VOTE_BIT |
        VK_SUBGROUP_FEATURE_ARITHMETIC_BIT |
        VK_SUBGROUP_FEATURE_BALLOT_BIT |
        VK_SUBGROUP_FEATURE_SHUFFLE_BIT |
        VK_SUBGROUP_FEATURE_SHUFFLE_RELATIVE_BIT |
        VK_SUBGROUP_FEATURE_CLUSTERED_BIT |
        VK_SUBGROUP_FEATURE_QUAD_BIT;
    const VkShaderStageFlags sgStages =
        VK_SHADER_STAGE_VERTEX_BIT |
        VK_SHADER_STAGE_FRAGMENT_BIT |
        VK_SHADER_STAGE_COMPUTE_BIT;
    const uint64_t maxAllocSize = 2ULL * 1024ULL * 1024ULL * 1024ULL;

    VkBaseOutStructure* node = reinterpret_cast<VkBaseOutStructure*>(pProperties->pNext);
    int depth = 0;
    while (node != nullptr && depth < 48) {
        switch (node->sType) {
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES: {
                auto* idp = reinterpret_cast<VkPhysicalDeviceIDProperties*>(node);
                fillDeterministicUUID(idp->deviceUUID, (static_cast<uint64_t>(vendorID) << 32) ^ deviceID ^ 0xA55A1234ULL);
                fillDeterministicUUID(idp->driverUUID, (static_cast<uint64_t>(driverVer) << 16) ^ vendorID ^ 0x5AA59876ULL);
                idp->deviceLUIDValid = VK_FALSE;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES: {
                auto* sp = reinterpret_cast<VkPhysicalDeviceSubgroupProperties*>(node);
                sp->subgroupSize = sgSize;
                sp->supportedStages = sgStages;
                sp->supportedOperations = sgOps;
                sp->quadOperationsInAllStages = VK_TRUE;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES: {
                auto* m3 = reinterpret_cast<VkPhysicalDeviceMaintenance3Properties*>(node);
                m3->maxPerSetDescriptors = 1024;
                m3->maxMemoryAllocationSize = maxAllocSize;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTIVIEW_PROPERTIES: {
                auto* mv = reinterpret_cast<VkPhysicalDeviceMultiviewProperties*>(node);
                mv->maxMultiviewViewCount = 6;
                mv->maxMultiviewInstanceIndex = 0x7FFFFFFFu;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES: {
                auto* ssc = reinterpret_cast<VkPhysicalDeviceSubgroupSizeControlProperties*>(node);
                ssc->minSubgroupSize = sgSize;
                ssc->maxSubgroupSize = sgSize;
                ssc->maxComputeWorkgroupSubgroups = 64;
                ssc->requiredSubgroupSizeStages = VK_SHADER_STAGE_COMPUTE_BIT;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FLOAT_CONTROLS_PROPERTIES: {
                auto* fc = reinterpret_cast<VkPhysicalDeviceFloatControlsProperties*>(node);
                fc->denormBehaviorIndependence = VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL;
                fc->roundingModeIndependence = VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL;
                fc->shaderSignedZeroInfNanPreserveFloat16 = VK_TRUE;
                fc->shaderSignedZeroInfNanPreserveFloat32 = VK_TRUE;
                fc->shaderRoundingModeRTEFloat16 = VK_TRUE;
                fc->shaderRoundingModeRTEFloat32 = VK_TRUE;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES: {
                auto* p11 = reinterpret_cast<VkPhysicalDeviceVulkan11Properties*>(node);
                fillDeterministicUUID(p11->deviceUUID, (static_cast<uint64_t>(vendorID) << 32) ^ deviceID ^ 0xA55A1234ULL);
                fillDeterministicUUID(p11->driverUUID, (static_cast<uint64_t>(driverVer) << 16) ^ vendorID ^ 0x5AA59876ULL);
                p11->deviceLUIDValid = VK_FALSE;
                p11->subgroupSize = sgSize;
                p11->subgroupSupportedStages = sgStages;
                p11->subgroupSupportedOperations = sgOps;
                p11->subgroupQuadOperationsInAllStages = VK_TRUE;
                p11->pointClippingBehavior = VK_POINT_CLIPPING_BEHAVIOR_ALL_CLIP_PLANES;
                p11->maxMultiviewViewCount = 6;
                p11->maxMultiviewInstanceIndex = 0x7FFFFFFFu;
                p11->protectedNoFault = VK_FALSE;
                p11->maxPerSetDescriptors = 1024;
                p11->maxMemoryAllocationSize = maxAllocSize;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES: {
                auto* p12 = reinterpret_cast<VkPhysicalDeviceVulkan12Properties*>(node);
                p12->denormBehaviorIndependence = VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL;
                p12->roundingModeIndependence = VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL;
                p12->shaderSignedZeroInfNanPreserveFloat16 = VK_TRUE;
                p12->shaderSignedZeroInfNanPreserveFloat32 = VK_TRUE;
                p12->shaderRoundingModeRTEFloat16 = VK_TRUE;
                p12->shaderRoundingModeRTEFloat32 = VK_TRUE;
                p12->maxUpdateAfterBindDescriptorsInAllPools = 500000;
                p12->shaderSampledImageArrayNonUniformIndexingNative = VK_TRUE;
                p12->shaderStorageBufferArrayNonUniformIndexingNative = VK_TRUE;
                p12->maxPerStageDescriptorUpdateAfterBindSamplers = 500000;
                p12->maxPerStageDescriptorUpdateAfterBindUniformBuffers = 500000;
                p12->maxPerStageDescriptorUpdateAfterBindStorageBuffers = 500000;
                p12->maxPerStageDescriptorUpdateAfterBindSampledImages = 500000;
                p12->maxPerStageDescriptorUpdateAfterBindStorageImages = 500000;
                p12->maxPerStageDescriptorUpdateAfterBindInputAttachments = 8;
                p12->maxPerStageUpdateAfterBindResources = 500000;
                p12->maxDescriptorSetUpdateAfterBindSamplers = 500000;
                p12->maxDescriptorSetUpdateAfterBindUniformBuffers = 500000;
                p12->maxDescriptorSetUpdateAfterBindUniformBuffersDynamic = 16;
                p12->maxDescriptorSetUpdateAfterBindStorageBuffers = 500000;
                p12->maxDescriptorSetUpdateAfterBindStorageBuffersDynamic = 16;
                p12->maxDescriptorSetUpdateAfterBindSampledImages = 500000;
                p12->maxDescriptorSetUpdateAfterBindStorageImages = 500000;
                p12->maxDescriptorSetUpdateAfterBindInputAttachments = 8;
                p12->supportedDepthResolveModes = VK_RESOLVE_MODE_SAMPLE_ZERO_BIT | VK_RESOLVE_MODE_AVERAGE_BIT | VK_RESOLVE_MODE_MIN_BIT | VK_RESOLVE_MODE_MAX_BIT;
                p12->supportedStencilResolveModes = VK_RESOLVE_MODE_SAMPLE_ZERO_BIT | VK_RESOLVE_MODE_MIN_BIT | VK_RESOLVE_MODE_MAX_BIT;
                p12->independentResolveNone = VK_TRUE;
                p12->independentResolve = VK_TRUE;
                p12->filterMinmaxSingleComponentFormats = VK_TRUE;
                p12->filterMinmaxImageComponentMapping = VK_TRUE;
                p12->maxTimelineSemaphoreValueDifference = 0xFFFFFFFFULL;
                p12->framebufferIntegerColorSampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
                break;
            }
            case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_PROPERTIES: {
                auto* p13 = reinterpret_cast<VkPhysicalDeviceVulkan13Properties*>(node);
                p13->minSubgroupSize = sgSize;
                p13->maxSubgroupSize = sgSize;
                p13->maxComputeWorkgroupSubgroups = 64;
                p13->requiredSubgroupSizeStages = VK_SHADER_STAGE_COMPUTE_BIT;
                p13->maxInlineUniformBlockSize = 256;
                p13->maxPerStageDescriptorInlineUniformBlocks = 4;
                p13->maxPerStageDescriptorUpdateAfterBindInlineUniformBlocks = 4;
                p13->maxDescriptorSetInlineUniformBlocks = 4;
                p13->maxDescriptorSetUpdateAfterBindInlineUniformBlocks = 4;
                p13->maxInlineUniformTotalSize = 1024;
                p13->integerDotProduct8BitUnsignedAccelerated = VK_TRUE;
                p13->integerDotProduct8BitSignedAccelerated = VK_TRUE;
                p13->integerDotProduct4x8BitPackedUnsignedAccelerated = VK_TRUE;
                p13->integerDotProduct4x8BitPackedSignedAccelerated = VK_TRUE;
                p13->storageTexelBufferOffsetAlignmentBytes = 16;
                p13->storageTexelBufferOffsetSingleTexelAlignment = VK_TRUE;
                p13->uniformTexelBufferOffsetAlignmentBytes = 16;
                p13->uniformTexelBufferOffsetSingleTexelAlignment = VK_TRUE;
                p13->maxBufferSize = maxAllocSize;
                break;
            }
            default:
                break;
        }
        node = node->pNext;
        ++depth;
    }
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceFeatures(
    VkPhysicalDevice /*physicalDevice*/,
    VkPhysicalDeviceFeatures* pFeatures
) {
    if (pFeatures == nullptr) return;
    std::memset(pFeatures, 0, sizeof(*pFeatures));
    pFeatures->robustBufferAccess = VK_TRUE;
    pFeatures->fullDrawIndexUint32 = VK_TRUE;
    pFeatures->imageCubeArray = VK_TRUE;
    pFeatures->independentBlend = VK_TRUE;
    pFeatures->geometryShader = VK_TRUE;
    pFeatures->tessellationShader = VK_TRUE;
    pFeatures->sampleRateShading = VK_TRUE;
    pFeatures->dualSrcBlend = VK_TRUE;
    pFeatures->logicOp = VK_TRUE;
    pFeatures->multiDrawIndirect = VK_TRUE;
    pFeatures->drawIndirectFirstInstance = VK_TRUE;
    pFeatures->depthClamp = VK_TRUE;
    pFeatures->depthBiasClamp = VK_TRUE;
    pFeatures->fillModeNonSolid = VK_TRUE;
    pFeatures->wideLines = VK_TRUE;
    pFeatures->largePoints = VK_TRUE;
    pFeatures->samplerAnisotropy = VK_TRUE;
    pFeatures->textureCompressionETC2 = VK_TRUE;
    pFeatures->textureCompressionASTC_LDR = VK_TRUE;
    pFeatures->occlusionQueryPrecise = VK_TRUE;
    pFeatures->pipelineStatisticsQuery = VK_TRUE;
    pFeatures->vertexPipelineStoresAndAtomics = VK_TRUE;
    pFeatures->fragmentStoresAndAtomics = VK_TRUE;
    pFeatures->shaderTessellationAndGeometryPointSize = VK_TRUE;
    pFeatures->shaderImageGatherExtended = VK_TRUE;
    pFeatures->shaderStorageImageExtendedFormats = VK_TRUE;
    pFeatures->shaderUniformBufferArrayDynamicIndexing = VK_TRUE;
    pFeatures->shaderSampledImageArrayDynamicIndexing = VK_TRUE;
    pFeatures->shaderStorageBufferArrayDynamicIndexing = VK_TRUE;
    pFeatures->shaderStorageImageArrayDynamicIndexing = VK_TRUE;
    pFeatures->shaderClipDistance = VK_TRUE;
    pFeatures->shaderCullDistance = VK_TRUE;
    pFeatures->shaderInt64 = VK_TRUE;
    pFeatures->shaderInt16 = VK_TRUE;
    pFeatures->inheritedQueries = VK_TRUE;
    pFeatures->variableMultisampleRate = VK_TRUE;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceFeatures2(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceFeatures2* pFeatures
) {
    if (pFeatures == nullptr) return;
    standaloneGetPhysicalDeviceFeatures(physicalDevice, &pFeatures->features);
    VkBaseOutStructure* node = reinterpret_cast<VkBaseOutStructure*>(pFeatures->pNext);
    int depth = 0;
    while (node != nullptr && depth < 32) {
        if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES) {
            auto* f11 = reinterpret_cast<VkPhysicalDeviceVulkan11Features*>(node);
            f11->storageBuffer16BitAccess = VK_TRUE;
            f11->uniformAndStorageBuffer16BitAccess = VK_TRUE;
            f11->storagePushConstant16 = VK_TRUE;
            f11->multiview = VK_TRUE;
            f11->variablePointersStorageBuffer = VK_TRUE;
            f11->variablePointers = VK_TRUE;
            f11->samplerYcbcrConversion = VK_TRUE;
            f11->shaderDrawParameters = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES) {
            auto* f12 = reinterpret_cast<VkPhysicalDeviceVulkan12Features*>(node);
            f12->samplerMirrorClampToEdge = VK_TRUE;
            f12->drawIndirectCount = VK_TRUE;
            f12->storageBuffer8BitAccess = VK_TRUE;
            f12->uniformAndStorageBuffer8BitAccess = VK_TRUE;
            f12->shaderBufferInt64Atomics = VK_TRUE;
            f12->shaderFloat16 = VK_TRUE;
            f12->shaderInt8 = VK_TRUE;
            f12->descriptorIndexing = VK_TRUE;
            f12->shaderSampledImageArrayNonUniformIndexing = VK_TRUE;
            f12->shaderStorageBufferArrayNonUniformIndexing = VK_TRUE;
            f12->descriptorBindingSampledImageUpdateAfterBind = VK_TRUE;
            f12->descriptorBindingStorageBufferUpdateAfterBind = VK_TRUE;
            f12->descriptorBindingPartiallyBound = VK_TRUE;
            f12->descriptorBindingVariableDescriptorCount = VK_TRUE;
            f12->runtimeDescriptorArray = VK_TRUE;
            f12->samplerFilterMinmax = VK_TRUE;
            f12->scalarBlockLayout = VK_TRUE;
            f12->imagelessFramebuffer = VK_TRUE;
            f12->uniformBufferStandardLayout = VK_TRUE;
            f12->shaderSubgroupExtendedTypes = VK_TRUE;
            f12->separateDepthStencilLayouts = VK_TRUE;
            f12->hostQueryReset = VK_TRUE;
            f12->timelineSemaphore = VK_TRUE;
            f12->bufferDeviceAddress = VK_TRUE;
            f12->vulkanMemoryModel = VK_TRUE;
            f12->vulkanMemoryModelDeviceScope = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES) {
            auto* f13 = reinterpret_cast<VkPhysicalDeviceVulkan13Features*>(node);
            f13->inlineUniformBlock = VK_TRUE;
            f13->pipelineCreationCacheControl = VK_TRUE;
            f13->privateData = VK_TRUE;
            f13->shaderDemoteToHelperInvocation = VK_TRUE;
            f13->shaderTerminateInvocation = VK_TRUE;
            f13->subgroupSizeControl = VK_TRUE;
            f13->computeFullSubgroups = VK_TRUE;
            f13->synchronization2 = VK_TRUE;
            f13->textureCompressionASTC_HDR = VK_TRUE;
            f13->shaderZeroInitializeWorkgroupMemory = VK_TRUE;
            f13->dynamicRendering = VK_TRUE;
            f13->shaderIntegerDotProduct = VK_TRUE;
            f13->maintenance4 = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceShaderFloat16Int8Features*>(node);
            f->shaderFloat16 = VK_TRUE;
            f->shaderInt8 = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MULTIVIEW_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceMultiviewFeatures*>(node);
            f->multiview = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SAMPLER_YCBCR_CONVERSION_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceSamplerYcbcrConversionFeatures*>(node);
            f->samplerYcbcrConversion = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VARIABLE_POINTERS_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceVariablePointersFeatures*>(node);
            f->variablePointersStorageBuffer = VK_TRUE;
            f->variablePointers = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceShaderDrawParametersFeatures*>(node);
            f->shaderDrawParameters = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceSubgroupSizeControlFeatures*>(node);
            f->subgroupSizeControl = VK_TRUE;
            f->computeFullSubgroups = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDevice16BitStorageFeatures*>(node);
            f->storageBuffer16BitAccess = VK_TRUE;
            f->uniformAndStorageBuffer16BitAccess = VK_TRUE;
            f->storagePushConstant16 = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_8BIT_STORAGE_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDevice8BitStorageFeatures*>(node);
            f->storageBuffer8BitAccess = VK_TRUE;
            f->uniformAndStorageBuffer8BitAccess = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceDescriptorIndexingFeatures*>(node);
            f->shaderSampledImageArrayNonUniformIndexing = VK_TRUE;
            f->shaderStorageBufferArrayNonUniformIndexing = VK_TRUE;
            f->descriptorBindingSampledImageUpdateAfterBind = VK_TRUE;
            f->descriptorBindingStorageBufferUpdateAfterBind = VK_TRUE;
            f->descriptorBindingPartiallyBound = VK_TRUE;
            f->descriptorBindingVariableDescriptorCount = VK_TRUE;
            f->runtimeDescriptorArray = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceTimelineSemaphoreFeatures*>(node);
            f->timelineSemaphore = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceBufferDeviceAddressFeatures*>(node);
            f->bufferDeviceAddress = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceDynamicRenderingFeatures*>(node);
            f->dynamicRendering = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceSynchronization2Features*>(node);
            f->synchronization2 = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_4_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceMaintenance4Features*>(node);
            f->maintenance4 = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGELESS_FRAMEBUFFER_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceImagelessFramebufferFeatures*>(node);
            f->imagelessFramebuffer = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SEPARATE_DEPTH_STENCIL_LAYOUTS_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceSeparateDepthStencilLayoutsFeatures*>(node);
            f->separateDepthStencilLayouts = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_HOST_QUERY_RESET_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceHostQueryResetFeatures*>(node);
            f->hostQueryReset = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SCALAR_BLOCK_LAYOUT_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceScalarBlockLayoutFeatures*>(node);
            f->scalarBlockLayout = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_UNIFORM_BUFFER_STANDARD_LAYOUT_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceUniformBufferStandardLayoutFeatures*>(node);
            f->uniformBufferStandardLayout = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_MEMORY_MODEL_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceVulkanMemoryModelFeatures*>(node);
            f->vulkanMemoryModel = VK_TRUE;
            f->vulkanMemoryModelDeviceScope = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_SUBGROUP_EXTENDED_TYPES_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceShaderSubgroupExtendedTypesFeatures*>(node);
            f->shaderSubgroupExtendedTypes = VK_TRUE;
        } else if (node->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TEXTURE_COMPRESSION_ASTC_HDR_FEATURES) {
            auto* f = reinterpret_cast<VkPhysicalDeviceTextureCompressionASTCHDRFeatures*>(node);
            f->textureCompressionASTC_HDR = VK_TRUE;
        }
        node = node->pNext;
        ++depth;
    }
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceMemoryProperties(
    VkPhysicalDevice /*physicalDevice*/,
    VkPhysicalDeviceMemoryProperties* pMemoryProperties
) {
    if (pMemoryProperties == nullptr) return;
    std::memset(pMemoryProperties, 0, sizeof(*pMemoryProperties));
    pMemoryProperties->memoryHeapCount = 1;
    pMemoryProperties->memoryHeaps[0].size = queryDeviceLocalHeapBytes();
    pMemoryProperties->memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
    pMemoryProperties->memoryTypeCount = 3;
    pMemoryProperties->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    pMemoryProperties->memoryTypes[0].heapIndex = 0;
    pMemoryProperties->memoryTypes[1].propertyFlags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    pMemoryProperties->memoryTypes[1].heapIndex = 0;
    pMemoryProperties->memoryTypes[2].propertyFlags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
        VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    pMemoryProperties->memoryTypes[2].heapIndex = 0;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceMemoryProperties2(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceMemoryProperties2* pMemoryProperties
) {
    if (pMemoryProperties == nullptr) return;
    standaloneGetPhysicalDeviceMemoryProperties(physicalDevice, &pMemoryProperties->memoryProperties);
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceQueueFamilyProperties(
    VkPhysicalDevice /*physicalDevice*/,
    uint32_t* pQueueFamilyPropertyCount,
    VkQueueFamilyProperties* pQueueFamilyProperties
) {
    if (pQueueFamilyPropertyCount == nullptr) return;
    if (pQueueFamilyProperties == nullptr) {
        *pQueueFamilyPropertyCount = 1;
        return;
    }
    if (*pQueueFamilyPropertyCount == 0) return;
    std::memset(&pQueueFamilyProperties[0], 0, sizeof(VkQueueFamilyProperties));
    pQueueFamilyProperties[0].queueFlags = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT;
    pQueueFamilyProperties[0].queueCount = 2;
    pQueueFamilyProperties[0].timestampValidBits = 64;
    pQueueFamilyProperties[0].minImageTransferGranularity = {1, 1, 1};
    *pQueueFamilyPropertyCount = 1;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceQueueFamilyProperties2(
    VkPhysicalDevice physicalDevice,
    uint32_t* pQueueFamilyPropertyCount,
    VkQueueFamilyProperties2* pQueueFamilyProperties
) {
    if (pQueueFamilyPropertyCount == nullptr) return;
    if (pQueueFamilyProperties == nullptr) {
        *pQueueFamilyPropertyCount = 1;
        return;
    }
    if (*pQueueFamilyPropertyCount == 0) return;
    uint32_t cnt = 1;
    standaloneGetPhysicalDeviceQueueFamilyProperties(physicalDevice, &cnt, &pQueueFamilyProperties[0].queueFamilyProperties);
    *pQueueFamilyPropertyCount = 1;
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneEnumerateDeviceExtensionProperties(
    VkPhysicalDevice /*physicalDevice*/,
    const char* pLayerName,
    uint32_t* pPropertyCount,
    VkExtensionProperties* pProperties
) {
    if (pLayerName != nullptr && pLayerName[0] != '\0') {
        if (pPropertyCount != nullptr) *pPropertyCount = 0;
        return VK_SUCCESS;
    }
    if (pPropertyCount == nullptr) return VK_ERROR_INITIALIZATION_FAILED;
    const uint32_t total = static_cast<uint32_t>(sizeof(kStandaloneDeviceExts) / sizeof(kStandaloneDeviceExts[0]));
    if (pProperties == nullptr) {
        *pPropertyCount = total;
        return VK_SUCCESS;
    }
    const uint32_t copyCount = std::min(*pPropertyCount, total);
    for (uint32_t i = 0; i < copyCount; ++i) {
        pProperties[i] = kStandaloneDeviceExts[i];
    }
    *pPropertyCount = copyCount;
    return (copyCount < total) ? VK_INCOMPLETE : VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceFormatProperties(
    VkPhysicalDevice /*physicalDevice*/,
    VkFormat format,
    VkFormatProperties* pFormatProperties
) {
    if (pFormatProperties == nullptr) return;
    pFormatProperties->linearTilingFeatures = 0;
    pFormatProperties->optimalTilingFeatures = 0;
    pFormatProperties->bufferFeatures = 0;

    const VkFormatFeatureFlags kTransfer =
        VK_FORMAT_FEATURE_TRANSFER_SRC_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
    const VkFormatFeatureFlags kSampled =
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
        VK_FORMAT_FEATURE_BLIT_SRC_BIT | kTransfer;
    const VkFormatFeatureFlags kSampledLinear =
        kSampled | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT;
    const VkFormatFeatureFlags kSampledMinMax =
        kSampledLinear | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_MINMAX_BIT;
    const VkFormatFeatureFlags kColorBlend =
        kSampledMinMax |
        VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT |
        VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BLEND_BIT |
        VK_FORMAT_FEATURE_BLIT_DST_BIT;
    const VkFormatFeatureFlags kColorStorage =
        kColorBlend | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT;
    const VkFormatFeatureFlags kColorStorageAtomic =
        kColorStorage | VK_FORMAT_FEATURE_STORAGE_IMAGE_ATOMIC_BIT;
    const VkFormatFeatureFlags kColorNoBlend =
        kSampled |
        VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT |
        VK_FORMAT_FEATURE_BLIT_DST_BIT;
    const VkFormatFeatureFlags kColorInt =
        kColorNoBlend | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT;
    const VkFormatFeatureFlags kColorIntAtomic =
        kColorInt | VK_FORMAT_FEATURE_STORAGE_IMAGE_ATOMIC_BIT;
    const VkFormatFeatureFlags kDepthSampled =
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT |
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_MINMAX_BIT |
        VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT |
        VK_FORMAT_FEATURE_BLIT_SRC_BIT |
        VK_FORMAT_FEATURE_BLIT_DST_BIT | kTransfer;
    const VkFormatFeatureFlags kDepthStencil =
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
        VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT |
        VK_FORMAT_FEATURE_BLIT_SRC_BIT |
        VK_FORMAT_FEATURE_BLIT_DST_BIT | kTransfer;
    const VkFormatFeatureFlags kStencilOnly =
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
        VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT | kTransfer;
    const VkFormatFeatureFlags kVertexAndTexel =
        VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT |
        VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
    const VkFormatFeatureFlags kVertexStorageTexel =
        kVertexAndTexel | VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT;
    const VkFormatFeatureFlags kVertexStorageAtomicTexel =
        kVertexStorageTexel | VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_ATOMIC_BIT;

    const int32_t f = static_cast<int32_t>(format);

    // 1. Depth / Stencil formats (distinct per precision/stencil layout, matching Mali Valhall/Adreno)
    switch (format) {
        case VK_FORMAT_D16_UNORM:
        case VK_FORMAT_D32_SFLOAT:
            pFormatProperties->optimalTilingFeatures = kDepthSampled;
            return;
        case VK_FORMAT_X8_D24_UNORM_PACK32:
        case VK_FORMAT_D16_UNORM_S8_UINT:
        case VK_FORMAT_D24_UNORM_S8_UINT:
        case VK_FORMAT_D32_SFLOAT_S8_UINT:
            pFormatProperties->optimalTilingFeatures = kDepthStencil;
            return;
        case VK_FORMAT_S8_UINT:
            pFormatProperties->optimalTilingFeatures = kStencilOnly;
            return;
        default:
            break;
    }

    // 2. Desktop BC1..BC7 (131..146) & 64-bit float/double (110..121): unsupported on mobile ARM Mali / Adreno
    if ((f >= 131 && f <= 146) || (f >= 110 && f <= 121) || f == 0) {
        return;
    }

    // 3. Mobile compressed formats: ETC2/EAC (147..156), ASTC LDR (157..184), ASTC HDR (1000066000..1000066013)
    if (f >= 147 && f <= 156) {
        pFormatProperties->optimalTilingFeatures = kSampledLinear;
        return;
    }
    if ((f >= 157 && f <= 184) || (f >= 1000066000 && f <= 1000066013)) {
        pFormatProperties->optimalTilingFeatures = kSampledMinMax;
        return;
    }

    // 4. Multi-planar YCbCr formats (2-plane NV12/P010 vs 3-plane YV12/I420)
    if (f >= 1000156000 && f <= 1000156033) {
        const VkFormatFeatureFlags kYcbcrBase =
            VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT |
            VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT |
            VK_FORMAT_FEATURE_MIDPOINT_CHROMA_SAMPLES_BIT |
            VK_FORMAT_FEATURE_SAMPLED_IMAGE_YCBCR_CONVERSION_LINEAR_FILTER_BIT |
            kTransfer;
        const bool isDisjointPlanar = (format == VK_FORMAT_G8_B8_R8_3PLANE_420_UNORM ||
                                       format == VK_FORMAT_G8_B8R8_2PLANE_420_UNORM ||
                                       format == VK_FORMAT_G10X6_B10X6R10X6_2PLANE_420_UNORM_3PACK16);
        pFormatProperties->optimalTilingFeatures = isDisjointPlanar
            ? (kYcbcrBase | VK_FORMAT_FEATURE_COSITED_CHROMA_SAMPLES_BIT | VK_FORMAT_FEATURE_DISJOINT_BIT)
            : kYcbcrBase;
        pFormatProperties->linearTilingFeatures =
            VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT | kTransfer;
        return;
    }

    // 5. Granular mobile renderable / storage / atomic / sRGB / packed / integer / vertex formats
    switch (format) {
        case VK_FORMAT_R4G4_UNORM_PACK8:
            pFormatProperties->optimalTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
            return;

        case VK_FORMAT_R4G4B4A4_UNORM_PACK16:
        case VK_FORMAT_B4G4R4A4_UNORM_PACK16:
        case VK_FORMAT_R5G6B5_UNORM_PACK16:
        case VK_FORMAT_B5G6R5_UNORM_PACK16:
        case VK_FORMAT_R5G5B5A1_UNORM_PACK16:
        case VK_FORMAT_B5G5R5A1_UNORM_PACK16:
        case VK_FORMAT_A1R5G5B5_UNORM_PACK16:
            pFormatProperties->optimalTilingFeatures = kColorBlend;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
            return;

        case VK_FORMAT_B10G11R11_UFLOAT_PACK32:
            pFormatProperties->optimalTilingFeatures = kColorStorage;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_E5B9G9R9_UFLOAT_PACK32:
            pFormatProperties->optimalTilingFeatures = kSampledMinMax;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
            return;

        case VK_FORMAT_R8_SRGB:
        case VK_FORMAT_R8G8_SRGB:
            pFormatProperties->optimalTilingFeatures = kSampledLinear | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT | VK_FORMAT_FEATURE_BLIT_DST_BIT;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            return;

        case VK_FORMAT_R8G8B8A8_SRGB:
        case VK_FORMAT_B8G8R8A8_SRGB:
        case VK_FORMAT_A8B8G8R8_SRGB_PACK32:
            pFormatProperties->optimalTilingFeatures = kColorBlend;
            pFormatProperties->linearTilingFeatures = kColorBlend;
            return;

        case VK_FORMAT_R8_UNORM:
        case VK_FORMAT_R8G8_UNORM:
        case VK_FORMAT_R8G8B8A8_UNORM:
        case VK_FORMAT_B8G8R8A8_UNORM:
        case VK_FORMAT_A8B8G8R8_UNORM_PACK32:
        case VK_FORMAT_A2R10G10B10_UNORM_PACK32:
        case VK_FORMAT_A2B10G10R10_UNORM_PACK32:
        case VK_FORMAT_R16_SFLOAT:
        case VK_FORMAT_R16G16_SFLOAT:
        case VK_FORMAT_R16G16B16A16_SFLOAT:
            pFormatProperties->optimalTilingFeatures = kColorStorage;
            pFormatProperties->linearTilingFeatures = kColorBlend;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_R32_SFLOAT:
            pFormatProperties->optimalTilingFeatures = kColorStorageAtomic;
            pFormatProperties->linearTilingFeatures = kColorBlend;
            pFormatProperties->bufferFeatures = kVertexStorageAtomicTexel;
            return;

        case VK_FORMAT_R32G32_SFLOAT:
        case VK_FORMAT_R32G32B32A32_SFLOAT:
            pFormatProperties->optimalTilingFeatures = kColorStorage;
            pFormatProperties->linearTilingFeatures = kSampledMinMax | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_R8_SNORM:
        case VK_FORMAT_R8G8_SNORM:
        case VK_FORMAT_R8G8B8A8_SNORM:
        case VK_FORMAT_A8B8G8R8_SNORM_PACK32:
            pFormatProperties->optimalTilingFeatures = kSampledMinMax | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_R16_UNORM:
        case VK_FORMAT_R16G16_UNORM:
        case VK_FORMAT_R16G16B16A16_UNORM:
            pFormatProperties->optimalTilingFeatures = kSampledMinMax | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_R16_SNORM:
        case VK_FORMAT_R16G16_SNORM:
        case VK_FORMAT_R16G16B16A16_SNORM:
            pFormatProperties->optimalTilingFeatures = kSampledLinear | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT;
            pFormatProperties->linearTilingFeatures = kSampledLinear;
            pFormatProperties->bufferFeatures = kVertexAndTexel;
            return;

        case VK_FORMAT_R32_UINT:
        case VK_FORMAT_R32_SINT:
            pFormatProperties->optimalTilingFeatures = kColorIntAtomic;
            pFormatProperties->linearTilingFeatures = kColorInt;
            pFormatProperties->bufferFeatures = kVertexStorageAtomicTexel;
            return;

        case VK_FORMAT_R8_UINT:
        case VK_FORMAT_R8_SINT:
        case VK_FORMAT_R8G8_UINT:
        case VK_FORMAT_R8G8_SINT:
        case VK_FORMAT_R8G8B8A8_UINT:
        case VK_FORMAT_R8G8B8A8_SINT:
        case VK_FORMAT_A8B8G8R8_UINT_PACK32:
        case VK_FORMAT_A8B8G8R8_SINT_PACK32:
        case VK_FORMAT_R16_UINT:
        case VK_FORMAT_R16_SINT:
        case VK_FORMAT_R16G16_UINT:
        case VK_FORMAT_R16G16_SINT:
        case VK_FORMAT_R16G16B16A16_UINT:
        case VK_FORMAT_R16G16B16A16_SINT:
        case VK_FORMAT_R32G32_UINT:
        case VK_FORMAT_R32G32_SINT:
        case VK_FORMAT_R32G32B32A32_UINT:
        case VK_FORMAT_R32G32B32A32_SINT:
            pFormatProperties->optimalTilingFeatures = kColorInt;
            pFormatProperties->linearTilingFeatures = kColorInt;
            pFormatProperties->bufferFeatures = kVertexStorageTexel;
            return;

        case VK_FORMAT_A2B10G10R10_UINT_PACK32:
            pFormatProperties->optimalTilingFeatures = kColorNoBlend;
            pFormatProperties->linearTilingFeatures = kSampled;
            pFormatProperties->bufferFeatures = kVertexAndTexel;
            return;

        case VK_FORMAT_R32G32B32_SFLOAT:
        case VK_FORMAT_R32G32B32_UINT:
        case VK_FORMAT_R32G32B32_SINT:
        case VK_FORMAT_R16G16B16_SFLOAT:
        case VK_FORMAT_R8G8B8_UNORM:
        case VK_FORMAT_R8G8B8_SNORM:
            pFormatProperties->bufferFeatures = VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT;
            return;

        default:
            return;
    }
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceFormatProperties2(
    VkPhysicalDevice physicalDevice,
    VkFormat format,
    VkFormatProperties2* pFormatProperties
) {
    if (pFormatProperties == nullptr) return;
    standaloneGetPhysicalDeviceFormatProperties(physicalDevice, format, &pFormatProperties->formatProperties);
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneGetPhysicalDeviceImageFormatProperties(
    VkPhysicalDevice /*physicalDevice*/,
    VkFormat /*format*/,
    VkImageType /*type*/,
    VkImageTiling /*tiling*/,
    VkImageUsageFlags /*usage*/,
    VkImageCreateFlags /*flags*/,
    VkImageFormatProperties* pImageFormatProperties
) {
    if (pImageFormatProperties == nullptr) return VK_ERROR_FORMAT_NOT_SUPPORTED;
    pImageFormatProperties->maxExtent = {16384, 16384, 1};
    pImageFormatProperties->maxMipLevels = 15;
    pImageFormatProperties->maxArrayLayers = 2048;
    pImageFormatProperties->sampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT;
    pImageFormatProperties->maxResourceSize = 1ULL << 30;
    return VK_SUCCESS;
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneGetPhysicalDeviceImageFormatProperties2(
    VkPhysicalDevice physicalDevice,
    const VkPhysicalDeviceImageFormatInfo2* pImageFormatInfo,
    VkImageFormatProperties2* pImageFormatProperties
) {
    if (pImageFormatInfo == nullptr || pImageFormatProperties == nullptr) {
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    }
    return standaloneGetPhysicalDeviceImageFormatProperties(
        physicalDevice,
        pImageFormatInfo->format,
        pImageFormatInfo->type,
        pImageFormatInfo->tiling,
        pImageFormatInfo->usage,
        pImageFormatInfo->flags,
        &pImageFormatProperties->imageFormatProperties
    );
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceSparseImageFormatProperties(
    VkPhysicalDevice /*physicalDevice*/,
    VkFormat /*format*/,
    VkImageType /*type*/,
    VkSampleCountFlagBits /*samples*/,
    VkImageUsageFlags /*usage*/,
    VkImageTiling /*tiling*/,
    uint32_t* pPropertyCount,
    VkSparseImageFormatProperties* /*pProperties*/
) {
    if (pPropertyCount != nullptr) *pPropertyCount = 0;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceSparseImageFormatProperties2(
    VkPhysicalDevice /*physicalDevice*/,
    const VkPhysicalDeviceSparseImageFormatInfo2* /*pFormatInfo*/,
    uint32_t* pPropertyCount,
    VkSparseImageFormatProperties2* /*pProperties*/
) {
    if (pPropertyCount != nullptr) *pPropertyCount = 0;
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceExternalBufferProperties(
    VkPhysicalDevice /*physicalDevice*/,
    const VkPhysicalDeviceExternalBufferInfo* /*pExternalBufferInfo*/,
    VkExternalBufferProperties* pExternalBufferProperties
) {
    if (pExternalBufferProperties == nullptr) return;
    std::memset(&pExternalBufferProperties->externalMemoryProperties, 0, sizeof(VkExternalMemoryProperties));
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceExternalSemaphoreProperties(
    VkPhysicalDevice /*physicalDevice*/,
    const VkPhysicalDeviceExternalSemaphoreInfo* pExternalSemaphoreInfo,
    VkExternalSemaphoreProperties* pExternalSemaphoreProperties
) {
    if (pExternalSemaphoreProperties == nullptr) return;
    const VkExternalSemaphoreHandleTypeFlagBits ht =
        (pExternalSemaphoreInfo != nullptr) ? pExternalSemaphoreInfo->handleType
                                            : static_cast<VkExternalSemaphoreHandleTypeFlagBits>(0);
    if (ht == VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT ||
        ht == VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_OPAQUE_FD_BIT) {
        pExternalSemaphoreProperties->exportFromImportedHandleTypes = ht;
        pExternalSemaphoreProperties->compatibleHandleTypes = ht;
        pExternalSemaphoreProperties->externalSemaphoreFeatures =
            VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_SEMAPHORE_FEATURE_IMPORTABLE_BIT;
    } else {
        pExternalSemaphoreProperties->exportFromImportedHandleTypes = 0;
        pExternalSemaphoreProperties->compatibleHandleTypes = 0;
        pExternalSemaphoreProperties->externalSemaphoreFeatures = 0;
    }
}

VKAPI_ATTR void VKAPI_CALL standaloneGetPhysicalDeviceExternalFenceProperties(
    VkPhysicalDevice /*physicalDevice*/,
    const VkPhysicalDeviceExternalFenceInfo* pExternalFenceInfo,
    VkExternalFenceProperties* pExternalFenceProperties
) {
    if (pExternalFenceProperties == nullptr) return;
    const VkExternalFenceHandleTypeFlagBits ht =
        (pExternalFenceInfo != nullptr) ? pExternalFenceInfo->handleType
                                        : static_cast<VkExternalFenceHandleTypeFlagBits>(0);
    if (ht == VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT ||
        ht == VK_EXTERNAL_FENCE_HANDLE_TYPE_OPAQUE_FD_BIT) {
        pExternalFenceProperties->exportFromImportedHandleTypes = ht;
        pExternalFenceProperties->compatibleHandleTypes = ht;
        pExternalFenceProperties->externalFenceFeatures =
            VK_EXTERNAL_FENCE_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_FENCE_FEATURE_IMPORTABLE_BIT;
    } else {
        pExternalFenceProperties->exportFromImportedHandleTypes = 0;
        pExternalFenceProperties->compatibleHandleTypes = 0;
        pExternalFenceProperties->externalFenceFeatures = 0;
    }
}

VKAPI_ATTR VkResult VKAPI_CALL standaloneCreateDevice(
    VkPhysicalDevice /*physicalDevice*/,
    const VkDeviceCreateInfo* /*pCreateInfo*/,
    const VkAllocationCallbacks* /*pAllocator*/,
    VkDevice* /*pDevice*/
) {
    return VK_ERROR_INITIALIZATION_FAILED;
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL standaloneGetDeviceProcAddr(
    VkDevice /*device*/,
    const char* /*pName*/
) {
    return nullptr;
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL standaloneGetInstanceProcAddr(
    VkInstance /*instance*/,
    const char* pName
) {
    if (pName == nullptr) return nullptr;
    if (std::strcmp(pName, "vkEnumerateInstanceExtensionProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneEnumerateInstanceExtensionProperties);
    }
    if (std::strcmp(pName, "vkCreateInstance") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneCreateInstance);
    }
    if (std::strcmp(pName, "vkDestroyInstance") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneDestroyInstance);
    }
    if (std::strcmp(pName, "vkEnumeratePhysicalDevices") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneEnumeratePhysicalDevices);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceProperties2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceFeatures") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceFeatures);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceFeatures2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceFeatures2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceFeatures2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceMemoryProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceMemoryProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceMemoryProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceMemoryProperties2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceQueueFamilyProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceQueueFamilyProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceQueueFamilyProperties2);
    }
    if (std::strcmp(pName, "vkEnumerateDeviceExtensionProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneEnumerateDeviceExtensionProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceFormatProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceFormatProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceFormatProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceFormatProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceFormatProperties2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceImageFormatProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceImageFormatProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceImageFormatProperties2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceSparseImageFormatProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceSparseImageFormatProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceSparseImageFormatProperties2);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceExternalBufferProperties") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceExternalBufferPropertiesKHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceExternalBufferProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceExternalSemaphoreProperties") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceExternalSemaphorePropertiesKHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceExternalSemaphoreProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceExternalFenceProperties") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceExternalFencePropertiesKHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetPhysicalDeviceExternalFenceProperties);
    }
    if (std::strcmp(pName, "vkCreateDevice") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneCreateDevice);
    }
    if (std::strcmp(pName, "vkGetDeviceProcAddr") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetDeviceProcAddr);
    }
    if (std::strcmp(pName, "vkGetInstanceProcAddr") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(standaloneGetInstanceProcAddr);
    }
    return nullptr;
}

int standaloneClose(HwDevice* dev) {
    if (dev != nullptr) {
        delete reinterpret_cast<HwVulkanDevice*>(dev);
    }
    return 0;
}

int openStandaloneVulkanHAL(const HwModule* module, HwDevice** outDevice) {
    auto* dev = new HwVulkanDevice();
    std::memset(dev, 0, sizeof(*dev));
    dev->common.tag = kHardwareDeviceTag;
    dev->common.version = kVulkanDeviceAPIVersion01;
    dev->common.module = const_cast<HwModule*>(module);
    dev->common.close = standaloneClose;
    dev->EnumerateInstanceExtensionProperties = standaloneEnumerateInstanceExtensionProperties;
    dev->CreateInstance = standaloneCreateInstance;
    dev->GetInstanceProcAddr = standaloneGetInstanceProcAddr;
    *outDevice = &dev->common;
    return 0;
}

#ifdef MADDROID_MALI_HAL
constexpr const char* kVulkanBackendSuffix = "mali_hw0.so";
constexpr const char* kVulkanHalName = "ARM Mali Vulkan HAL";
constexpr const char* kVulkanHalAuthor = "ARM Ltd.";
#else
constexpr const char* kVulkanBackendSuffix = "qti_hw.so";
constexpr const char* kVulkanHalName = "Qualcomm Adreno Vulkan HAL";
constexpr const char* kVulkanHalAuthor = "Qualcomm Technologies, Inc.";
#endif

std::string buildVulkanBackendPath() {
    return std::string("/vendor/lib64/hw/") + "vulkan." + kVulkanBackendSuffix;
}

int openVulkanHAL(const HwModule* module, const char* id, HwDevice** outDevice) {
    if (outDevice == nullptr) {
        return -EINVAL;
    }

    // On standalone HVF without a companion vendor Vulkan backend library on disk,
    // serve our profile-driven Vulkan 1.3 ICD directly (zero cross-vendor device node literals).
    const std::string backendPath = buildVulkanBackendPath();
    if (access(backendPath.c_str(), F_OK) != 0) {
        return openStandaloneVulkanHAL(module, outDevice);
    }

    HwModule* realHMI = nullptr;
    {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        if (gRealVulkanHandle == nullptr) {
            gRealVulkanHandle = dlopen(backendPath.c_str(), RTLD_NOW | RTLD_LOCAL);
            if (gRealVulkanHandle != nullptr) {
                gRealHMI = reinterpret_cast<HwModule*>(dlsym(gRealVulkanHandle, "HMI"));
            }
        }
        realHMI = gRealHMI;
    }

    if (realHMI == nullptr || realHMI->methods == nullptr || realHMI->methods->open == nullptr) {
        return -ENOENT;
    }

    HwDevice* rawRealDev = nullptr;
    int rc = realHMI->methods->open(realHMI, id, &rawRealDev);
    if (rc != 0 || rawRealDev == nullptr) {
        return rc != 0 ? rc : -EIO;
    }

    auto* realVkDev = reinterpret_cast<HwVulkanDevice*>(rawRealDev);
    {
        std::lock_guard<std::mutex> lock(gVulkanMutex);
        gRealGetInstanceProcAddr = realVkDev->GetInstanceProcAddr;
    }

    auto* wrapper = new WrappedHwVulkanDevice();
    wrapper->device = *realVkDev;
    wrapper->device.common.module = const_cast<HwModule*>(module);
    wrapper->device.common.close = wrappedClose;
    wrapper->device.GetInstanceProcAddr = wrappedGetInstanceProcAddr;
    wrapper->realDevice = realVkDev;

    *outDevice = &wrapper->device.common;
    return 0;
}

HwModuleMethods gVulkanMethods = {
    .open = openVulkanHAL
};

}  // namespace

extern "C" {

__attribute__((visibility("default")))
HwModule HMI = {
    .tag = kHardwareModuleTag,
    .module_api_version = kVulkanModuleAPIVersion,
    .hal_api_version = 0,
    .id = "vulkan",
    .name = kVulkanHalName,
    .author = kVulkanHalAuthor,
    .methods = &gVulkanMethods,
    .dso = nullptr,
    .reserved = {}
};

}  // extern "C"
