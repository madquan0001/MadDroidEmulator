#include "../common/json_kv.hpp"

#include <vulkan/vulkan.h>

#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

struct SpoofedGPUConfig {
    bool loaded = false;
    uint32_t vendorID = 0;
    uint32_t deviceID = 0;
    uint32_t driverVersion = 0;
    uint32_t apiVersion = 0;
    std::string deviceName;
};

struct InstanceDispatch {
    PFN_vkGetInstanceProcAddr nextGetInstanceProcAddr = nullptr;
    PFN_vkGetPhysicalDeviceProperties nextGetPhysicalDeviceProperties = nullptr;
    PFN_vkGetPhysicalDeviceProperties2 nextGetPhysicalDeviceProperties2 = nullptr;
};

std::mutex gMutex;
SpoofedGPUConfig gConfig;
std::unordered_map<void*, InstanceDispatch> gInstanceDispatch;

void* dispatchKey(void* handle) {
    return *reinterpret_cast<void**>(handle);
}

void ensureConfigLoaded() {
    std::lock_guard<std::mutex> lock(gMutex);
    if (gConfig.loaded) return;

    const char* envPath = std::getenv("MADDROID_GPU_CONFIG");
    const std::string path = (envPath != nullptr && envPath[0] != '\0')
        ? std::string(envPath)
        : std::string("/data/local/tmp/maddroid/gpu_spoof.json");

    maddroid::FlatJSONObject obj;
    std::string error;
    if (!maddroid::parseFlatJSONFile(path, obj, error)) {
        return;
    }

    uint32_t vendorID = 0;
    uint32_t deviceID = 0;
    uint32_t driverVersion = 0;
    uint32_t apiVersion = 0;
    std::string deviceName;

    if (!obj.requireUInt32("vulkanVendorID", vendorID, error) ||
        !obj.requireUInt32("vulkanDeviceID", deviceID, error) ||
        !obj.requireUInt32("vulkanDriverVersion", driverVersion, error) ||
        !obj.requireUInt32("vulkanAPIVersion", apiVersion, error) ||
        !obj.requireString("vulkanDeviceName", deviceName, error)) {
        return;
    }

    gConfig.vendorID = vendorID;
    gConfig.deviceID = deviceID;
    gConfig.driverVersion = driverVersion;
    gConfig.apiVersion = apiVersion;
    gConfig.deviceName = deviceName;
    gConfig.loaded = true;
}

void applySpoofToProperties(VkPhysicalDeviceProperties* props) {
    if (props == nullptr) return;
    ensureConfigLoaded();
    std::lock_guard<std::mutex> lock(gMutex);
    if (!gConfig.loaded) return;

    props->vendorID = gConfig.vendorID;
    props->deviceID = gConfig.deviceID;
    props->driverVersion = gConfig.driverVersion;
    if (gConfig.apiVersion != 0) {
        props->apiVersion = gConfig.apiVersion;
    }
    std::memset(props->deviceName, 0, VK_MAX_PHYSICAL_DEVICE_NAME_SIZE);
    std::strncpy(props->deviceName, gConfig.deviceName.c_str(), VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1);
}

VKAPI_ATTR void VKAPI_CALL hookedGetPhysicalDeviceProperties(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceProperties* pProperties
) {
    InstanceDispatch dispatch {};
    {
        std::lock_guard<std::mutex> lock(gMutex);
        auto it = gInstanceDispatch.find(dispatchKey(physicalDevice));
        if (it != gInstanceDispatch.end()) {
            dispatch = it->second;
        }
    }
    if (dispatch.nextGetPhysicalDeviceProperties != nullptr) {
        dispatch.nextGetPhysicalDeviceProperties(physicalDevice, pProperties);
    }
    applySpoofToProperties(pProperties);
}

VKAPI_ATTR void VKAPI_CALL hookedGetPhysicalDeviceProperties2(
    VkPhysicalDevice physicalDevice,
    VkPhysicalDeviceProperties2* pProperties
) {
    InstanceDispatch dispatch {};
    {
        std::lock_guard<std::mutex> lock(gMutex);
        auto it = gInstanceDispatch.find(dispatchKey(physicalDevice));
        if (it != gInstanceDispatch.end()) {
            dispatch = it->second;
        }
    }
    if (dispatch.nextGetPhysicalDeviceProperties2 != nullptr) {
        dispatch.nextGetPhysicalDeviceProperties2(physicalDevice, pProperties);
    }
    if (pProperties != nullptr) {
        applySpoofToProperties(&pProperties->properties);
    }
}

struct LayerInstanceLink {
    LayerInstanceLink* pNext;
    PFN_vkGetInstanceProcAddr pfnNextGetInstanceProcAddr;
    PFN_vkVoidFunction pfnNextGetPhysicalDeviceProcAddr;
};

struct LayerInstanceCreateInfo {
    VkStructureType sType;
    const void* pNext;
    int function;
    union {
        LayerInstanceLink* pLayerInfo;
    } u;
};

VKAPI_ATTR VkResult VKAPI_CALL hookedCreateInstance(
    const VkInstanceCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator,
    VkInstance* pInstance
) {
    auto* chainInfo = const_cast<LayerInstanceCreateInfo*>(
        reinterpret_cast<const LayerInstanceCreateInfo*>(pCreateInfo->pNext)
    );
    while (chainInfo != nullptr &&
           !(chainInfo->sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO && chainInfo->function == 0)) {
        chainInfo = const_cast<LayerInstanceCreateInfo*>(
            reinterpret_cast<const LayerInstanceCreateInfo*>(chainInfo->pNext)
        );
    }
    if (chainInfo == nullptr || chainInfo->u.pLayerInfo == nullptr) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    PFN_vkGetInstanceProcAddr nextGipa = chainInfo->u.pLayerInfo->pfnNextGetInstanceProcAddr;
    chainInfo->u.pLayerInfo = chainInfo->u.pLayerInfo->pNext;

    auto nextCreateInstance = reinterpret_cast<PFN_vkCreateInstance>(nextGipa(VK_NULL_HANDLE, "vkCreateInstance"));
    if (nextCreateInstance == nullptr) {
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    VkResult result = nextCreateInstance(pCreateInfo, pAllocator, pInstance);
    if (result != VK_SUCCESS) {
        return result;
    }

    InstanceDispatch dispatch {};
    dispatch.nextGetInstanceProcAddr = nextGipa;
    dispatch.nextGetPhysicalDeviceProperties = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
        nextGipa(*pInstance, "vkGetPhysicalDeviceProperties")
    );
    dispatch.nextGetPhysicalDeviceProperties2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
        nextGipa(*pInstance, "vkGetPhysicalDeviceProperties2")
    );

    std::lock_guard<std::mutex> lock(gMutex);
    gInstanceDispatch[dispatchKey(*pInstance)] = dispatch;
    return VK_SUCCESS;
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance instance, const char* pName) {
    if (pName == nullptr) return nullptr;
    if (std::strcmp(pName, "vkCreateInstance") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(hookedCreateInstance);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(hookedGetPhysicalDeviceProperties);
    }
    if (std::strcmp(pName, "vkGetPhysicalDeviceProperties2") == 0 ||
        std::strcmp(pName, "vkGetPhysicalDeviceProperties2KHR") == 0) {
        return reinterpret_cast<PFN_vkVoidFunction>(hookedGetPhysicalDeviceProperties2);
    }
    if (instance != VK_NULL_HANDLE) {
        std::lock_guard<std::mutex> lock(gMutex);
        auto it = gInstanceDispatch.find(dispatchKey(instance));
        if (it != gInstanceDispatch.end() && it->second.nextGetInstanceProcAddr != nullptr) {
            return it->second.nextGetInstanceProcAddr(instance, pName);
        }
    }
    return nullptr;
}

}  // extern "C"
