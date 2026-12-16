#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <mutex>
#include <string>

namespace {

constexpr const char* kLogTag = "GrallocBridge";
constexpr uint32_t kHwModuleTag = 0x48574D54u; // "HWMT"

struct ARectRaw {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

// Exact AOSP Stable-C AIMapper v5 layout (verified against mapper.minigbm.so AIMapper_loadIMapper: 0x80 bytes)
using AIMapper_Error = int32_t;
using buffer_handle_t = const void*;

struct AIMapperV5Raw {
    AIMapper_Error (*importBuffer)(const void* handle, buffer_handle_t* outBufferHandle);
    AIMapper_Error (*freeBuffer)(buffer_handle_t buffer);
    AIMapper_Error (*getTransportSize)(buffer_handle_t buffer, uint32_t* outNumFds, uint32_t* outNumInts);
    AIMapper_Error (*lock)(buffer_handle_t buffer, uint64_t cpuUsage, ARectRaw accessRegion, int acquireFence, void** outData);
    AIMapper_Error (*unlock)(buffer_handle_t buffer, int* releaseFence);
    AIMapper_Error (*flushLockedBuffer)(buffer_handle_t buffer);
    AIMapper_Error (*rereadLockedBuffer)(buffer_handle_t buffer);
    void* getMetadata;
    void* getStandardMetadata;
    void* setMetadata;
    void* setStandardMetadata;
    void* listSupportedMetadataTypes;
    void* dumpBuffer;
    void* dumpAllBuffers;
    void* getReservedRegion;
};

struct AIMapperRaw {
    uint32_t version;
    uint32_t pad;
    AIMapperV5Raw v5;
};

static_assert(sizeof(AIMapperRaw) == 0x80, "AIMapperRaw must be 128 bytes on arm64-v8a");

using PFN_AIMapper_loadIMapper = AIMapper_Error (*)(AIMapperRaw** outImplementation);

struct android_ycbcr_raw {
    void* y;
    void* cb;
    void* cr;
    size_t ystride;
    size_t cstride;
    size_t chroma_step;
    uint32_t reserved[8];
};

struct hw_module_t_raw;
struct hw_device_t_raw;

struct hw_module_methods_t_raw {
    int (*open)(const hw_module_t_raw* module, const char* id, hw_device_t_raw** device);
};

struct hw_module_t_raw {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char* id;
    const char* name;
    const char* author;
    hw_module_methods_t_raw* methods;
    void* dso;
    uint64_t reserved[32 - 7];
};

struct gralloc_module_t_raw {
    hw_module_t_raw common;
    int (*registerBuffer)(const gralloc_module_t_raw* module, buffer_handle_t handle);
    int (*unregisterBuffer)(const gralloc_module_t_raw* module, buffer_handle_t handle);
    int (*lock)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                int usage, int l, int t, int w, int h, void** vaddr);
    int (*unlock)(const gralloc_module_t_raw* module, buffer_handle_t handle);
    int (*perform)(const gralloc_module_t_raw* module, int operation, ...);
    int (*lock_ycbcr)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                      int usage, int l, int t, int w, int h, android_ycbcr_raw* ycbcr);
    int (*lockAsync)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                     int usage, int l, int t, int w, int h, void** vaddr, int fenceFd);
    int (*unlockAsync)(const gralloc_module_t_raw* module, buffer_handle_t handle, int* fenceFd);
    int (*lockAsync_ycbcr)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                           int usage, int l, int t, int w, int h, android_ycbcr_raw* ycbcr, int fenceFd);
    int32_t (*validateBufferSize)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                                  uint32_t w, uint32_t h, int32_t format, int usage, uint32_t stride);
    void (*getTransportSize)(const gralloc_module_t_raw* module, buffer_handle_t handle,
                             uint32_t* outNumFds, uint32_t* outNumInts);
    void* reserved_proc[1];
};

static_assert(offsetof(gralloc_module_t_raw, lock) == 0x108, "gralloc0 lock offset must be 0x108 on arm64-v8a");
static_assert(offsetof(gralloc_module_t_raw, unlock) == 0x110, "gralloc0 unlock offset must be 0x110 on arm64-v8a");

std::mutex gMapperInitMutex;
AIMapperRaw* gMapper = nullptr;
bool gMapperInitTried = false;

AIMapperRaw* getMapper() {
    std::lock_guard<std::mutex> lock(gMapperInitMutex);
    if (gMapperInitTried) {
        return gMapper;
    }
    gMapperInitTried = true;
    char grallocProp[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.hardware.gralloc", grallocProp);
    void* h = nullptr;
    if (grallocProp[0] != '\0') {
        const std::string fullPath = std::string("/vendor/lib64/hw/mapper.") + grallocProp + ".so";
        h = dlopen(fullPath.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (h == nullptr) {
            const std::string shortName = std::string("mapper.") + grallocProp + ".so";
            h = dlopen(shortName.c_str(), RTLD_NOW | RTLD_LOCAL);
        }
    }
    if (h == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "dlopen(mapper.%s.so) failed: %s", grallocProp, dlerror());
        return nullptr;
    }
    auto loadFn = reinterpret_cast<PFN_AIMapper_loadIMapper>(dlsym(h, "AIMapper_loadIMapper"));
    if (loadFn == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "dlsym(AIMapper_loadIMapper) failed: %s", dlerror());
        return nullptr;
    }
    AIMapperRaw* impl = nullptr;
    AIMapper_Error err = loadFn(&impl);
    if (err != 0 || impl == nullptr || impl->version < 5) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "AIMapper_loadIMapper failed: err=%d impl=%p", err, impl);
        return nullptr;
    }
    gMapper = impl;
    return gMapper;
}

int bridgeRegisterBuffer(const gralloc_module_t_raw*, buffer_handle_t handle) {
    AIMapperRaw* m = getMapper();
    if (m == nullptr || handle == nullptr) return -EINVAL;
    buffer_handle_t imported = nullptr;
    AIMapper_Error err = m->v5.importBuffer(handle, &imported);
    return (err == 0) ? 0 : -EINVAL;
}

int bridgeUnregisterBuffer(const gralloc_module_t_raw*, buffer_handle_t handle) {
    AIMapperRaw* m = getMapper();
    if (m == nullptr || handle == nullptr) return -EINVAL;
    AIMapper_Error err = m->v5.freeBuffer(handle);
    return (err == 0) ? 0 : -EINVAL;
}

int bridgeLockAsync(const gralloc_module_t_raw*, buffer_handle_t handle,
                    int usage, int l, int t, int w, int h, void** vaddr, int fenceFd) {
    AIMapperRaw* m = getMapper();
    if (m == nullptr || handle == nullptr || vaddr == nullptr) {
        if (fenceFd >= 0) close(fenceFd);
        return -EINVAL;
    }
    // Always include SW_READ_OFTEN | SW_WRITE_OFTEN (0x33) so SwiftShader software rendering
    // into buffers locked with HW_RENDER | SW_READ_OFTEN never faults with SEGV_ACCERR on PROT_READ pages.
    uint64_t cpuUsage = static_cast<uint64_t>(static_cast<uint32_t>(usage)) | 0x33u;
    ARectRaw rect { l, t, l + w, t + h };
    AIMapper_Error err = m->v5.lock(handle, cpuUsage, rect, fenceFd, vaddr);
    if (err != 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "AIMapper lock failed: err=%d usage=0x%llx rect=(%d,%d,%d,%d)",
                            err, static_cast<unsigned long long>(cpuUsage), rect.left, rect.top, rect.right, rect.bottom);
        return -EINVAL;
    }
    return 0;
}

int bridgeLock(const gralloc_module_t_raw* module, buffer_handle_t handle,
               int usage, int l, int t, int w, int h, void** vaddr) {
    return bridgeLockAsync(module, handle, usage, l, t, w, h, vaddr, -1);
}

int bridgeUnlockAsync(const gralloc_module_t_raw*, buffer_handle_t handle, int* fenceFd) {
    AIMapperRaw* m = getMapper();
    if (m == nullptr || handle == nullptr) return -EINVAL;
    int relFence = -1;
    AIMapper_Error err = m->v5.unlock(handle, &relFence);
    if (fenceFd != nullptr) {
        *fenceFd = relFence;
    } else if (relFence >= 0) {
        close(relFence);
    }
    return (err == 0) ? 0 : -EINVAL;
}

int bridgeUnlock(const gralloc_module_t_raw* module, buffer_handle_t handle) {
    return bridgeUnlockAsync(module, handle, nullptr);
}

int bridgePerform(const gralloc_module_t_raw*, int, ...) {
    return -EINVAL;
}

int bridgeLockYCbCrAsync(const gralloc_module_t_raw* module, buffer_handle_t handle,
                         int usage, int l, int t, int w, int h, android_ycbcr_raw* ycbcr, int fenceFd) {
    if (ycbcr == nullptr) {
        if (fenceFd >= 0) close(fenceFd);
        return -EINVAL;
    }
    void* base = nullptr;
    int rc = bridgeLockAsync(module, handle, usage, l, t, w, h, &base, fenceFd);
    if (rc != 0) return rc;
    memset(ycbcr, 0, sizeof(*ycbcr));
    ycbcr->y = base;
    return 0;
}

int bridgeLockYCbCr(const gralloc_module_t_raw* module, buffer_handle_t handle,
                    int usage, int l, int t, int w, int h, android_ycbcr_raw* ycbcr) {
    return bridgeLockYCbCrAsync(module, handle, usage, l, t, w, h, ycbcr, -1);
}

int32_t bridgeValidateBufferSize(const gralloc_module_t_raw*, buffer_handle_t,
                                 uint32_t, uint32_t, int32_t, int, uint32_t) {
    return 0;
}

void bridgeGetTransportSize(const gralloc_module_t_raw*, buffer_handle_t handle,
                            uint32_t* outNumFds, uint32_t* outNumInts) {
    AIMapperRaw* m = getMapper();
    if (m != nullptr && handle != nullptr) {
        (void)m->v5.getTransportSize(handle, outNumFds, outNumInts);
    }
}

int bridgeOpenDevice(const hw_module_t_raw*, const char*, hw_device_t_raw**) {
    return -ENOSYS;
}

hw_module_methods_t_raw gBridgeMethods = {
    .open = bridgeOpenDevice,
};

}  // namespace

extern "C" {

__attribute__((visibility("default")))
gralloc_module_t_raw HMI = {
    .common = {
        .tag = kHwModuleTag,
        .module_api_version = 0x0003,
        .hal_api_version = 0x0000,
        .id = "gralloc",
        .name = "Graphics Memory Allocator Module",
        .author = "ARM",
        .methods = &gBridgeMethods,
        .dso = nullptr,
        .reserved = {0},
    },
    .registerBuffer = bridgeRegisterBuffer,
    .unregisterBuffer = bridgeUnregisterBuffer,
    .lock = bridgeLock,
    .unlock = bridgeUnlock,
    .perform = bridgePerform,
    .lock_ycbcr = bridgeLockYCbCr,
    .lockAsync = bridgeLockAsync,
    .unlockAsync = bridgeUnlockAsync,
    .lockAsync_ycbcr = bridgeLockYCbCrAsync,
    .validateBufferSize = bridgeValidateBufferSize,
    .getTransportSize = bridgeGetTransportSize,
    .reserved_proc = {nullptr},
};

}  // extern "C"
