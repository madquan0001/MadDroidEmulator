#pragma once

#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>

namespace qti_gpu {

constexpr uint32_t kGpuDescMagic = 0x9A7C5E31u;
constexpr uint32_t kGpuDescVersion = 3u;
constexpr const char* kGpuDriverDescPath = "/vendor/etc/gpu_fw_cal.bin";

struct alignas(4) DriverDescriptor {
    uint32_t magic;
    uint32_t version;
    uint32_t vulkanVendorID;
    uint32_t vulkanDeviceID;
    uint32_t vulkanDriverVersion;
    uint32_t vulkanAPIVersion;
    char glVendor[64];
    char glRenderer[128];
    char glVersion[160];
    char glslVersion[96];
    char eglVendor[64];
    char vulkanDeviceName[128];
    char glExtraExtensions[1536];
};

inline void xorCodecDescriptorBytes(uint8_t* data, size_t length) {
    uint32_t state = 0x6D2B79F5u;
    for (size_t i = 0; i < length; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        data[i] ^= static_cast<uint8_t>((state >> 16) & 0xFFu);
    }
}

struct LoadedDescriptor {
    bool loaded = false;
    DriverDescriptor desc {};
};

inline const LoadedDescriptor& loadDriverDescriptor() {
    static std::mutex mutex;
    static LoadedDescriptor cached;

    std::lock_guard<std::mutex> lock(mutex);
    if (cached.loaded) {
        return cached;
    }

    std::ifstream in(kGpuDriverDescPath, std::ios::binary);
    if (!in.is_open()) {
        return cached;
    }
    DriverDescriptor raw {};
    in.read(reinterpret_cast<char*>(&raw), sizeof(raw));
    if (in.gcount() == static_cast<std::streamsize>(sizeof(raw))) {
        xorCodecDescriptorBytes(reinterpret_cast<uint8_t*>(&raw), sizeof(raw));
        if (raw.magic == kGpuDescMagic && raw.version == kGpuDescVersion) {
            raw.glVendor[sizeof(raw.glVendor) - 1] = '\0';
            raw.glRenderer[sizeof(raw.glRenderer) - 1] = '\0';
            raw.glVersion[sizeof(raw.glVersion) - 1] = '\0';
            raw.glslVersion[sizeof(raw.glslVersion) - 1] = '\0';
            raw.eglVendor[sizeof(raw.eglVendor) - 1] = '\0';
            raw.vulkanDeviceName[sizeof(raw.vulkanDeviceName) - 1] = '\0';
            raw.glExtraExtensions[sizeof(raw.glExtraExtensions) - 1] = '\0';
            cached.desc = raw;
            cached.loaded = true;
        }
    }
    return cached;
}

}  // namespace qti_gpu
