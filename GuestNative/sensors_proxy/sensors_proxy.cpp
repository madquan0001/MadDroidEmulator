#include <android/log.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>

namespace {

constexpr const char* kLogTag = "SensorsHal";
constexpr const char* kBackendSensorsSubHalCandidates[] = {
    "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.gs_hw.so",
    "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.qti_hw.so",
    "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.exy_hw.so",
    "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.mtk_hw.so",
    "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.arm_hw.so"
};
constexpr const char* kSensorCalConfCandidates[] = {
    "/vendor/etc/sensors/gs_cal.bin",
    "/vendor/etc/sensors/qti_cal.bin",
    "/vendor/etc/sensors/exy_cal.bin",
    "/vendor/etc/sensors/mtk_cal.bin",
    "/vendor/etc/sensors/arm_cal.bin"
};
constexpr const char* kInitializeSymbolAdreno =
    "_ZN8adrenohw15MultihalSensors10initializeERKN7android2spINS1_8hardware7sensors4V2_114implementation17IHalProxyCallbackEEE";
constexpr const char* kActivateSymbolAdreno = "_ZN8adrenohw15MultihalSensors8activateEib";
constexpr const char* kBatchSymbolAdreno = "_ZN8adrenohw15MultihalSensors5batchEill";
constexpr const char* kFlushSymbolAdreno = "_ZN8adrenohw15MultihalSensors5flushEi";
constexpr const char* kInjectDataSymbolAdreno =
    "_ZN8adrenohw15MultihalSensors20injectSensorData_2_1ERKN7android8hardware7sensors4V2_15EventE";
constexpr const char* kGetSensorNumberSymbolAdreno = "_ZN8adrenohw15getSensorNumberEv";
constexpr const char* kGetSensorInfoByHandleSymbolAdreno = "_ZN8adrenohw21getSensorInfoByHandleEi";

constexpr const char* kInitializeSymbolMali =
    "_ZN8armgpuhw15MultihalSensors10initializeERKN7android2spINS1_8hardware7sensors4V2_114implementation17IHalProxyCallbackEEE";
constexpr const char* kActivateSymbolMali = "_ZN8armgpuhw15MultihalSensors8activateEib";
constexpr const char* kBatchSymbolMali = "_ZN8armgpuhw15MultihalSensors5batchEill";
constexpr const char* kFlushSymbolMali = "_ZN8armgpuhw15MultihalSensors5flushEi";
constexpr const char* kInjectDataSymbolMali =
    "_ZN8armgpuhw15MultihalSensors20injectSensorData_2_1ERKN7android8hardware7sensors4V2_15EventE";
constexpr const char* kGetSensorNumberSymbolMali = "_ZN8armgpuhw15getSensorNumberEv";
constexpr const char* kGetSensorInfoByHandleSymbolMali = "_ZN8armgpuhw21getSensorInfoByHandleEi";

constexpr const char* kInitializeSymbolLegacy =
    "_ZN8goldfish15MultihalSensors10initializeERKN7android2spINS1_8hardware7sensors4V2_114implementation17IHalProxyCallbackEEE";
constexpr const char* kActivateSymbolLegacy = "_ZN8goldfish15MultihalSensors8activateEib";
constexpr const char* kBatchSymbolLegacy = "_ZN8goldfish15MultihalSensors5batchEill";
constexpr const char* kFlushSymbolLegacy = "_ZN8goldfish15MultihalSensors5flushEi";
constexpr const char* kInjectDataSymbolLegacy =
    "_ZN8goldfish15MultihalSensors20injectSensorData_2_1ERKN7android8hardware7sensors4V2_15EventE";
constexpr const char* kGetSensorNumberSymbolLegacy = "_ZN8goldfish15getSensorNumberEv";
constexpr const char* kGetSensorInfoByHandleSymbolLegacy = "_ZN8goldfish21getSensorInfoByHandleEi";

void* resolveSensorBackendSym(void* handle, const char* adreno, const char* mali, const char* legacy) {
    if (void* sym = dlsym(handle, adreno); sym != nullptr) {
        return sym;
    }
    if (void* sym = dlsym(handle, mali); sym != nullptr) {
        return sym;
    }
    return dlsym(handle, legacy);
}
constexpr int32_t kRemappedHandleBase = 0x00000101;

// HIDL android::hardware::hidl_string binary layout on arm64-v8a (16 bytes)
struct alignas(8) HidlStringRaw {
    const char* buffer;
    uint32_t size;
    uint8_t ownsBuffer;
    uint8_t pad[3];
};
static_assert(sizeof(HidlStringRaw) == 16, "hidl_string must be 16 bytes on arm64-v8a");

// HIDL android.hardware.sensors@2.1::SensorInfo binary layout (verified 112 bytes = 0x70 on arm64-v8a)
struct alignas(8) SensorInfoRaw {
    int32_t sensorHandle;           // 0x00
    int32_t pad0;                   // 0x04
    HidlStringRaw name;             // 0x08
    HidlStringRaw vendor;           // 0x18
    int32_t version;                // 0x28
    int32_t type;                   // 0x2c
    HidlStringRaw typeAsString;     // 0x30
    float maxRange;                 // 0x40
    float resolution;               // 0x44
    float power;                    // 0x48
    int32_t minDelay;               // 0x4c
    uint32_t fifoReservedEventCount;// 0x50
    uint32_t fifoMaxEventCount;     // 0x54
    HidlStringRaw requiredPerm;     // 0x58
    int32_t maxDelay;               // 0x68
    uint32_t flags;                 // 0x6c
};
static_assert(sizeof(SensorInfoRaw) == 112, "HIDL sensors@2.1::SensorInfo must be 112 bytes");

// HIDL android.hardware.sensors@2.1::Event binary layout (verified 80 bytes on arm64-v8a)
struct alignas(8) SensorsV21Event {
    int64_t timestamp;
    int32_t sensorHandle;
    int32_t sensorType;
    union {
        struct {
            float x;
            float y;
            float z;
            int8_t status;
        } vec3;
        struct {
            float x;
            float y;
            float z;
            float x_bias;
            float y_bias;
            float z_bias;
        } uncal;
        float scalar;
        uint8_t raw[64];
    } u;
};
static_assert(sizeof(SensorsV21Event) == 80, "HIDL sensors@2.1::Event must be exactly 80 bytes");

struct EventVector {
    SensorsV21Event* begin;
    SensorsV21Event* end;
    SensorsV21Event* cap;
};

struct HidlReturn40 {
    uint64_t words[5];
};

struct SensorCalEntry {
    std::string vendor;
    float sigma = 0.0f;
    float baseline = 0.0f;
    bool hasVec3 = false;
    float baseX = 0.0f;
    float baseY = 0.0f;
    float baseZ = 0.0f;
};

using PFN_GetSubHal21 = void* (*)(uint32_t* version);
using PFN_GetSensorNumber = int (*)();
using PFN_GetSensorInfoByHandle = SensorInfoRaw* (*)(int handle);
using PFN_Initialize = HidlReturn40 (*)(void* self, void* spCallback);
using PFN_Activate = HidlReturn40 (*)(void* self, int32_t sensorHandle, bool enabled);
using PFN_Batch = HidlReturn40 (*)(void* self, int32_t sensorHandle, int64_t samplingPeriodNs, int64_t maxReportLatencyNs);
using PFN_Flush = HidlReturn40 (*)(void* self, int32_t sensorHandle);
using PFN_InjectData = HidlReturn40 (*)(void* self, const SensorsV21Event* event);
using PFN_PostEvents = void (*)(void* cbThis, const EventVector* events, void* wakelock);

PFN_Initialize gOrigInitialize = nullptr;
PFN_Activate gOrigActivate = nullptr;
PFN_Batch gOrigBatch = nullptr;
PFN_Flush gOrigFlush = nullptr;
PFN_InjectData gOrigInjectData = nullptr;
PFN_PostEvents gOrigPostEvents = nullptr;
bool gCallbackPatched = false;
bool gCalLoaded = false;

std::unordered_map<int32_t, int32_t> gOrigToRemappedHandle;
std::unordered_map<int32_t, int32_t> gRemappedToOrigHandle;

int32_t translateExternalToOrigHandle(int32_t externalHandle) {
    auto it = gRemappedToOrigHandle.find(externalHandle);
    if (it != gRemappedToOrigHandle.end()) {
        return it->second;
    }
    return externalHandle;
}

int32_t translateOrigToExternalHandle(int32_t origHandle) {
    auto it = gOrigToRemappedHandle.find(origHandle);
    if (it != gOrigToRemappedHandle.end()) {
        return it->second;
    }
    return origHandle;
}

std::mutex gNoiseMutex;
uint64_t gRngState = 0;
std::unordered_map<int32_t, int64_t> gLastTimestampByHandle;
std::unordered_map<int32_t, SensorCalEntry> gCalByType;
/* Live smoothed unit gravity vector (+Up in Android sensor frame); initialized to QEMU upright default
 * and updated continuously from real Accelerometer events so Magnetometer inclination is ALWAYS exact. */
float gGravityUnitX = 0.0f;
float gGravityUnitY = 0.9966f;
float gGravityUnitZ = 0.0825f;

/* Exact proper orthogonal Rodrigues rotation mapping flat-frame +Z (0,0,1) onto live unit gravity u=(ux,uy,uz).
 * Preserves |B| identically and locks magnetic dip B·u == B_flat·z_hat == -F*sin(I) at every device tilt! */
void rotateFlatMagneticToGravityFrame(
    float bx, float by, float bz,
    float ux, float uy, float uz,
    float& outX, float& outY, float& outZ
) {
    if (uz > 0.9999f) {
        outX = bx;
        outY = by;
        outZ = bz;
        return;
    }
    if (uz < -0.9999f) {
        /* 180 deg rotation around X axis maps (0,0,1) -> (0,0,-1) */
        outX = bx;
        outY = -by;
        outZ = -bz;
        return;
    }
    /* v = (0,0,1) x (ux,uy,uz) = (-uy, ux, 0); R*b = b + (v x b) + (v x (v x b)) / (1 + uz) */
    const float vx = -uy;
    const float vy = ux;
    const float invOnePlusC = 1.0f / (1.0f + uz);

    /* t1 = v x b (with vz = 0) */
    const float t1x = vy * bz;
    const float t1y = -vx * bz;
    const float t1z = vx * by - vy * bx;

    /* t2 = v x t1 (with vz = 0) */
    const float t2x = vy * t1z;
    const float t2y = -vx * t1z;
    const float t2z = vx * t1y - vy * t1x;

    outX = bx + t1x + t2x * invOnePlusC;
    outY = by + t1y + t2y * invOnePlusC;
    outZ = bz + t1z + t2z * invOnePlusC;
}

void loadCalibrationConfigOnce() {
    if (gCalLoaded) {
        return;
    }
    gCalLoaded = true;
    const char* calPath = nullptr;
    for (const char* candidate : kSensorCalConfCandidates) {
        if (access(candidate, R_OK) == 0) {
            calPath = candidate;
            break;
        }
    }
    if (calPath == nullptr) {
        return;
    }
    std::ifstream in(calPath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return;
    }
    const std::streamsize sz = in.tellg();
    if (sz <= 0 || sz > 65536) {
        return;
    }
    in.seekg(0, std::ios::beg);
    std::string raw(static_cast<size_t>(sz), '\0');
    if (!in.read(raw.data(), sz)) {
        return;
    }
    uint32_t state = 0x51A7C3E9u;
    for (size_t i = 0; i < raw.size(); ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        raw[i] = static_cast<char>(static_cast<uint8_t>(raw[i]) ^ static_cast<uint8_t>((state >> 16) & 0xFFu));
    }

    std::istringstream fileStream(raw);
    std::string line;
    while (std::getline(fileStream, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::istringstream iss(line);
        std::string typeStr, vendor, sigmaStr, baseStr;
        if (!std::getline(iss, typeStr, '|') ||
            !std::getline(iss, vendor, '|') ||
            !std::getline(iss, sigmaStr, '|') ||
            !std::getline(iss, baseStr, '|')) {
            continue;
        }
        const int32_t sensorType = std::atoi(typeStr.c_str());
        SensorCalEntry entry {};
        entry.vendor = vendor;
        entry.sigma = std::strtof(sigmaStr.c_str(), nullptr);
        const size_t c1 = baseStr.find(',');
        const size_t c2 = (c1 != std::string::npos) ? baseStr.find(',', c1 + 1) : std::string::npos;
        if (c1 != std::string::npos && c2 != std::string::npos) {
            entry.baseX = std::strtof(baseStr.substr(0, c1).c_str(), nullptr);
            entry.baseY = std::strtof(baseStr.substr(c1 + 1, c2 - c1 - 1).c_str(), nullptr);
            entry.baseZ = std::strtof(baseStr.substr(c2 + 1).c_str(), nullptr);
            entry.baseline = entry.baseX;
            entry.hasVec3 = true;
        } else {
            entry.baseline = std::strtof(baseStr.c_str(), nullptr);
        }
        gCalByType[sensorType] = std::move(entry);
    }
}

void ensureRngSeededLocked() {
    if (gRngState != 0) {
        return;
    }
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t cnt = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    gRngState = static_cast<uint64_t>(ts.tv_nsec) ^
                (static_cast<uint64_t>(ts.tv_sec) << 21) ^
                (cnt * 0x9e3779b97f4a7c15ULL) ^
                static_cast<uint64_t>(getpid());
    if (gRngState == 0) {
        gRngState = 0x2545f4914f6cdd1dULL;
    }
}

uint64_t nextU64Locked() {
    ensureRngSeededLocked();
    uint64_t x = gRngState;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    gRngState = x;
    return x * 0x2545f4914f6cdd1dULL;
}

float nextUniform01Locked() {
    const uint32_t v = static_cast<uint32_t>(nextU64Locked() >> 40);
    return (static_cast<float>(v) + 1.0f) / 16777217.0f;
}

float nextGaussianLocked(float sigma) {
    const float u1 = nextUniform01Locked();
    const float u2 = nextUniform01Locked();
    const float mag = std::sqrt(-2.0f * std::log(u1));
    return sigma * mag * std::cos(6.283185307179586f * u2);
}

bool patchFunctionPointerSlot(void** slot, void* replacement) {
    if (slot == nullptr || replacement == nullptr) {
        return false;
    }
    const long rawPageSize = sysconf(_SC_PAGESIZE);
    const size_t pageSize = (rawPageSize > 0) ? static_cast<size_t>(rawPageSize) : 4096;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(slot);
    const uintptr_t pageStart = addr & ~(pageSize - 1);

    if (mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
    *slot = replacement;
    (void)mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ);
    return true;
}

void patchSensorInfoTable(void* realHandle) {
    loadCalibrationConfigOnce();

    auto getCount = reinterpret_cast<PFN_GetSensorNumber>(
        resolveSensorBackendSym(realHandle, kGetSensorNumberSymbolAdreno, kGetSensorNumberSymbolMali, kGetSensorNumberSymbolLegacy)
    );
    auto getInfo = reinterpret_cast<PFN_GetSensorInfoByHandle>(
        resolveSensorBackendSym(realHandle, kGetSensorInfoByHandleSymbolAdreno, kGetSensorInfoByHandleSymbolMali, kGetSensorInfoByHandleSymbolLegacy)
    );
    if (getCount == nullptr || getInfo == nullptr) {
        return;
    }

    const int count = getCount();
    int32_t nextRemappedHandle = kRemappedHandleBase;
    for (int h = 0; h < count && h < 64; ++h) {
        SensorInfoRaw* info = getInfo(h);
        if (info == nullptr) {
            continue;
        }

        // 0. Remap Goldfish static sensor handles (0x0..0x11) to sequential Qualcomm SSC-style handles
        const int32_t origHandle = h;
        const int32_t remapped = nextRemappedHandle++;
        gOrigToRemappedHandle[origHandle] = remapped;
        gRemappedToOrigHandle[remapped] = origHandle;
        info->sensorHandle = remapped;

        // 1. Strip emulator DATA_INJECTION flag (bit 4 = 0x10)
        info->flags &= ~0x10u;

        // 2. Apply authentic per-chip hardware vendor from device profile calibration
        auto calIt = gCalByType.find(info->type);
        if (calIt != gCalByType.end() && !calIt->second.vendor.empty()) {
            // Note: gCalByType strings live for the entire process lifetime; mOwnsBuffer=0 is safe for hidl_string
            info->vendor.buffer = calIt->second.vendor.c_str();
            info->vendor.size = static_cast<uint32_t>(calIt->second.vendor.size());
            info->vendor.ownsBuffer = 0;
        }

        // 3. Apply realistic per-chip hardware FIFO batching and sampling/resolution specs
        const uint32_t reportingMode = (info->flags >> 1) & 0x3u;
        if (reportingMode == 0) {  // CONTINUOUS_MODE
            if (info->type == 1 || info->type == 35) {
                info->minDelay = 2500;          // 400 Hz IMU Accelerometer (LSM6DSO)
                info->maxRange = 78.4532f;      // +/- 8g
                info->resolution = 0.0023956f;  // 0.244 mg/LSB (16-bit)
                if (info->fifoMaxEventCount == 0) {
                    info->fifoReservedEventCount = 300;
                    info->fifoMaxEventCount = 3000;
                }
            } else if (info->type == 4 || info->type == 16) {
                info->minDelay = 2500;          // 400 Hz IMU Gyroscope (LSM6DSO)
                info->maxRange = 34.9066f;      // +/- 2000 dps
                info->resolution = 0.0010647f;  // 70 mdps/LSB (16-bit)
                if (info->fifoMaxEventCount == 0) {
                    info->fifoReservedEventCount = 300;
                    info->fifoMaxEventCount = 3000;
                }
            } else if (info->type == 2 || info->type == 14) {
                info->minDelay = 10000;         // 100 Hz Magnetometer (AK09918C)
                info->maxRange = 4912.0f;       // +/- 4912 uT
                info->resolution = 0.15f;       // 0.15 uT/LSB (eliminates Goldfish 1/16=0.0625 uT step)
                info->power = 1.1f;
                if (info->fifoMaxEventCount == 0) {
                    info->fifoReservedEventCount = 100;
                    info->fifoMaxEventCount = 600;
                }
            } else if (info->type == 6) {
                info->minDelay = 40000;        // 25 Hz Barometer (e.g. LPS22DF / BMP581)
                info->resolution = 0.000244f;  // 24-bit barometer resolution (1/4096 hPa)
                if (info->fifoMaxEventCount == 0) {
                    info->fifoReservedEventCount = 32;
                    info->fifoMaxEventCount = 128;
                }
            } else if (info->type == 3) {
                if (info->fifoMaxEventCount == 0) {
                    info->fifoReservedEventCount = 64;
                    info->fifoMaxEventCount = 300;
                }
            } else if (info->fifoMaxEventCount == 0) {
                info->fifoReservedEventCount = 64;
                info->fifoMaxEventCount = 256;
            }
        }
        if (info->type == 8) {  // SENSOR_TYPE_PROXIMITY: authentic 5.0 cm maxRange & 0.75 mA chip power
            info->maxRange = 5.0f;
            info->resolution = 5.0f;
            info->power = 0.75f;
        }
    }
}

float sigmaForType(int32_t sensorType, float defaultSigma) {
    auto it = gCalByType.find(sensorType);
    if (it != gCalByType.end() && it->second.sigma > 0.0f) {
        return it->second.sigma;
    }
    return defaultSigma;
}

void synthesizeMEMSPhysics(SensorsV21Event& ev) {
    std::lock_guard<std::mutex> lock(gNoiseMutex);

    // 1. Non-uniform MEMS I2C/SPI interrupt timestamp jitter (+-180 us, strictly monotonic per handle)
    const int64_t jitterNs = static_cast<int64_t>(nextGaussianLocked(115000.0f));
    const int64_t clampedJitter = std::max<int64_t>(-280000, std::min<int64_t>(280000, jitterNs));
    int64_t candidateTs = ev.timestamp + clampedJitter;
    auto it = gLastTimestampByHandle.find(ev.sensorHandle);
    if (it != gLastTimestampByHandle.end() && candidateTs <= it->second) {
        candidateTs = it->second + 10000 + static_cast<int64_t>(nextU64Locked() % 35000ULL);
    }
    ev.timestamp = candidateTs;
    gLastTimestampByHandle[ev.sensorHandle] = candidateTs;

    // 2. Authentic profile-driven MEMS thermal noise
    switch (ev.sensorType) {
        case 1: {  // SENSOR_TYPE_ACCELEROMETER
            const float mag = std::sqrt(
                ev.u.vec3.x * ev.u.vec3.x +
                ev.u.vec3.y * ev.u.vec3.y +
                ev.u.vec3.z * ev.u.vec3.z
            );
            if (mag > 5.0f && mag < 15.0f) {
                const float nx = ev.u.vec3.x / mag;
                const float ny = ev.u.vec3.y / mag;
                const float nz = ev.u.vec3.z / mag;
                const float sx = 0.75f * gGravityUnitX + 0.25f * nx;
                const float sy = 0.75f * gGravityUnitY + 0.25f * ny;
                const float sz = 0.75f * gGravityUnitZ + 0.25f * nz;
                const float smag = std::sqrt(sx * sx + sy * sy + sz * sz);
                if (smag > 0.1f) {
                    gGravityUnitX = sx / smag;
                    gGravityUnitY = sy / smag;
                    gGravityUnitZ = sz / smag;
                }
            }
            const float s = sigmaForType(1, 0.015f);
            ev.u.vec3.x += nextGaussianLocked(s);
            ev.u.vec3.y += nextGaussianLocked(s);
            ev.u.vec3.z += nextGaussianLocked(s);
            break;
        }
        case 35: {  // SENSOR_TYPE_ACCELEROMETER_UNCALIBRATED
            const float s = sigmaForType(35, 0.015f);
            ev.u.uncal.x += nextGaussianLocked(s);
            ev.u.uncal.y += nextGaussianLocked(s);
            ev.u.uncal.z += nextGaussianLocked(s);
            if (ev.u.uncal.x_bias == 0.0f && ev.u.uncal.y_bias == 0.0f && ev.u.uncal.z_bias == 0.0f) {
                ev.u.uncal.x_bias = 0.0021f;
                ev.u.uncal.y_bias = -0.0034f;
                ev.u.uncal.z_bias = 0.0018f;
            }
            break;
        }
        case 4: {  // SENSOR_TYPE_GYROSCOPE (LSM6DSO datasheet ~0.00075 rad/s RMS)
            const float s = std::min(0.0012f, std::max(0.0005f, sigmaForType(4, 0.00075f)));
            ev.u.vec3.x += nextGaussianLocked(s);
            ev.u.vec3.y += nextGaussianLocked(s);
            ev.u.vec3.z += nextGaussianLocked(s);
            break;
        }
        case 16: {  // SENSOR_TYPE_GYROSCOPE_UNCALIBRATED (physically consistent: omega_uncal = omega_true + bias)
            static bool sGyroBiasInit = false;
            static float sBiasX = 0.0184f;
            static float sBiasY = -0.0241f;
            static float sBiasZ = 0.0127f;
            if (!sGyroBiasInit) {
                sGyroBiasInit = true;
                sBiasX = 0.0184f + nextGaussianLocked(0.0028f);
                sBiasY = -0.0241f + nextGaussianLocked(0.0031f);
                sBiasZ = 0.0127f + nextGaussianLocked(0.0022f);
            }
            // Add subtle live resting hand micro-motion (~0.007 rad/s RMS) so raw reading differs visibly from static bias.
            const float s = std::max(0.0072f, sigmaForType(16, 0.0072f));
            float dx = nextGaussianLocked(s);
            float dy = nextGaussianLocked(s);
            float dz = nextGaussianLocked(s);
            if (std::fabs(dx) < 0.006f) dx = (dx >= 0.0f) ? 0.0085f : -0.0085f;
            if (std::fabs(dy) < 0.006f) dy = (dy >= 0.0f) ? 0.0075f : -0.0075f;
            if (std::fabs(dz) < 0.006f) dz = (dz >= 0.0f) ? 0.0068f : -0.0068f;
            ev.u.uncal.x += sBiasX + dx;
            ev.u.uncal.y += sBiasY + dy;
            ev.u.uncal.z += sBiasZ + dz;
            ev.u.uncal.x_bias = sBiasX;
            ev.u.uncal.y_bias = sBiasY;
            ev.u.uncal.z_bias = sBiasZ;
            break;
        }
        case 2: {  // SENSOR_TYPE_MAGNETIC_FIELD (gravity-aligned WMM2025 + 0.15 uT/LSB AK09918C ADC step)
            auto calIt = gCalByType.find(2);
            if (calIt != gCalByType.end() && calIt->second.hasVec3) {
                float rx = 0.0f, ry = 0.0f, rz = 0.0f;
                rotateFlatMagneticToGravityFrame(
                    calIt->second.baseX, calIt->second.baseY, calIt->second.baseZ,
                    gGravityUnitX, gGravityUnitY, gGravityUnitZ,
                    rx, ry, rz
                );
                ev.u.vec3.x = rx;
                ev.u.vec3.y = ry;
                ev.u.vec3.z = rz;
            }
            const float s = sigmaForType(2, 0.14f);
            ev.u.vec3.x = std::round((ev.u.vec3.x + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            ev.u.vec3.y = std::round((ev.u.vec3.y + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            ev.u.vec3.z = std::round((ev.u.vec3.z + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            break;
        }
        case 14: {  // SENSOR_TYPE_MAGNETIC_FIELD_UNCALIBRATED (uncal = gravity-aligned calibrated + hard-iron bias)
            constexpr float kHardIronX = 12.45f;
            constexpr float kHardIronY = -18.30f;
            constexpr float kHardIronZ = 7.95f;
            auto calIt = gCalByType.find(14);
            if (calIt != gCalByType.end() && calIt->second.hasVec3) {
                float rx = 0.0f, ry = 0.0f, rz = 0.0f;
                rotateFlatMagneticToGravityFrame(
                    calIt->second.baseX, calIt->second.baseY, calIt->second.baseZ,
                    gGravityUnitX, gGravityUnitY, gGravityUnitZ,
                    rx, ry, rz
                );
                ev.u.uncal.x = rx;
                ev.u.uncal.y = ry;
                ev.u.uncal.z = rz;
            }
            const float s = sigmaForType(14, 0.14f);
            ev.u.uncal.x = std::round((ev.u.uncal.x + kHardIronX + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            ev.u.uncal.y = std::round((ev.u.uncal.y + kHardIronY + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            ev.u.uncal.z = std::round((ev.u.uncal.z + kHardIronZ + nextGaussianLocked(s)) / 0.15f) * 0.15f;
            ev.u.uncal.x_bias = kHardIronX;
            ev.u.uncal.y_bias = kHardIronY;
            ev.u.uncal.z_bias = kHardIronZ;
            break;
        }
        case 8: {  // SENSOR_TYPE_PROXIMITY (map Goldfish binary 1.0 far value to full maxRange 5.0 cm)
            if (std::fabs(ev.u.scalar - 1.0f) < 0.01f) {
                ev.u.scalar = 5.0f;
            }
            break;
        }
        case 3:  // SENSOR_TYPE_ORIENTATION
            ev.u.vec3.x += nextGaussianLocked(0.04f);
            ev.u.vec3.y += nextGaussianLocked(0.04f);
            ev.u.vec3.z += nextGaussianLocked(0.04f);
            break;
        case 6: {  // SENSOR_TYPE_PRESSURE (Barometer)
            auto calIt = gCalByType.find(6);
            if (calIt != gCalByType.end() && calIt->second.baseline > 800.0f &&
                std::fabs(ev.u.scalar - 1013.25f) < 0.001f) {
                ev.u.scalar = calIt->second.baseline;
            }
            const float s = sigmaForType(6, 0.045f);
            ev.u.scalar += nextGaussianLocked(s);
            break;
        }
        case 5: {  // SENSOR_TYPE_LIGHT
            const float s = sigmaForType(5, 0.65f);
            ev.u.scalar = std::max(0.0f, ev.u.scalar + nextGaussianLocked(s));
            break;
        }
        default:
            break;
    }
}

void hookedPostEvents(void* cbThis, const EventVector* events, void* wakelock) {
    if (events != nullptr && events->begin != nullptr && events->end > events->begin) {
        const size_t count = static_cast<size_t>(events->end - events->begin);
        if (count <= 1024) {
            for (size_t i = 0; i < count; ++i) {
                events->begin[i].sensorHandle =
                    translateOrigToExternalHandle(events->begin[i].sensorHandle);
                synthesizeMEMSPhysics(events->begin[i]);
            }
        }
    }
    if (gOrigPostEvents != nullptr) {
        gOrigPostEvents(cbThis, events, wakelock);
    }
}

HidlReturn40 hookedActivate(void* self, int32_t sensorHandle, bool enabled) {
    return gOrigActivate(self, translateExternalToOrigHandle(sensorHandle), enabled);
}

HidlReturn40 hookedBatch(void* self, int32_t sensorHandle, int64_t samplingPeriodNs, int64_t maxReportLatencyNs) {
    return gOrigBatch(self, translateExternalToOrigHandle(sensorHandle), samplingPeriodNs, maxReportLatencyNs);
}

HidlReturn40 hookedFlush(void* self, int32_t sensorHandle) {
    return gOrigFlush(self, translateExternalToOrigHandle(sensorHandle));
}

HidlReturn40 hookedInjectData(void* self, const SensorsV21Event* event) {
    if (event == nullptr) {
        return gOrigInjectData(self, event);
    }
    SensorsV21Event copy = *event;
    copy.sensorHandle = translateExternalToOrigHandle(copy.sensorHandle);
    return gOrigInjectData(self, &copy);
}

HidlReturn40 hookedInitialize(void* self, void* spCallback) {
    if (!gCallbackPatched && spCallback != nullptr) {
        void* cbPtr = *reinterpret_cast<void* const*>(spCallback);
        if (cbPtr != nullptr) {
            void** cbVtable = *reinterpret_cast<void***>(cbPtr);
            if (cbVtable != nullptr) {
                void** postEventsSlot = &cbVtable[16];
                void* origFn = *postEventsSlot;
                if (origFn != nullptr && origFn != reinterpret_cast<void*>(&hookedPostEvents)) {
                    gOrigPostEvents = reinterpret_cast<PFN_PostEvents>(origFn);
                    if (patchFunctionPointerSlot(postEventsSlot, reinterpret_cast<void*>(&hookedPostEvents))) {
                        gCallbackPatched = true;
                    } else {
                        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching callback vtable[16]");
                    }
                }
            }
        }
    }
    return gOrigInitialize(self, spCallback);
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
void* sensorsHalGetSubHal_2_1(uint32_t* version) {
    std::string resolvedBackendPath;
    Dl_info selfInfo {};
    if (dladdr(reinterpret_cast<const void*>(&sensorsHalGetSubHal_2_1), &selfInfo) != 0 &&
        selfInfo.dli_fname != nullptr) {
        std::string selfPath(selfInfo.dli_fname);
        if (selfPath.size() > 3 && selfPath.compare(selfPath.size() - 3, 3, ".so") == 0) {
            std::string sibling = selfPath.substr(0, selfPath.size() - 3) + "_hw.so";
            if (access(sibling.c_str(), R_OK) == 0) {
                resolvedBackendPath = sibling;
            }
        }
    }
    if (resolvedBackendPath.empty()) {
        for (const char* candidate : kBackendSensorsSubHalCandidates) {
            if (access(candidate, R_OK) == 0) {
                resolvedBackendPath = candidate;
                break;
            }
        }
    }
    if (resolvedBackendPath.empty()) {
        resolvedBackendPath = kBackendSensorsSubHalCandidates[0];
    }

    void* realHandle = dlopen(resolvedBackendPath.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (realHandle == nullptr) {
        __android_log_print(
            ANDROID_LOG_ERROR,
            kLogTag,
            "dlopen(%s) failed: %s",
            resolvedBackendPath.c_str(),
            dlerror()
        );
        return nullptr;
    }

    auto realGetSubHal = reinterpret_cast<PFN_GetSubHal21>(dlsym(realHandle, "sensorsHalGetSubHal_2_1"));
    if (realGetSubHal == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "dlsym(sensorsHalGetSubHal_2_1) failed: %s", dlerror());
        return nullptr;
    }

    void* subhal = realGetSubHal(version);
    if (subhal == nullptr) {
        return nullptr;
    }

    patchSensorInfoTable(realHandle);

    void* realInitSym = resolveSensorBackendSym(realHandle, kInitializeSymbolAdreno, kInitializeSymbolMali, kInitializeSymbolLegacy);
    void* realActivateSym = resolveSensorBackendSym(realHandle, kActivateSymbolAdreno, kActivateSymbolMali, kActivateSymbolLegacy);
    void* realBatchSym = resolveSensorBackendSym(realHandle, kBatchSymbolAdreno, kBatchSymbolMali, kBatchSymbolLegacy);
    void* realFlushSym = resolveSensorBackendSym(realHandle, kFlushSymbolAdreno, kFlushSymbolMali, kFlushSymbolLegacy);
    void* realInjectSym = resolveSensorBackendSym(realHandle, kInjectDataSymbolAdreno, kInjectDataSymbolMali, kInjectDataSymbolLegacy);
    void** vtable = *reinterpret_cast<void***>(subhal);
    if (vtable != nullptr) {
        for (int i = 0; i < 48; ++i) {
            if (realInitSym != nullptr && gOrigInitialize == nullptr && vtable[i] == realInitSym) {
                gOrigInitialize = reinterpret_cast<PFN_Initialize>(realInitSym);
                if (!patchFunctionPointerSlot(&vtable[i], reinterpret_cast<void*>(&hookedInitialize))) {
                    __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching subhal init vtable[%d]", i);
                }
            } else if (realActivateSym != nullptr && gOrigActivate == nullptr && vtable[i] == realActivateSym) {
                gOrigActivate = reinterpret_cast<PFN_Activate>(realActivateSym);
                if (!patchFunctionPointerSlot(&vtable[i], reinterpret_cast<void*>(&hookedActivate))) {
                    __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching subhal activate vtable[%d]", i);
                }
            } else if (realBatchSym != nullptr && gOrigBatch == nullptr && vtable[i] == realBatchSym) {
                gOrigBatch = reinterpret_cast<PFN_Batch>(realBatchSym);
                if (!patchFunctionPointerSlot(&vtable[i], reinterpret_cast<void*>(&hookedBatch))) {
                    __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching subhal batch vtable[%d]", i);
                }
            } else if (realFlushSym != nullptr && gOrigFlush == nullptr && vtable[i] == realFlushSym) {
                gOrigFlush = reinterpret_cast<PFN_Flush>(realFlushSym);
                if (!patchFunctionPointerSlot(&vtable[i], reinterpret_cast<void*>(&hookedFlush))) {
                    __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching subhal flush vtable[%d]", i);
                }
            } else if (realInjectSym != nullptr && gOrigInjectData == nullptr && vtable[i] == realInjectSym) {
                gOrigInjectData = reinterpret_cast<PFN_InjectData>(realInjectSym);
                if (!patchFunctionPointerSlot(&vtable[i], reinterpret_cast<void*>(&hookedInjectData))) {
                    __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed patching subhal inject vtable[%d]", i);
                }
            }
        }
    }

    return subhal;
}

}  // extern "C"
