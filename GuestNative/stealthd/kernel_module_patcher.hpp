#pragma once

#include <cstdint>
#include <string>

namespace maddroid {

struct KernelModulePatchConfig {
    std::string touchDeviceName = "sec_touchscreen";
    uint16_t touchVendorID = 0x04e8;
    uint32_t batteryCapacityMah = 5000;
    uint32_t batteryNominalMv = 4185;
    uint32_t batteryNominalTempDeciC = 296;
};

struct KernelModulePatchResult {
    bool virtioInputReloaded = false;
    bool goldfishBatteryReloaded = false;
};

bool patchAndReloadKernelModules(
    const KernelModulePatchConfig& config,
    KernelModulePatchResult& result,
    std::string& error
);

}  // namespace maddroid
