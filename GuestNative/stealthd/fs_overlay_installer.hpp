#pragma once

#include "device_pipe_cloaker.hpp"
#include "hal_binary_hardener.hpp"
#include "kernel_module_patcher.hpp"
#include "sysfs_hardware_spoofer.hpp"

#include <string>

namespace maddroid {

struct FSOverlayResult {
    bool gpuSpoofConfigInstalled = false;
    bool telephonySpoofConfigInstalled = false;
    bool networkSpoofConfigInstalled = false;
    bool vendorEGLMounted = false;
    bool vendorHWMounted = false;
    bool vendorRILMounted = false;
    int sensorPatchesApplied = 0;
    bool vendorPermissionsMounted = false;
    bool productOverlayMounted = false;
    int emulatorOverlaysRemoved = 0;
    int emulatorPrivAppsRemoved = 0;
    DevicePipeCloakResult pipeCloak {};
    HALHardeningResult halHardening {};
    KernelModulePatchResult kernelModules {};
    SysfsHardwareSpoofResult sysfsSpoof {};
};

bool installDeepFSOverlays(
    const std::string& sourceDir,
    const std::string& filePrefix,
    const std::string& level,
    FSOverlayResult& result,
    std::string& error
);

}  // namespace maddroid
