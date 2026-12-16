#pragma once

#include <string>

namespace maddroid {

struct DevicePipeCloakResult {
    int relocatedDevices = 0;
    int patchedStagedLibs = 0;
    int patchedSharedLibs = 0;
    int patchedExecutables = 0;
    int unlinkedLegacyNodes = 0;
};

bool cloakEmulatorDevicePipes(
    const std::string& vendorLib64Upper,
    const std::string& vendorBinUpper,
    DevicePipeCloakResult& result,
    std::string& error
);

bool relocateEmulatorDeviceNodesOnly(
    DevicePipeCloakResult& result,
    std::string& error
);

}  // namespace maddroid
