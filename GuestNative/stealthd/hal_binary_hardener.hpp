#pragma once

#include <map>
#include <string>

namespace maddroid {

struct HALHardeningResult {
    bool displayEDIDPatched = false;
    bool soundTriggerPatched = false;
    bool allocatorPatched = false;
    bool thermalPatched = false;
    bool mediaCodecsCleaned = false;
    int vintfManifestsCleaned = 0;
};

bool hardenVendorHALBinaries(
    const std::string& vendorLib64Upper,
    const std::string& vendorBinUpper,
    const std::string& vendorEtcUpper,
    const std::map<std::string, std::string>& targetProps,
    HALHardeningResult& result,
    std::string& error
);

}  // namespace maddroid
