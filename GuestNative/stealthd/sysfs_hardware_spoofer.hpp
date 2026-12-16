#pragma once

#include <string>
#include <vector>

namespace maddroid {

struct SpoofedCoreSpec {
    int coreIndex = 0;
    std::string midrHex;
    std::string compatible;
    std::string capacity;
    std::string minFreqKHz;
    std::string curFreqKHz;
    std::string maxFreqKHz;
    std::string availFreqsKHz;
    int clusterId = 0;
    std::string relatedCpus;
    std::string scalingDriver;
};

struct SysfsHardwareSpoofResult {
    int cpuMidrMounted = 0;
    int cpuFreqMounted = 0;
    int batteryNodesMounted = 0;
    bool zramSwapActivated = false;
};

bool spoofHardwareSysfs(
    const std::vector<SpoofedCoreSpec>& coreSpecs,
    SysfsHardwareSpoofResult& result,
    std::string& error
);

}  // namespace maddroid
