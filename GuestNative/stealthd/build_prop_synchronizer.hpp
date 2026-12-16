#pragma once

#include <map>
#include <string>

namespace maddroid {

bool loadPropsMapFromEnvFile(
    const std::string& propsEnvPath,
    std::map<std::string, std::string>& outProps,
    std::string& error
);

// Produces a synchronized copy of an existing partition build.prop at destPath,
// replacing every property present in targetProps and stripping emulator/sdk_gphone lines.
bool writeSynchronizedBuildProp(
    const std::string& sourcePropPath,
    const std::string& destPropPath,
    const std::map<std::string, std::string>& targetProps,
    const char* selinuxContext,
    std::string& error
);

}  // namespace maddroid
