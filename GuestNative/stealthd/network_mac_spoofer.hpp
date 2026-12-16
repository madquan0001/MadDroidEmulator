#pragma once

#include <string>

namespace maddroid {

struct NetworkMACResult {
    bool applied = false;
    bool alreadyMatched = false;
    std::string interfaceName;
    std::string previousMAC;
    std::string activeMAC;
};

bool applyWifiHardwareMAC(
    const std::string& networkConfigPath,
    NetworkMACResult& result,
    std::string& error
);

}  // namespace maddroid
