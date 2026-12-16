#include "build_prop_synchronizer.hpp"
#include "fs_utils.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace maddroid {
namespace {

std::string toLowerASCII(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool containsBannedBuildPropToken(const std::string& line) {
    const std::string lower = toLowerASCII(line);
    const char* banned[] = {
        "sdk_gphone",
        "emulator64",
        "emu64a",
        "generic_arm64",
        "ranchu",
        "goldfish",
        "qemu",
        "virtio",
        "cuttlefish",
        "maddroid",
        "gsi_",
        "# gsi",
        " gsi ",
        "out/target/product/",
        "build/make/target/board/",
        "todo(b/",
        "tinyalsa.",
        "persist.sys.disable_rescue"
    };
    for (const char* tok : banned) {
        if (lower.find(tok) != std::string::npos) {
            return true;
        }
    }
    return false;
}

}  // namespace

bool loadPropsMapFromEnvFile(
    const std::string& propsEnvPath,
    std::map<std::string, std::string>& outProps,
    std::string& error
) {
    std::ifstream in(propsEnvPath);
    if (!in.is_open()) {
        error = "Cannot open props env file: " + propsEnvPath;
        return false;
    }
    outProps.clear();
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        std::string key = line.substr(0, eq);
        std::string value = line.substr(eq + 1);
        outProps[key] = value;
    }
    return true;
}

bool writeSynchronizedBuildProp(
    const std::string& sourcePropPath,
    const std::string& destPropPath,
    const std::map<std::string, std::string>& targetProps,
    const char* selinuxContext,
    std::string& error
) {
    if (!pathExists(sourcePropPath)) {
        return true;
    }
    std::ifstream in(sourcePropPath);
    if (!in.is_open()) {
        error = "Cannot read partition build.prop: " + sourcePropPath;
        return false;
    }

    std::ostringstream outBuf;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') {
            if (!containsBannedBuildPropToken(line)) {
                outBuf << line << "\n";
            }
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) {
            continue;
        }
        const std::string key = line.substr(0, eq);
        auto it = targetProps.find(key);
        if (it != targetProps.end()) {
            if (!it->second.empty()) {
                outBuf << key << "=" << it->second << "\n";
            }
            continue;
        }
        if (key == "ro.build.characteristics") {
            outBuf << "ro.build.characteristics=phone\n";
            continue;
        }
        if (key == "ro.bionic.2nd_cpu_variant" && line.find("=generic") != std::string::npos) {
            continue;
        }
        if (key == "ro.boot.vendor.overlay.theme") {
            std::string cleaned = line;
            const std::string badTheme = ";com.google.android.systemui.gxoverlay";
            size_t pos = cleaned.find(badTheme);
            if (pos != std::string::npos) {
                cleaned.erase(pos, badTheme.size());
            }
            outBuf << cleaned << "\n";
            continue;
        }
        if (containsBannedBuildPropToken(line)) {
            continue;
        }
        outBuf << line << "\n";
    }
    in.close();

    std::ofstream out(destPropPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write synchronized build.prop: " + destPropPath;
        return false;
    }
    const std::string body = outBuf.str();
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    out.close();
    if (!out) {
        error = "Failed flushing synchronized build.prop: " + destPropPath;
        return false;
    }

    (void)chown(destPropPath.c_str(), 0, 0);
    (void)chmod(destPropPath.c_str(), 0644);
    if (selinuxContext != nullptr) {
        applySELinuxContext(destPropPath, selinuxContext);
    } else {
        cloneSELinuxContext(sourcePropPath, destPropPath, kCtxSystemFile);
    }
    normalizeAOSPFileTimestamp(destPropPath);
    return true;
}

}  // namespace maddroid
