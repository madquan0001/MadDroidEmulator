#pragma once

#include <sys/types.h>

#include <set>
#include <string>
#include <utility>
#include <vector>

namespace maddroid {

constexpr const char* kRuntimeDir = "/dev/.qti_ipc";
constexpr const char* kOverlayMountRoot = "/mnt/.ovl";
constexpr const char* kCtxSystemFile = "u:object_r:system_file:s0";
constexpr const char* kCtxSameProcessHal = "u:object_r:same_process_hal_file:s0";
constexpr const char* kCtxVendorFile = "u:object_r:vendor_file:s0";
constexpr const char* kCtxVendorConfigs = "u:object_r:vendor_configs_file:s0";
constexpr const char* kCtxVendorOverlay = "u:object_r:vendor_overlay_file:s0";

bool pathExists(const std::string& path);
bool isMountPointActive(const std::string& mountPoint);
bool isOverlayActiveOn(const std::string& mountPoint);
void applySELinuxContext(const std::string& path, const char* context);
void cloneSELinuxContext(const std::string& src, const std::string& dst, const char* fallbackCtx);
void normalizeAOSPFileTimestamp(const std::string& path);
bool ensureDir(const std::string& path, mode_t mode, const char* selinuxCtx);
bool ensureOverlayDirMirror(const std::string& origDir, const std::string& upperDir, const char* fallbackCtx);
bool createOverlayWhiteout(const std::string& whiteoutPath, std::string& error);
bool mountOverlayFS(
    const std::string& targetMount,
    const std::string& upperDir,
    const std::string& workDir,
    std::string& error
);

bool copySingleFile(
    const std::string& src,
    const std::string& dst,
    mode_t mode,
    const char* explicitSELinuxCtx,
    std::string& error
);

bool copyDirectoryTreeFiltered(
    const std::string& srcDir,
    const std::string& dstDir,
    const std::set<std::string>& excludedNames,
    const char* fallbackSELinuxCtx,
    int& excludedCount,
    std::string& error
);

bool isELFBinary(const std::string& filePath);
bool fileContainsSubstring(const std::string& filePath, const std::string& needle);

bool patchNullTerminatedStringsInPlace(
    const std::string& filePath,
    const std::vector<std::pair<std::string, std::string>>& replacements,
    int& totalPatched,
    std::string& error
);

}  // namespace maddroid
