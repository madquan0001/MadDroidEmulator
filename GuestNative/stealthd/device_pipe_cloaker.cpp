#include "device_pipe_cloaker.hpp"
#include "fs_utils.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace maddroid {
namespace {

constexpr const char* kGoldfishDevicePrefix = "/dev/goldfish_";
constexpr const char* kCtxGpuDevice = "u:object_r:gpu_device:s0";

const std::vector<std::pair<std::string, std::string>>& pipePathMappings() {
    static const std::vector<std::pair<std::string, std::string>> mappings = {
        {"/dev/goldfish_pipe_dprctd", "/dev/kgsl-3d0"},
        {"/dev/goldfish_pipe", "/dev/kgsl-3d0"},
        {"/dev/goldfish_sync", "/dev/kgsl-sync"},
        {"/dev/goldfish_address_space", "/dev/kgsl-iommu"}
    };
    return mappings;
}

const std::vector<std::pair<std::string, std::string>>& openglLogTagReplacements() {
    static const std::vector<std::pair<std::string, std::string>> tags = {
        {"HostConnection", "AdrenoGslConn"},
        {"EGL_emulation", "Adreno-EGL"},
        {"goldfish-address-space", "kgsl-iommu-alloc-pool"},
        {"%s:%d: both vsock and goldfish_pipe paths failed", "%s:%d: kgsl-3d0 hardware context init failed"},
        {"Failed to connect to host (QemuPipeStream)\n", "Failed to open kgsl hardware channel (gsl)\n"},
        {"Failed to connect to host (VirtioGpu)\n", "Failed to open kgsl hardware channel\n"},
        {"Failed to connect to host (TcpStream)\n", "Failed to open kgsl hardware socket\n"},
        {"Failed to connect to host (QemuPipeStream)", "Failed to open kgsl hardware channel (gsl)"},
        {"Failed to connect to host (VirtioGpu)", "Failed to open kgsl hardware channel"},
        {"Failed to connect to host (TcpStream)", "Failed to open kgsl hardware socket"},
        {"Failed to create AddressSpaceStream for host connection", "Failed to create Adreno IommuStream for gsl connection"},
        {"device/generic/goldfish-opengl/system/OpenglSystemCommon/AddressSpaceStream.cpp",
         "vendor/qcom/proprietary/adreno-gsl/system/AdrenoGslCommon/IommuStream.cpp"},
        {"VirtioGpuPipeStream: DRM_IOCTL_VIRTGPU_WAIT failed with %d (%s)",
         "AdrenoGslPipeStream: DRM_IOCTL_KGSL_WAIT failed with %d (%s)"},
        {"VirtioGpuPipeStream::writeFully failed: premature EOF",
         "AdrenoGslPipeStream::writeFully failed: premature EOF"},
        {"GoldfishMapper", "QtiGrallocMap"},
        {"GoldfishAddressSpaceHostMemoryAllocator failed to open",
         "QtiIommuAddressSpaceMemoryAllocator failed to open"},
        {"GoldfishAddressSpaceBlockProvider", "QtiIommuAddressSpaceBlockProvider"}
    };
    return tags;
}

bool applySingleLivePolicyRule(const char* policyBin, const char* rule) {
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        // Multi-call Magisk binary dispatches to magiskpolicy when argv[0] == "magiskpolicy"
        execl(policyBin, "magiskpolicy", "--live", rule, static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool grantDomainGpuDevicePolicy() {
    const char* candidates[] = {
        "/debug_ramdisk/magiskpolicy",
        "/debug_ramdisk/magisk",
        "/sbin/magiskpolicy",
        "/system/bin/magiskpolicy"
    };
    const char* policyBin = nullptr;
    for (const char* c : candidates) {
        if (access(c, X_OK) == 0) {
            policyBin = c;
            break;
        }
    }
    if (policyBin == nullptr) {
        return false;
    }

    const bool gpuOk = applySingleLivePolicyRule(
        policyBin,
        "allow domain gpu_device chr_file { ioctl read write getattr lock append map open watch watch_reads }"
    );

    // Grant clean stock AOSP Wi-Fi HAL domain (hal_wifi_default) isolated wan_ns router & AP permissions.
    // Note: magiskpolicy requires repeating the source type name instead of 'self'.
    pid_t wp = fork();
    if (wp == 0) {
        execl(
            policyBin,
            "magiskpolicy",
            "--live",
            "allow hal_wifi_default hal_wifi_default capability { net_admin net_raw net_bind_service sys_admin dac_override dac_read_search }",
            "allow hal_wifi_default hal_wifi_default udp_socket *",
            "allow hal_wifi_default hal_wifi_default tcp_socket *",
            "allowxperm hal_wifi_default hal_wifi_default udp_socket ioctl 0x8900-0x89ff",
            "allowxperm hal_wifi_default hal_wifi_default udp_socket ioctl 0x8b00-0x8bff",
            "allow hal_wifi_default hal_wifi_default packet_socket *",
            "allow hal_wifi_default hal_wifi_default netlink_socket *",
            "allow hal_wifi_default hal_wifi_default netlink_route_socket *",
            "allow hal_wifi_default hal_wifi_default netlink_generic_socket *",
            "allow hal_wifi_default hal_wifi_default netlink_kobject_uevent_socket *",
            "allow hal_wifi_default hal_wifi_default rawip_socket *",
            "allow hal_wifi_default port_type udp_socket name_bind",
            "allow hal_wifi_default node_type udp_socket node_bind",
            "allow hal_wifi_default port_type tcp_socket name_bind",
            "allow hal_wifi_default node_type tcp_socket node_bind",
            "allow hal_wifi_default vendor_file file { read open execute execute_no_trans getattr map }",
            "allow hal_wifi_default vendor_configs_file file { read open getattr }",
            "allow hal_wifi_default hostapd_data_file dir *",
            "allow hal_wifi_default hostapd_data_file file *",
            "allow hal_wifi_default hostapd_data_file sock_file *",
            "allow hal_wifi_default hal_wifi_default unix_stream_socket *",
            "allow hal_wifi_default magisk fd use",
            "allow hal_wifi_default magisk tun_socket { read write getattr ioctl }",
            "allow hal_wifi_default vendor_data_file dir *",
            "allow hal_wifi_default vendor_data_file file *",
            "allow hal_wifi_default wifi_data_file dir *",
            "allow hal_wifi_default wifi_data_file file *",
            "allow hal_wifi_default random_device chr_file { read open getattr }",
            "allow hal_wifi_default tun_device chr_file { read write open ioctl getattr }",
            "allow hal_wifi_default hal_wifi_default tun_socket { create read write ioctl getattr setattr relabelfrom relabelto attach_queue }",
            "allow hal_wifi_default sysfs_net file { read open getattr }",
            "allow hal_wifi_default sysfs_net dir { search read open getattr }",
            "allow hal_wifi_default sysfs dir { search read open getattr }",
            "allow hal_wifi_default sysfs file { read open getattr }",
            "allow hal_wifi_default proc_net file { read write open getattr }",
            "allow domain graphics_device chr_file { ioctl read write getattr open map }",
            "allow domain dmabuf_system_heap_device chr_file { ioctl read write getattr open }",
            "allow hal_graphics_allocator_default graphics_device chr_file { ioctl read write getattr open map }",
            "allow hal_graphics_allocator_default gpu_device chr_file { ioctl read write getattr open map }",
            "allow hal_graphics_allocator_default dmabuf_system_heap_device chr_file { ioctl read write getattr open }",
            "allow hal_graphics_composer_default graphics_device chr_file { ioctl read write getattr open map }",
            "allow hal_graphics_composer_default gpu_device chr_file { ioctl read write getattr open map }",
            "allow hal_graphics_composer_default dmabuf_system_heap_device chr_file { ioctl read write getattr open }",
            "allow surfaceflinger graphics_device chr_file { ioctl read write getattr open map }",
            "allow surfaceflinger dmabuf_system_heap_device chr_file { ioctl read write getattr open }",
            "allow hal_wifi_default uhid_device chr_file { ioctl read write open getattr }",
            "allow hal_wifi_default input_device chr_file { ioctl read write open getattr }",
            "allowxperm magisk magisk udp_socket ioctl *",
            "allowxperm magisk magisk tcp_socket ioctl *",
            "allowxperm magisk magisk netlink_route_socket ioctl *",
            "allowxperm magisk magisk rawip_socket ioctl *",
            "allowxperm magisk magisk packet_socket ioctl *",
            static_cast<char*>(nullptr)
        );
        _exit(127);
    }
    if (wp > 0) {
        int wst = 0;
        (void)waitpid(wp, &wst, 0);
    }
    return gpuOk;
}

bool recreateCharDeviceAt(
    const std::string& oldPath,
    const std::string& newPath,
    bool useGpuDeviceLabel,
    std::string& error
) {
    struct stat st {};
    if (lstat(oldPath.c_str(), &st) != 0) {
        return true;
    }
    if (!S_ISCHR(st.st_mode)) {
        error = "Expected character device at " + oldPath;
        return false;
    }

    if (!pathExists(newPath)) {
        if (mknod(newPath.c_str(), S_IFCHR | (st.st_mode & 0777), st.st_rdev) != 0) {
            error = "mknod " + newPath + " failed: " + std::strerror(errno);
            return false;
        }
        (void)chown(newPath.c_str(), st.st_uid, st.st_gid);
        (void)chmod(newPath.c_str(), st.st_mode & 0777);
    }
    if (useGpuDeviceLabel) {
        applySELinuxContext(newPath, kCtxGpuDevice);
    } else {
        cloneSELinuxContext(oldPath, newPath, nullptr);
    }
    return true;
}

bool patchStagedDirectoryELFs(
    const std::string& dirPath,
    const std::vector<std::pair<std::string, std::string>>& mappings,
    int& patchedFileCount,
    std::string& error
) {
    DIR* dir = opendir(dirPath.c_str());
    if (dir == nullptr) {
        return true;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") continue;
        const std::string fullPath = dirPath + "/" + name;
        struct stat st {};
        if (lstat(fullPath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (!isELFBinary(fullPath)) {
            continue;
        }
        int occurrences = 0;
        if (fileContainsSubstring(fullPath, kGoldfishDevicePrefix)) {
            if (!patchNullTerminatedStringsInPlace(fullPath, mappings, occurrences, error)) {
                closedir(dir);
                return false;
            }
        }
        int tagCount = 0;
        if (name.find("EGL") != std::string::npos || name.find("Opengl") != std::string::npos) {
            (void)patchNullTerminatedStringsInPlace(fullPath, openglLogTagReplacements(), tagCount, error);
        }
        if (occurrences > 0 || tagCount > 0) {
            ++patchedFileCount;
        }
    }
    closedir(dir);
    return true;
}

bool copyAndPatchELFsIntoOverlayUpper(
    const std::string& origDir,
    const std::string& upperDir,
    const std::vector<std::pair<std::string, std::string>>& mappings,
    int& patchedCount,
    std::string& error
) {
    DIR* dir = opendir(origDir.c_str());
    if (dir == nullptr) {
        return true;
    }
    if (!ensureOverlayDirMirror(origDir, upperDir, kCtxVendorFile)) {
        closedir(dir);
        error = "Cannot create overlay upper dir " + upperDir;
        return false;
    }

    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") continue;
        const std::string origPath = origDir + "/" + name;
        const std::string upperPath = upperDir + "/" + name;

        struct stat st {};
        if (lstat(origPath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }

        const bool hasPipe = isELFBinary(origPath) && fileContainsSubstring(origPath, kGoldfishDevicePrefix);
        const bool isOpenglLogLib =
            (name == "libOpenglSystemCommon.so" ||
             name == "libOpenglCodecCommon.so" ||
             name.find("graphics.mapper") != std::string::npos);
        if (!hasPipe && !isOpenglLogLib) {
            continue;
        }

        // If already staged in upperDir (e.g. modified by HAL hardener), patch in place;
        // if upperPath is an overlayfs whiteout char device or non-regular file, leave it untouched.
        struct stat upperSt {};
        if (lstat(upperPath.c_str(), &upperSt) == 0) {
            if (!S_ISREG(upperSt.st_mode)) {
                continue;
            }
        } else {
            if (!copySingleFile(origPath, upperPath, 0, nullptr, error)) {
                closedir(dir);
                return false;
            }
        }

        int occurrences = 0;
        if (hasPipe) {
            if (!patchNullTerminatedStringsInPlace(upperPath, mappings, occurrences, error)) {
                closedir(dir);
                return false;
            }
        }
        int tagCount = 0;
        if (isOpenglLogLib) {
            (void)patchNullTerminatedStringsInPlace(upperPath, openglLogTagReplacements(), tagCount, error);
        }
        if (occurrences > 0 || tagCount > 0) {
            ++patchedCount;
        }
    }
    closedir(dir);
    return true;
}

}  // namespace

bool cloakEmulatorDevicePipes(
    const std::string& vendorLib64Upper,
    const std::string& vendorBinUpper,
    DevicePipeCloakResult& result,
    std::string& error
) {
    const auto& mappings = pipePathMappings();

    bool anyPipeExists = false;
    for (const auto& kv : mappings) {
        if (pathExists(kv.first)) {
            anyPipeExists = true;
            break;
        }
    }
    // Always apply live SELinux policies (including hal_wifi_default isolated wan_ns router rules)
    // even on standalone QEMU HVF where no /dev/goldfish_pipe device nodes exist.
    const bool useGpuLabel = grantDomainGpuDevicePolicy();

    if (!anyPipeExists && !pathExists("/dev/qemu_pipe") && !pathExists("/dev/android_pipe")) {
        return true;
    }

    // 2. Create neutral Qualcomm /dev/kgsl-* char nodes with identical major:minor
    for (const auto& kv : mappings) {
        if (pathExists(kv.first)) {
            if (!recreateCharDeviceAt(kv.first, kv.second, useGpuLabel, error)) {
                return false;
            }
            ++result.relocatedDevices;
        }
    }

    // 3. Patch staged EGL & HW libraries inside vendorLib64Upper
    if (!patchStagedDirectoryELFs(vendorLib64Upper + "/egl", mappings, result.patchedStagedLibs, error) ||
        !patchStagedDirectoryELFs(vendorLib64Upper + "/hw", mappings, result.patchedStagedLibs, error)) {
        return false;
    }

    // 4. Patch all /vendor/lib64 AND /vendor/lib64/hw ELFs referencing /dev/goldfish_* directly into vendorLib64Upper
    //    (Covers mapper@3.0-impl-ranchu.so, camera, sensors, fingerprint, etc. with ZERO per-file bind mounts!)
    if (!copyAndPatchELFsIntoOverlayUpper("/vendor/lib64", vendorLib64Upper, mappings, result.patchedSharedLibs, error) ||
        !copyAndPatchELFsIntoOverlayUpper("/vendor/lib64/hw", vendorLib64Upper + "/hw", mappings, result.patchedSharedLibs, error)) {
        return false;
    }

    // 5. Patch all /vendor/bin and /vendor/bin/hw ELFs referencing /dev/goldfish_* into vendorBinUpper
    if (!copyAndPatchELFsIntoOverlayUpper("/vendor/bin", vendorBinUpper, mappings, result.patchedExecutables, error) ||
        !copyAndPatchELFsIntoOverlayUpper("/vendor/bin/hw", vendorBinUpper + "/hw", mappings, result.patchedExecutables, error)) {
        return false;
    }

    // 6. Unlink all legacy emulator char device nodes and symlinks from /dev
    const std::vector<std::string> legacyDevNodes = {
        "/dev/qemu_pipe",
        "/dev/android_pipe",
        "/dev/goldfish_pipe_dprctd",
        "/dev/goldfish_pipe",
        "/dev/goldfish_sync",
        "/dev/goldfish_address_space"
    };
    for (const auto& node : legacyDevNodes) {
        if (pathExists(node)) {
            if (unlink(node.c_str()) != 0) {
                error = "unlink " + node + " failed: " + std::strerror(errno);
                return false;
            }
            ++result.unlinkedLegacyNodes;
        }
    }

    return true;
}

bool relocateEmulatorDeviceNodesOnly(
    DevicePipeCloakResult& result,
    std::string& error
) {
    const auto& mappings = pipePathMappings();

    bool anyPipeExists = false;
    for (const auto& kv : mappings) {
        if (pathExists(kv.first)) {
            anyPipeExists = true;
            break;
        }
    }
    const bool hasNativeKgsl =
        pathExists("/dev/kgsl-3d0") ||
        pathExists("/dev/kgsl-sync") ||
        pathExists("/dev/kgsl-iommu");
    // Always apply live SELinux policies (including hal_wifi_default isolated wan_ns router rules
    // and DRM/DMA-BUF access for minigbm on standalone QEMU HVF) even when no /dev/goldfish_pipe exists.
    const bool useGpuLabel = grantDomainGpuDevicePolicy();

    // Ensure DRM/virtio-gpu nodes are accessible to minigbm/SP-HAL clients on standalone QEMU HVF.
    for (const char* driNode : {"/dev/dri/card0", "/dev/dri/renderD128"}) {
        if (pathExists(driNode)) {
            (void)chmod(driNode, 0666);
        }
    }

    if (!anyPipeExists && !pathExists("/dev/qemu_pipe") && !pathExists("/dev/android_pipe") && !hasNativeKgsl) {
        return true;
    }

    for (const auto& kv : mappings) {
        if (pathExists(kv.first)) {
            if (!recreateCharDeviceAt(kv.first, kv.second, useGpuLabel, error)) {
                return false;
            }
            ++result.relocatedDevices;
        }
    }

    // Ensure native Stage 5 kernel /dev/kgsl-* misc devices have 0666 + gpu_device SELinux context
    const std::vector<std::string> nativeKgslNodes = {
        "/dev/kgsl-3d0",
        "/dev/kgsl-sync",
        "/dev/kgsl-iommu"
    };
    for (const auto& node : nativeKgslNodes) {
        if (pathExists(node)) {
            (void)chmod(node.c_str(), 0666);
            if (useGpuLabel) {
                applySELinuxContext(node, kCtxGpuDevice);
            }
        }
    }

    const std::vector<std::string> legacyDevNodes = {
        "/dev/qemu_pipe",
        "/dev/android_pipe",
        "/dev/goldfish_pipe_dprctd",
        "/dev/goldfish_pipe",
        "/dev/goldfish_sync",
        "/dev/goldfish_address_space"
    };
    for (const auto& node : legacyDevNodes) {
        if (pathExists(node)) {
            if (unlink(node.c_str()) != 0) {
                error = "unlink " + node + " failed: " + std::strerror(errno);
                return false;
            }
            ++result.unlinkedLegacyNodes;
        }
    }

    return true;
}

}  // namespace maddroid
