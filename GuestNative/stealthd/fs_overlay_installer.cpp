#include "fs_overlay_installer.hpp"
#include "build_prop_synchronizer.hpp"
#include "device_pipe_cloaker.hpp"
#include "fs_utils.hpp"
#include "hal_binary_hardener.hpp"
#include "kernel_module_patcher.hpp"
#include "sysfs_hardware_spoofer.hpp"
#include "../common/gpu_driver_desc.hpp"
#include "../common/json_kv.hpp"

#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace maddroid {
namespace {

struct ParsedSensorBundle {
    std::vector<std::pair<std::string, std::string>> binaryReplacements;
    std::vector<std::string> calibrationLines;
    std::vector<SpoofedCoreSpec> cpuCores;
    KernelModulePatchConfig koConfig {};
};

bool loadSensorSpoofBundle(
    const std::string& tsvPath,
    ParsedSensorBundle& out,
    std::string& error
) {
    std::ifstream in(tsvPath);
    if (!in.is_open()) {
        error = "Cannot open sensor spoof TSV at " + tsvPath;
        return false;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;

        if (line.rfind("#META\t", 0) == 0) {
            std::istringstream iss(line);
            std::string tag, kind, a, b, c;
            (void)std::getline(iss, tag, '\t');
            (void)std::getline(iss, kind, '\t');
            if (kind == "touch") {
                if (std::getline(iss, a, '\t') && !a.empty()) {
                    out.koConfig.touchDeviceName = a;
                }
                if (std::getline(iss, b, '\t') && !b.empty()) {
                    out.koConfig.touchVendorID = static_cast<uint16_t>(std::strtoul(b.c_str(), nullptr, 16));
                }
            } else if (kind == "battery") {
                if (std::getline(iss, a, '\t') && !a.empty()) {
                    out.koConfig.batteryCapacityMah = static_cast<uint32_t>(std::strtoul(a.c_str(), nullptr, 10));
                }
                if (std::getline(iss, b, '\t') && !b.empty()) {
                    out.koConfig.batteryNominalMv = static_cast<uint32_t>(std::strtoul(b.c_str(), nullptr, 10));
                }
                if (std::getline(iss, c, '\t') && !c.empty()) {
                    out.koConfig.batteryNominalTempDeciC = static_cast<uint32_t>(std::strtoul(c.c_str(), nullptr, 10));
                }
            }
            continue;
        }

        if (line.rfind("#CPU\t", 0) == 0) {
            std::istringstream iss(line);
            std::string tag, idxStr, midr, compat, cap, minF, curF, maxF, availF, clStr, relCpus, drv;
            if (std::getline(iss, tag, '\t') &&
                std::getline(iss, idxStr, '\t') &&
                std::getline(iss, midr, '\t') &&
                std::getline(iss, compat, '\t') &&
                std::getline(iss, cap, '\t') &&
                std::getline(iss, minF, '\t') &&
                std::getline(iss, curF, '\t') &&
                std::getline(iss, maxF, '\t') &&
                std::getline(iss, availF, '\t') &&
                std::getline(iss, clStr, '\t') &&
                std::getline(iss, relCpus, '\t') &&
                std::getline(iss, drv, '\t')) {
                SpoofedCoreSpec core {};
                core.coreIndex = std::atoi(idxStr.c_str());
                core.midrHex = midr;
                core.compatible = compat;
                core.capacity = cap;
                core.minFreqKHz = minF;
                core.curFreqKHz = curF;
                core.maxFreqKHz = maxF;
                core.availFreqsKHz = availF;
                core.clusterId = std::atoi(clStr.c_str());
                core.relatedCpus = relCpus;
                core.scalingDriver = drv;
                out.cpuCores.push_back(std::move(core));
            }
            continue;
        }

        if (line.rfind("#CAL\t", 0) == 0) {
            std::istringstream iss(line);
            std::string tag, typeStr, vendor, sigmaStr, baseStr;
            if (std::getline(iss, tag, '\t') &&
                std::getline(iss, typeStr, '\t') &&
                std::getline(iss, vendor, '\t') &&
                std::getline(iss, sigmaStr, '\t') &&
                std::getline(iss, baseStr, '\t')) {
                out.calibrationLines.push_back(typeStr + "|" + vendor + "|" + sigmaStr + "|" + baseStr);
            }
            continue;
        }

        size_t tab = line.find('\t');
        if (tab == std::string::npos || tab == 0) continue;
        out.binaryReplacements.emplace_back(line.substr(0, tab), line.substr(tab + 1));
    }
    return true;
}

bool writeBinaryGPUDriverDesc(
    const std::string& jsonPath,
    const std::string& dstBinPath,
    std::string& outDriverFamily,
    std::string& error
) {
    FlatJSONObject obj;
    if (!parseFlatJSONFile(jsonPath, obj, error)) {
        return false;
    }

    std::string glVendor, glRenderer, glVersion, glslVersion, eglVendor, vkName;
    qti_gpu::DriverDescriptor desc {};
    desc.magic = qti_gpu::kGpuDescMagic;
    desc.version = qti_gpu::kGpuDescVersion;

    if (!obj.requireString("glVendor", glVendor, error) ||
        !obj.requireString("glRenderer", glRenderer, error) ||
        !obj.requireString("glVersion", glVersion, error) ||
        !obj.requireString("glShadingLanguageVersion", glslVersion, error) ||
        !obj.requireString("eglVendor", eglVendor, error) ||
        !obj.requireUInt32("vulkanVendorID", desc.vulkanVendorID, error) ||
        !obj.requireUInt32("vulkanDeviceID", desc.vulkanDeviceID, error) ||
        !obj.requireUInt32("vulkanDriverVersion", desc.vulkanDriverVersion, error) ||
        !obj.requireUInt32("vulkanAPIVersion", desc.vulkanAPIVersion, error) ||
        !obj.requireString("vulkanDeviceName", vkName, error)) {
        return false;
    }

    std::strncpy(desc.glVendor, glVendor.c_str(), sizeof(desc.glVendor) - 1);
    std::strncpy(desc.glRenderer, glRenderer.c_str(), sizeof(desc.glRenderer) - 1);
    std::strncpy(desc.glVersion, glVersion.c_str(), sizeof(desc.glVersion) - 1);
    std::strncpy(desc.glslVersion, glslVersion.c_str(), sizeof(desc.glslVersion) - 1);
    std::strncpy(desc.eglVendor, eglVendor.c_str(), sizeof(desc.eglVendor) - 1);
    std::strncpy(desc.vulkanDeviceName, vkName.c_str(), sizeof(desc.vulkanDeviceName) - 1);

    outDriverFamily = (glVendor.find("ARM") != std::string::npos || glRenderer.find("Mali") != std::string::npos)
        ? "mali"
        : "adreno";

    qti_gpu::DriverDescriptor encoded = desc;
    qti_gpu::xorCodecDescriptorBytes(reinterpret_cast<uint8_t*>(&encoded), sizeof(encoded));

    std::ofstream out(dstBinPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write GPU driver descriptor binary at " + dstBinPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(&encoded), sizeof(encoded));
    out.close();
    if (!out) {
        error = "Failed flushing GPU driver descriptor binary at " + dstBinPath;
        return false;
    }
    (void)chown(dstBinPath.c_str(), 0, 0);
    (void)chmod(dstBinPath.c_str(), 0444);
    applySELinuxContext(dstBinPath, kCtxVendorConfigs);
    normalizeAOSPFileTimestamp(dstBinPath);
    return true;
}

bool rewriteTextFileFiltered(
    const std::string& srcPath,
    const std::string& dstPath,
    const std::vector<std::string>& dropLineSubstrings,
    const std::vector<std::pair<std::string, std::string>>& stringReplacements
) {
    std::ifstream in(srcPath);
    if (!in.is_open()) {
        return true;
    }
    std::ostringstream outBuf;
    std::string line;
    while (std::getline(in, line)) {
        bool drop = false;
        for (const auto& bad : dropLineSubstrings) {
            if (line.find(bad) != std::string::npos) {
                drop = true;
                break;
            }
        }
        if (drop) {
            continue;
        }
        for (const auto& rep : stringReplacements) {
            size_t pos = 0;
            while ((pos = line.find(rep.first, pos)) != std::string::npos) {
                line.replace(pos, rep.first.size(), rep.second);
                pos += rep.second.size();
            }
        }
        outBuf << line << "\n";
    }
    in.close();

    std::ofstream out(dstPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    const std::string content = outBuf.str();
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    (void)chown(dstPath.c_str(), 0, 0);
    (void)chmod(dstPath.c_str(), 0644);
    cloneSELinuxContext(srcPath, dstPath, kCtxVendorConfigs);
    normalizeAOSPFileTimestamp(dstPath);
    return true;
}

bool ensureOverlayTmpfs(std::string& error) {
    if (mkdir(kOverlayMountRoot, 0711) != 0 && errno != EEXIST) {
        error = "Cannot create " + std::string(kOverlayMountRoot) + ": " + std::strerror(errno);
        return false;
    }
    if (!isMountPointActive(kOverlayMountRoot)) {
        if (mount("tmpfs", kOverlayMountRoot, "tmpfs", 0, "mode=0711,size=128m") != 0) {
            error = "mount overlay backing tmpfs at " + std::string(kOverlayMountRoot) + " failed: " + std::strerror(errno);
            return false;
        }
    }
    (void)chown(kOverlayMountRoot, 0, 0);
    (void)chmod(kOverlayMountRoot, 0711);
    applySELinuxContext(kOverlayMountRoot, kCtxVendorFile);
    return true;
}

bool prepareVendorLib64Overlay(
    const std::string& sourceDir,
    const std::string& filePrefix,
    const std::string& driverFamily,
    const std::string& upperLib64,
    const ParsedSensorBundle& sensorBundle,
    const std::string& targetIMEI,
    int& sensorPatchesApplied,
    std::string& error
) {
    (void)filePrefix;
    if (!ensureOverlayDirMirror("/vendor/lib64", upperLib64, kCtxVendorFile) ||
        !ensureOverlayDirMirror("/vendor/lib64/egl", upperLib64 + "/egl", kCtxSameProcessHal) ||
        !ensureOverlayDirMirror("/vendor/lib64/hw", upperLib64 + "/hw", kCtxVendorFile)) {
        error = "Cannot mirror /vendor/lib64 subdirectories";
        return false;
    }

    // 1. Zero-emulation EGL / GLESv2 proxy stack (real files named *_adreno.so / *_qti_hw00.so,
    //    with whiteouts removing every *_emulation.so and *swiftshader* library from /vendor/lib64/egl)
    const std::string proxyGLES = sourceDir + "/libGLESv2_maddroid_proxy.so";
    const std::string proxyEGL = sourceDir + "/libEGL_maddroid_proxy.so";
    if (!pathExists(proxyGLES) || !pathExists(proxyEGL)) {
        error = "Missing GPU proxy binaries in " + sourceDir;
        return false;
    }

    const std::string upperEGL = upperLib64 + "/egl";
    const std::string origGLES = "/vendor/lib64/egl/libGLESv2_emulation.so";
    const std::string origEGL = "/vendor/lib64/egl/libEGL_emulation.so";
    const std::string origGLES1 = "/vendor/lib64/egl/libGLESv1_CM_emulation.so";

    if (pathExists(origGLES)) {
        const std::string realGLES = upperEGL + "/libGLESv2_qti_hw00.so";
        if (!copySingleFile(origGLES, realGLES, 0644, kCtxSameProcessHal, error)) return false;
        int n = 0;
        if (!patchNullTerminatedStringsInPlace(realGLES, {{"libGLESv2_emulation.so", "libGLESv2_qti_hw00.so"}}, n, error)) {
            return false;
        }
        if (!copySingleFile(proxyGLES, upperEGL + "/libGLESv2_" + driverFamily + ".so", 0644, kCtxSameProcessHal, error)) {
            return false;
        }
        if (!createOverlayWhiteout(upperEGL + "/libGLESv2_emulation.so", error)) return false;
    }

    if (pathExists(origEGL)) {
        const std::string realEGL = upperEGL + "/libEGL_qti_hw00.so";
        if (!copySingleFile(origEGL, realEGL, 0644, kCtxSameProcessHal, error)) return false;
        int n = 0;
        if (!patchNullTerminatedStringsInPlace(
                realEGL,
                {
                    {"libEGL_emulation.so", "libEGL_qti_hw00.so"},
                    {"libGLESv1_CM_emulation.so", "libGLESv1_CM_" + driverFamily + ".so"},
                    {"libGLESv1_CM_emulation", "libGLESv1_CM_" + driverFamily},
                    {"libGLESv2_emulation.so", "libGLESv2_qti_hw00.so"},
                    {"libGLESv2_emulation", "libGLESv2_qti_hw00"},
                    {"EGL_emulation", "Adreno-EGL"},
                    {"Google Android emulator",
                     (driverFamily == "mali") ? "ARM Mali GPU Driver" : "Qualcomm Adreno Driver"},
                    {"%s:%d: both vsock and goldfish_pipe paths failed", "%s:%d: kgsl-3d0 hardware context init failed"}
                },
                n,
                error)) {
            return false;
        }
        if (!copySingleFile(proxyEGL, upperEGL + "/libEGL_" + driverFamily + ".so", 0644, kCtxSameProcessHal, error)) {
            return false;
        }
        if (!createOverlayWhiteout(upperEGL + "/libEGL_emulation.so", error)) return false;
    }

    if (pathExists(origGLES1)) {
        const std::string renamedGLES1 = upperEGL + "/libGLESv1_CM_" + driverFamily + ".so";
        if (!copySingleFile(origGLES1, renamedGLES1, 0644, kCtxSameProcessHal, error)) return false;
        int n = 0;
        (void)patchNullTerminatedStringsInPlace(
            renamedGLES1,
            {{"libGLESv1_CM_emulation.so", "libGLESv1_CM_" + driverFamily + ".so"}},
            n,
            error
        );
        if (!createOverlayWhiteout(upperEGL + "/libGLESv1_CM_emulation.so", error)) return false;
    }

    DIR* eglDir = opendir("/vendor/lib64/egl");
    if (eglDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(eglDir)) != nullptr) {
            std::string name(e->d_name);
            if (name.find("swiftshader") != std::string::npos) {
                if (!createOverlayWhiteout(upperEGL + "/" + name, error)) {
                    closedir(eglDir);
                    return false;
                }
            }
        }
        closedir(eglDir);
    }

    // 2. Zero-ranchu Vulkan HAL proxy: vulkan.adreno.so -> vulkan.qti_hw.so + whiteout vulkan.ranchu.so
    const std::string upperHW = upperLib64 + "/hw";
    const std::string proxyVulkan = sourceDir + "/libvulkan_maddroid_hal.so";
    const std::string origVulkan = "/vendor/lib64/hw/vulkan.ranchu.so";
    if (!pathExists(proxyVulkan)) {
        error = "Missing Vulkan HAL proxy at " + proxyVulkan;
        return false;
    }
    if (pathExists(origVulkan)) {
        const std::string realVulkan = upperHW + "/vulkan.qti_hw.so";
        if (!copySingleFile(origVulkan, realVulkan, 0644, kCtxSameProcessHal, error)) return false;
        int vkN = 0;
        if (!patchNullTerminatedStringsInPlace(
                realVulkan,
                {
                    {"vulkan.ranchu.so", "vulkan.qti_hw.so"},
                    {"Goldfish Vulkan Driver",
                     (driverFamily == "mali") ? "ARM Mali Vulkan Driver" : "Qualcomm Adreno Driver"},
                    {"goldfish_vulkan::OpenDevice", "adreno_vk::OpenDevice"},
                    {"goldfish_vulkan::CreateInstance", "adreno_vk::CreateInstance"},
                    {"goldfish_vulkan::GetDeviceProcAddr", "adreno_vk::GetDeviceProcAddr"},
                    {"goldfish_vulkan::GetInstanceProcAddr", "adreno_vk::GetInstanceProcAddr"},
                    {"goldfish_vulkan::EnumerateInstanceExtensionProperties",
                     "adreno_vk::EnumerateInstanceExtensionProperties"},
                    {"goldfish_vulkan", "adreno_vulkan"}
                },
                vkN,
                error)) {
            return false;
        }
        const std::string primaryVulkan = upperHW + "/vulkan." + driverFamily + ".so";
        if (!copySingleFile(proxyVulkan, primaryVulkan, 0644, kCtxSameProcessHal, error)) return false;

        if (driverFamily == "adreno") {
            const std::string pinLink = upperHW + "/vulkan.pineapple.so";
            (void)unlink(pinLink.c_str());
            if (symlink("vulkan.adreno.so", pinLink.c_str()) != 0) {
                error = "Failed symlinking vulkan.pineapple.so: " + std::string(std::strerror(errno));
                return false;
            }
            applySELinuxContext(pinLink, kCtxSameProcessHal);
            normalizeAOSPFileTimestamp(pinLink);
        }
        if (!createOverlayWhiteout(upperHW + "/vulkan.ranchu.so", error)) return false;
    }

    // 3. Neutral-named Sensors MEMS physics proxy: android.hardware.sensors@2.1-impl.qti.so
    //    -> android.hardware.sensors@2.1-impl.qti_hw.so, whiteout android.hardware.sensors@2.1-impl.ranchu.so!
    const std::string origSensors = "/vendor/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so";
    const std::string sensorsProxySrc = sourceDir + "/libmaddroid_sensors_proxy.so";
    if (pathExists(origSensors)) {
        if (pathExists(sensorsProxySrc)) {
            const std::string backendSensors = upperHW + "/android.hardware.sensors@2.1-impl.qti_hw.so";
            if (!copySingleFile(origSensors, backendSensors, 0644, nullptr, error)) return false;
            int sonameN = 0;
            if (!patchNullTerminatedStringsInPlace(
                    backendSensors,
                    {{"android.hardware.sensors@2.1-impl.ranchu.so", "android.hardware.sensors@2.1-impl.qti_hw.so"}},
                    sonameN,
                    error)) {
                return false;
            }
            if (!patchNullTerminatedStringsInPlace(backendSensors, sensorBundle.binaryReplacements, sensorPatchesApplied, error)) {
                return false;
            }
            cloneSELinuxContext(origSensors, backendSensors, kCtxVendorFile);

            const std::string upperProxySensors = upperHW + "/android.hardware.sensors@2.1-impl.qti.so";
            if (!copySingleFile(sensorsProxySrc, upperProxySensors, 0644, nullptr, error)) return false;
            cloneSELinuxContext(origSensors, upperProxySensors, kCtxVendorFile);

            if (!createOverlayWhiteout(upperHW + "/android.hardware.sensors@2.1-impl.ranchu.so", error)) {
                return false;
            }
        } else {
            const std::string upperSensors = upperHW + "/android.hardware.sensors@2.1-impl.ranchu.so";
            if (!copySingleFile(origSensors, upperSensors, 0, nullptr, error)) return false;
            if (!patchNullTerminatedStringsInPlace(upperSensors, sensorBundle.binaryReplacements, sensorPatchesApplied, error)) {
                return false;
            }
        }
    }

    // 4. Symlink camera.qcom.so -> camera.ranchu.so if camera.ranchu.so exists
    if (pathExists("/vendor/lib64/hw/camera.ranchu.so")) {
        const std::string camLink = upperHW + "/camera.qcom.so";
        (void)unlink(camLink.c_str());
        if (symlink("camera.ranchu.so", camLink.c_str()) == 0) {
            applySELinuxContext(camLink, kCtxVendorFile);
            normalizeAOSPFileTimestamp(camLink);
        }
    }

    // 5. Stage RIL proxy directly at upperLib64/libcuttlefish-ril-2.so and renamed backend at upperHW/libcuttlefish-ril-_.so
    const std::string rilProxySrc = sourceDir + "/libmaddroid_ril_proxy.so";
    const std::string origVendorRIL = "/vendor/lib64/libcuttlefish-ril-2.so";
    if (pathExists(rilProxySrc) && pathExists(origVendorRIL)) {
        const std::string realRILCopy = upperHW + "/libcuttlefish-ril-_.so";
        if (!copySingleFile(origVendorRIL, realRILCopy, 0644, nullptr, error)) return false;
        int rilN = 0;
        if (!patchNullTerminatedStringsInPlace(
                realRILCopy,
                {{"libcuttlefish-ril-2.so", "libcuttlefish-ril-_.so"}},
                rilN,
                error)) {
            return false;
        }
        cloneSELinuxContext(origVendorRIL, realRILCopy, kCtxVendorFile);

        const std::string upperProxyRIL = upperLib64 + "/libcuttlefish-ril-2.so";
        if (!copySingleFile(rilProxySrc, upperProxyRIL, 0644, nullptr, error)) return false;
        cloneSELinuxContext(origVendorRIL, upperProxyRIL, kCtxVendorFile);
    }

    // 6. Patch Android 14 Radio AIDL 2.1 hardcoded emulator IMEI inside /vendor/lib64/libril-modem-lib.so
    const std::string origModemLib = "/vendor/lib64/libril-modem-lib.so";
    if (!targetIMEI.empty() && targetIMEI.size() == 15 && pathExists(origModemLib)) {
        const std::string upperModemLib = upperLib64 + "/libril-modem-lib.so";
        if (!copySingleFile(origModemLib, upperModemLib, 0644, nullptr, error)) return false;
        int imeiN = 0;
        if (!patchNullTerminatedStringsInPlace(
                upperModemLib,
                {{"867400022047199", targetIMEI}},
                imeiN,
                error)) {
            return false;
        }
        cloneSELinuxContext(origModemLib, upperModemLib, kCtxVendorFile);
    }

    // 7. Dynamically whiteout all unused Goldfish C2 codec shared libraries (media.c2-goldfish HAL is stopped)
    DIR* vlibDir = opendir("/vendor/lib64");
    if (vlibDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(vlibDir)) != nullptr) {
            std::string libName(e->d_name);
            if (libName.find("codec2_goldfish") != std::string::npos ||
                libName.find("goldfish_codec2") != std::string::npos) {
                if (!createOverlayWhiteout(upperLib64 + "/" + libName, error)) {
                    closedir(vlibDir);
                    return false;
                }
            }
        }
        closedir(vlibDir);
    }

    return true;
}

bool prepareVendorEtcOverlay(
    const std::string& sourceDir,
    const std::string& filePrefix,
    const std::string& upperEtc,
    const ParsedSensorBundle& sensorBundle,
    const std::map<std::string, std::string>& targetProps,
    std::string& outDriverFamily,
    std::string& error
) {
    if (!ensureOverlayDirMirror("/vendor/etc", upperEtc, kCtxVendorConfigs) ||
        !ensureOverlayDirMirror("/vendor/etc/permissions", upperEtc + "/permissions", kCtxVendorConfigs)) {
        error = "Cannot mirror /vendor/etc directories";
        return false;
    }

    // 1. Write XOR-encoded binary GPU calibration file (/vendor/etc/gpu_fw_cal.bin)
    const std::string srcGPU = sourceDir + "/" + filePrefix + "gpu_spoof.json";
    if (!writeBinaryGPUDriverDesc(srcGPU, upperEtc + "/gpu_fw_cal.bin", outDriverFamily, error)) {
        return false;
    }

    // 2. Write XOR-encoded RIL NV binary restricted strictly to radio:radio (uid=1001, 0400)
    //    and restrict wlan_nv.conf strictly to root:root (0400) so neither apps nor shell can read them.
    const std::string srcTel = sourceDir + "/" + filePrefix + "telephony_spoof.json";
    if (pathExists(srcTel)) {
        std::ifstream telIn(srcTel, std::ios::binary);
        if (!telIn.is_open()) {
            error = "Cannot read telephony spoof JSON at " + srcTel;
            return false;
        }
        std::ostringstream telBuf;
        telBuf << telIn.rdbuf();
        std::string encoded = telBuf.str();
        uint32_t state = 0x7B3E91C5u;
        for (size_t i = 0; i < encoded.size(); ++i) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            encoded[i] = static_cast<char>(
                static_cast<uint8_t>(encoded[i]) ^ static_cast<uint8_t>((state >> 16) & 0xFFu)
            );
        }
        const std::string rilBinPath = upperEtc + "/qti_ril_nv.bin";
        std::ofstream telOut(rilBinPath, std::ios::binary | std::ios::trunc);
        if (!telOut.is_open()) {
            error = "Cannot write /vendor/etc/qti_ril_nv.bin";
            return false;
        }
        telOut.write(encoded.data(), static_cast<std::streamsize>(encoded.size()));
        telOut.close();
        (void)chown(rilBinPath.c_str(), 1001, 1001);
        (void)chmod(rilBinPath.c_str(), 0400);
        applySELinuxContext(rilBinPath, kCtxVendorConfigs);
        normalizeAOSPFileTimestamp(rilBinPath);
    }
    const std::string srcNet = sourceDir + "/" + filePrefix + "network_spoof.json";
    if (pathExists(srcNet)) {
        if (!copySingleFile(srcNet, upperEtc + "/wlan_nv.conf", 0400, kCtxVendorConfigs, error)) {
            return false;
        }
    }

    // 3. Rewrite /vendor/etc/sensors/hals.conf -> android.hardware.sensors@2.1-impl.qti.so
    //    and write profile-driven /vendor/etc/sensors/sensor_cal.conf
    if (pathExists("/vendor/etc/sensors")) {
        if (!ensureOverlayDirMirror("/vendor/etc/sensors", upperEtc + "/sensors", kCtxVendorConfigs)) {
            error = "Cannot mirror /vendor/etc/sensors";
            return false;
        }
        if (pathExists("/vendor/etc/sensors/hals.conf")) {
            const std::string halsConf = upperEtc + "/sensors/hals.conf";
            std::ofstream out(halsConf, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                error = "Cannot write /vendor/etc/sensors/hals.conf";
                return false;
            }
            out << "android.hardware.sensors@2.1-impl.qti.so\n";
            out.close();
            (void)chown(halsConf.c_str(), 0, 0);
            (void)chmod(halsConf.c_str(), 0644);
            cloneSELinuxContext("/vendor/etc/sensors/hals.conf", halsConf, kCtxVendorConfigs);
            normalizeAOSPFileTimestamp(halsConf);
        }
        if (!sensorBundle.calibrationLines.empty()) {
            const std::string calPath = upperEtc + "/sensors/qti_cal.bin";
            std::ostringstream plainBuf;
            for (const auto& row : sensorBundle.calibrationLines) {
                plainBuf << row << "\n";
            }
            std::string encoded = plainBuf.str();
            uint32_t state = 0x51A7C3E9u;
            for (size_t i = 0; i < encoded.size(); ++i) {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                encoded[i] = static_cast<char>(
                    static_cast<uint8_t>(encoded[i]) ^ static_cast<uint8_t>((state >> 16) & 0xFFu)
                );
            }
            std::ofstream calOut(calPath, std::ios::binary | std::ios::trunc);
            if (!calOut.is_open()) {
                error = "Cannot write /vendor/etc/sensors/qti_cal.bin";
                return false;
            }
            calOut.write(encoded.data(), static_cast<std::streamsize>(encoded.size()));
            calOut.close();
            // Restrict strictly to system (uid=1000, sensors HAL owner) mode 0400 so neither
            // untrusted apps nor adb shell (uid=2000) can read calibration parameters.
            (void)chown(calPath.c_str(), 1000, 1000);
            (void)chmod(calPath.c_str(), 0400);
            applySELinuxContext(calPath, kCtxVendorConfigs);
            normalizeAOSPFileTimestamp(calPath);
        }
        normalizeAOSPFileTimestamp(upperEtc + "/sensors");
    }

    // 4. Create clean /vendor/etc/fstab.<ro.hardware>; defer unlinking fstab.ranchu and init.ranchu.rc
    //    until phase=early (on post-fs-data) so on late-fs can still run `mount_all fstab.ranchu --late`!
    if (pathExists("/vendor/etc/fstab.ranchu")) {
        std::string hwName = "qcom";
        auto hwIt = targetProps.find("ro.hardware");
        if (hwIt != targetProps.end() && !hwIt->second.empty()) {
            hwName = hwIt->second;
        }
        const std::string cleanFstab = upperEtc + "/fstab." + hwName;
        std::ofstream fOut(cleanFstab, std::ios::binary | std::ios::trunc);
        if (fOut.is_open()) {
            fOut << "# Android fstab file.\n"
                 << "/dev/block/bootdevice/by-name/metadata /metadata ext4 noatime,nosuid,nodev,discard wait,formattable,first_stage_mount\n"
                 << "/dev/block/bootdevice/by-name/userdata /data f2fs noatime,nosuid,nodev,discard wait,check,fileencryption=aes-256-xts\n"
                 << "/dev/block/zram0 none swap defaults zramsize=4294967296\n";
            fOut.close();
            (void)chown(cleanFstab.c_str(), 0, 0);
            (void)chmod(cleanFstab.c_str(), 0644);
            applySELinuxContext(cleanFstab, kCtxVendorConfigs);
            normalizeAOSPFileTimestamp(cleanFstab);
        }
    }

    // 5. Filter /vendor/etc/permissions XMLs and add OEM hardware features XML
    const std::string origPermDir = "/vendor/etc/permissions";
    const std::string upperPermDir = upperEtc + "/permissions";
    if (pathExists(origPermDir + "/handheld_core_hardware.xml")) {
        (void)rewriteTextFileFiltered(
            origPermDir + "/handheld_core_hardware.xml",
            upperPermDir + "/handheld_core_hardware.xml",
            {"hinge_angle", "ambient_temperature", "relative_humidity"},
            {}
        );
    }
    if (pathExists(origPermDir + "/android.hardware.vulkan.version.xml")) {
        (void)rewriteTextFileFiltered(
            origPermDir + "/android.hardware.vulkan.version.xml",
            upperPermDir + "/android.hardware.vulkan.version.xml",
            {},
            {
                {"version=\"4198400\"", "version=\"4206592\""},
                {"API version 1.1 (0x00401000)", "API version 1.3 (0x00403000)"}
            }
        );
    }
    if (pathExists(origPermDir + "/android.software.opengles.deqp.level.xml")) {
        (void)rewriteTextFileFiltered(
            origPermDir + "/android.software.opengles.deqp.level.xml",
            upperPermDir + "/android.software.opengles.deqp.level.xml",
            {},
            {{"version=\"132449025\"", "version=\"132645633\""}}
        );
    }
    if (pathExists(origPermDir + "/android.software.vulkan.deqp.level.xml")) {
        (void)rewriteTextFileFiltered(
            origPermDir + "/android.software.vulkan.deqp.level.xml",
            upperPermDir + "/android.software.vulkan.deqp.level.xml",
            {},
            {{"version=\"132449025\"", "version=\"132645633\""}}
        );
    }

    // Whiteout dangling /vendor/etc/permissions/extra_feature.xml symlink if target is missing
    const std::string extraFeatPath = origPermDir + "/extra_feature.xml";
    struct stat lSt {};
    struct stat rSt {};
    if (lstat(extraFeatPath.c_str(), &lSt) == 0 && S_ISLNK(lSt.st_mode) && stat(extraFeatPath.c_str(), &rSt) != 0) {
        if (!createOverlayWhiteout(upperPermDir + "/extra_feature.xml", error)) {
            return false;
        }
    }

    const std::string featuresXML = sourceDir + "/" + filePrefix + "device_features.xml";
    if (!pathExists(featuresXML)) {
        error = "Missing device features XML at " + featuresXML;
        return false;
    }

    // Dynamically suppress hardware features that have no live backing HAL in the guest image
    // so PackageManager.hasSystemFeature() never contradicts getSystemService()/SensorManager/GLES
    // for ANY device profile (existing or newly created).
    auto hasVendorHalBinaryPrefix = [](const std::string& prefix) -> bool {
        DIR* d = opendir("/vendor/bin/hw");
        if (d == nullptr) return false;
        bool found = false;
        struct dirent* e = nullptr;
        while ((e = readdir(d)) != nullptr) {
            std::string name(e->d_name);
            if (name.rfind(prefix, 0) == 0) {
                found = true;
                break;
            }
        }
        closedir(d);
        return found;
    };

    std::vector<std::string> unbackedFeatures;
    if (!hasVendorHalBinaryPrefix("android.hardware.nfc")) {
        unbackedFeatures.push_back("android.hardware.nfc");
    }
    if (!hasVendorHalBinaryPrefix("android.hardware.uwb")) {
        unbackedFeatures.push_back("android.hardware.uwb");
    }
    if (pathExists("/vendor/lib64/hw/android.hardware.sensors@2.1-impl.ranchu.so")) {
        unbackedFeatures.push_back("android.hardware.sensor.stepcounter");
        unbackedFeatures.push_back("android.hardware.sensor.stepdetector");
    }
    if (pathExists("/vendor/lib64/egl/libEGL_emulation.so")) {
        unbackedFeatures.push_back("android.hardware.opengles.aep");
    }

    if (!rewriteTextFileFiltered(featuresXML, upperPermDir + "/oem_hardware_features.xml", unbackedFeatures, {})) {
        error = "Failed writing filtered oem_hardware_features.xml";
        return false;
    }
    applySELinuxContext(upperPermDir + "/oem_hardware_features.xml", kCtxVendorConfigs);
    normalizeAOSPFileTimestamp(upperPermDir + "/oem_hardware_features.xml");

    return true;
}

bool parseColonMACAddress(const std::string& macStr, uint8_t outBytes[6]) {
    unsigned int parts[6] = {0};
    if (std::sscanf(macStr.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                    &parts[0], &parts[1], &parts[2], &parts[3], &parts[4], &parts[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        outBytes[i] = static_cast<uint8_t>(parts[i] & 0xFFU);
    }
    return true;
}

bool patchEmbeddedBluetoothMAC(
    const std::string& binaryPath,
    const std::string& btMacStr,
    std::string& error
) {
    uint8_t macBE[6] = {0};
    if (!parseColonMACAddress(btMacStr, macBE)) {
        error = "Invalid Bluetooth MAC address format: " + btMacStr;
        return false;
    }
    std::ifstream in(binaryPath, std::ios::binary);
    if (!in.is_open()) {
        error = "Cannot open staged bt_vhci_forwarder binary: " + binaryPath;
        return false;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    static const uint8_t kMagic[8] = {0xA5, 0x5A, 0x42, 0x54, 0x4E, 0x56, 0x01, 0x00};
    size_t foundPos = std::string::npos;
    for (size_t i = 0; i + 16 <= bytes.size(); ++i) {
        if (std::memcmp(bytes.data() + i, kMagic, sizeof(kMagic)) == 0) {
            foundPos = i;
            break;
        }
    }
    if (foundPos == std::string::npos) {
        error = "Embedded BT config slot not found in " + binaryPath;
        return false;
    }
    bytes[foundPos + 8] = 1;
    // Bluetooth HCI BD_ADDR is transmitted little-endian (LSB first).
    for (size_t i = 0; i < 6; ++i) {
        bytes[foundPos + 9 + i] = macBE[5 - i];
    }

    std::ofstream out(binaryPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write patched bt_vhci_forwarder binary: " + binaryPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.close();
    return static_cast<bool>(out);
}

bool prepareVendorBinOverlay(
    const std::string& sourceDir,
    const std::string& upperBin,
    const std::string& targetBluetoothMAC,
    std::string& error
) {
    if (!ensureOverlayDirMirror("/vendor/bin", upperBin, kCtxVendorFile)) {
        error = "Cannot mirror /vendor/bin";
        return false;
    }
    const std::string targetBin = "/vendor/bin/mac80211_create_radios";
    const std::string spooferSrc = sourceDir + "/maddroid-wifi-radios";
    if (pathExists(targetBin) && pathExists(spooferSrc)) {
        const std::string upperRadio = upperBin + "/mac80211_create_radios";
        if (!copySingleFile(spooferSrc, upperRadio, 0755, nullptr, error)) {
            return false;
        }
        struct stat origSt {};
        if (lstat(targetBin.c_str(), &origSt) == 0) {
            (void)chown(upperRadio.c_str(), origSt.st_uid, origSt.st_gid);
            (void)chmod(upperRadio.c_str(), origSt.st_mode & 0777);
        }
        cloneSELinuxContext(targetBin, upperRadio, kCtxVendorFile);
        normalizeAOSPFileTimestamp(upperRadio);
    }

    const std::string targetBT = "/vendor/bin/bt_vhci_forwarder";
    const std::string btSrc = sourceDir + "/maddroid-bt-vhci";
    if (!targetBluetoothMAC.empty() && pathExists(targetBT) && pathExists(btSrc)) {
        const std::string upperBT = upperBin + "/bt_vhci_forwarder";
        if (!copySingleFile(btSrc, upperBT, 0755, nullptr, error)) {
            return false;
        }
        if (!patchEmbeddedBluetoothMAC(upperBT, targetBluetoothMAC, error)) {
            return false;
        }
        struct stat origSt {};
        if (lstat(targetBT.c_str(), &origSt) == 0) {
            (void)chown(upperBT.c_str(), origSt.st_uid, origSt.st_gid);
            (void)chmod(upperBT.c_str(), origSt.st_mode & 0777);
        }
        cloneSELinuxContext(targetBT, upperBT, kCtxVendorFile);
        normalizeAOSPFileTimestamp(upperBT);
    }
    return true;
}

bool prepareAndMountVendorUsrOverlay(const std::string& touchDeviceName, std::string& error) {
    if (!pathExists("/vendor/usr/idc") || isOverlayActiveOn("/vendor/usr")) {
        return true;
    }
    const std::string upper = std::string(kOverlayMountRoot) + "/vu_u";
    const std::string work = std::string(kOverlayMountRoot) + "/vu_w";
    if (!ensureOverlayDirMirror("/vendor/usr", upper, kCtxVendorConfigs) ||
        !ensureOverlayDirMirror("/vendor/usr/idc", upper + "/idc", kCtxVendorConfigs)) {
        error = "Cannot prepare /vendor/usr overlay upperdir";
        return false;
    }

    const std::string cleanTouchName = touchDeviceName.empty() ? "sec_touchscreen" : touchDeviceName;
    const std::string origTouchIDC = "/vendor/usr/idc/virtio_input_multi_touch_1.idc";
    if (pathExists(origTouchIDC)) {
        if (!copySingleFile(origTouchIDC, upper + "/idc/" + cleanTouchName + ".idc", 0644, kCtxVendorConfigs, error)) {
            return false;
        }
    }

    DIR* idcDir = opendir("/vendor/usr/idc");
    if (idcDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(idcDir)) != nullptr) {
            std::string name(e->d_name);
            if (name.rfind("virtio_input_", 0) == 0 || name == "qwerty2.idc") {
                if (!createOverlayWhiteout(upper + "/idc/" + name, error)) {
                    closedir(idcDir);
                    return false;
                }
            }
        }
        closedir(idcDir);
    }

    normalizeAOSPFileTimestamp(upper + "/idc");
    normalizeAOSPFileTimestamp(upper);
    return mountOverlayFS("/vendor/usr", upper, work, error);
}

bool prepareAndMountVendorOverlayDir(std::string& error) {
    const std::string origDir = "/vendor/overlay";
    if (!pathExists(origDir) || isOverlayActiveOn(origDir)) {
        return true;
    }
    const std::string upper = std::string(kOverlayMountRoot) + "/vo_u";
    const std::string work = std::string(kOverlayMountRoot) + "/vo_w";
    if (!ensureOverlayDirMirror(origDir, upper, kCtxVendorOverlay)) {
        error = "Cannot prepare /vendor/overlay upperdir";
        return false;
    }

    bool changed = false;
    DIR* dir = opendir(origDir.c_str());
    if (dir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(dir)) != nullptr) {
            std::string name(e->d_name);
            if (name.find("goldfish") != std::string::npos || name.find("ranchu") != std::string::npos) {
                // Purely whiteout emulator overlay APKs rather than renaming them, because their
                // internal AndroidManifest package name still contains ".goldfish." / ".ranchu."!
                if (!createOverlayWhiteout(upper + "/" + name, error)) {
                    closedir(dir);
                    return false;
                }
                changed = true;
            }
        }
        closedir(dir);
    }
    if (!changed) {
        return true;
    }
    normalizeAOSPFileTimestamp(upper);
    return mountOverlayFS(origDir, upper, work, error);
}

bool prepareAndMountProductOverlay(
    const std::string& sourceDir,
    const std::map<std::string, std::string>& targetProps,
    int& removedCount,
    std::string& error
) {
    if (isOverlayActiveOn("/product")) {
        return true;
    }
    const std::string upper = std::string(kOverlayMountRoot) + "/p_u";
    const std::string work = std::string(kOverlayMountRoot) + "/p_w";
    if (!ensureOverlayDirMirror("/product", upper, kCtxSystemFile) ||
        !ensureOverlayDirMirror("/product/etc", upper + "/etc", kCtxSystemFile) ||
        !ensureOverlayDirMirror("/product/overlay", upper + "/overlay", kCtxVendorOverlay)) {
        error = "Cannot prepare /product overlay upperdir";
        return false;
    }

    // Dynamically rename emulator/SDK permission manifests in /product/etc/permissions
    // (preserving all priv-app grants like com.google.android.apps.restore & com.android.dialer
    // while removing goldfish/ranchu/sdk-google filenames via neutral copies + whiteouts).
    if (pathExists("/product/etc/permissions")) {
        if (!ensureOverlayDirMirror("/product/etc/permissions", upper + "/etc/permissions", kCtxSystemFile)) {
            error = "Cannot mirror /product/etc/permissions";
            return false;
        }
        DIR* permDir = opendir("/product/etc/permissions");
        if (permDir != nullptr) {
            struct dirent* pe = nullptr;
            while ((pe = readdir(permDir)) != nullptr) {
                std::string pName(pe->d_name);
                if (pName == "." || pName == "..") continue;
                if (pName == "android.hardware.telephony.euicc.xml") {
                    // Whiteout AOSP emulator dummy eUICC manifest (contains "on emulator b/129712101" comment)
                    if (!createOverlayWhiteout(upper + "/etc/permissions/" + pName, error)) {
                        closedir(permDir);
                        return false;
                    }
                    ++removedCount;
                    continue;
                }
                std::string neutralName = pName;
                const std::vector<std::pair<std::string, std::string>> nameSubs = {
                    {"goldfish", "qti"},
                    {"ranchu", "qti"},
                    {"qemu", "qti"},
                    {"sdk-google", "oem-google"},
                    {"emulator", "oem"}
                };
                for (const auto& sub : nameSubs) {
                    size_t pos = 0;
                    while ((pos = neutralName.find(sub.first, pos)) != std::string::npos) {
                        neutralName.replace(pos, sub.first.size(), sub.second);
                        pos += sub.second.size();
                    }
                }
                if (neutralName != pName) {
                    const std::string origFile = "/product/etc/permissions/" + pName;
                    const std::string upperNeutral = upper + "/etc/permissions/" + neutralName;
                    if (!copySingleFile(origFile, upperNeutral, 0644, kCtxSystemFile, error)) {
                        closedir(permDir);
                        return false;
                    }
                    if (!createOverlayWhiteout(upper + "/etc/permissions/" + pName, error)) {
                        closedir(permDir);
                        return false;
                    }
                    ++removedCount;
                }
            }
            closedir(permDir);
        }
    }

    if (!writeSynchronizedBuildProp(
            "/product/etc/build.prop",
            upper + "/etc/build.prop",
            targetProps,
            kCtxSystemFile,
            error)) {
        return false;
    }

    // Dynamically whiteout EVERY emulator/emulation overlay (covers Android 12/14/15 Pixel2..Fold!)
    // while strictly preserving PixelConfigOverlayCommon.apk (required by nexuslauncher Smartspace).
    DIR* ovlDir = opendir("/product/overlay");
    if (ovlDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(ovlDir)) != nullptr) {
            std::string name(e->d_name);
            if (name == "." || name == ".." || name == "PixelConfigOverlayCommon.apk") {
                continue;
            }
            const bool isEmulatorOverlay =
                name == "SettingsGoogle__auto_generated_rro_product.apk" ||
                name.find("Emulator") != std::string::npos ||
                name.find("EmulationPixel") != std::string::npos ||
                name == "DisplayCutoutEmulationEmu01";
            if (isEmulatorOverlay) {
                if (!createOverlayWhiteout(upper + "/overlay/" + name, error)) {
                    closedir(ovlDir);
                    return false;
                }
                ++removedCount;
            }
        }
        closedir(ovlDir);
    }

    const std::string realPhoneRRO = sourceDir + "/MadDroidRealPhoneOverlay.apk";
    if (pathExists(realPhoneRRO)) {
        if (!copySingleFile(
                realPhoneRRO,
                upper + "/overlay/SecSettingsOverlay.apk",
                0644,
                kCtxVendorOverlay,
                error)) {
            return false;
        }
    }

    // Stage profile-driven OEM ringtone / notification / alarm .ogg assets if absent from stock AOSP media
    const std::vector<std::tuple<std::string, std::string, std::string>> oemAudioMappings = {
        {"ro.config.ringtone", "/product/media/audio/ringtones", "Andromeda.ogg"},
        {"ro.config.notification_sound", "/product/media/audio/notifications", "Altair.ogg"},
        {"ro.config.alarm_alert", "/product/media/audio/alarms", "Argon.ogg"}
    };
    for (const auto& entry : oemAudioMappings) {
        auto it = targetProps.find(std::get<0>(entry));
        if (it == targetProps.end() || it->second.empty()) {
            continue;
        }
        const std::string& mediaDir = std::get<1>(entry);
        const std::string targetPath = mediaDir + "/" + it->second;
        if (!pathExists(mediaDir) || pathExists(targetPath)) {
            continue;
        }
        std::string donorPath = mediaDir + "/" + std::get<2>(entry);
        if (!pathExists(donorPath)) {
            DIR* d = opendir(mediaDir.c_str());
            if (d != nullptr) {
                struct dirent* de = nullptr;
                while ((de = readdir(d)) != nullptr) {
                    std::string fn(de->d_name);
                    if (fn.size() > 4 && fn.compare(fn.size() - 4, 4, ".ogg") == 0) {
                        donorPath = mediaDir + "/" + fn;
                        break;
                    }
                }
                closedir(d);
            }
        }
        if (pathExists(donorPath)) {
            const std::string relSub = mediaDir.substr(std::string("/product").size());
            if (ensureOverlayDirMirror("/product/media", upper + "/media", kCtxSystemFile) &&
                ensureOverlayDirMirror("/product/media/audio", upper + "/media/audio", kCtxSystemFile) &&
                ensureOverlayDirMirror(mediaDir, upper + relSub, kCtxSystemFile)) {
                const std::string stagedAudio = upper + relSub + "/" + it->second;
                if (copySingleFile(donorPath, stagedAudio, 0644, kCtxSystemFile, error)) {
                    normalizeAOSPFileTimestamp(stagedAudio);
                }
                normalizeAOSPFileTimestamp(upper + relSub);
            }
        }
    }

    normalizeAOSPFileTimestamp(upper + "/media/audio");
    normalizeAOSPFileTimestamp(upper + "/media");
    normalizeAOSPFileTimestamp(upper + "/etc/permissions");
    normalizeAOSPFileTimestamp(upper + "/etc");
    normalizeAOSPFileTimestamp(upper + "/overlay");
    normalizeAOSPFileTimestamp(upper);
    return mountOverlayFS("/product", upper, work, error);
}

bool prepareAndMountSystemExtOverlay(
    const std::map<std::string, std::string>& targetProps,
    int& removedCount,
    std::string& error
) {
    if (isOverlayActiveOn("/system_ext")) {
        return true;
    }
    const std::string upper = std::string(kOverlayMountRoot) + "/se_u";
    const std::string work = std::string(kOverlayMountRoot) + "/se_w";
    if (!ensureOverlayDirMirror("/system_ext", upper, kCtxSystemFile) ||
        !ensureOverlayDirMirror("/system_ext/etc", upper + "/etc", kCtxSystemFile) ||
        !ensureOverlayDirMirror("/system_ext/priv-app", upper + "/priv-app", kCtxSystemFile)) {
        error = "Cannot prepare /system_ext overlay upperdir";
        return false;
    }

    if (!writeSynchronizedBuildProp(
            "/system_ext/etc/build.prop",
            upper + "/etc/build.prop",
            targetProps,
            kCtxSystemFile,
            error)) {
        return false;
    }

    const std::vector<std::string> emulatorPrivApps = {
        "MultiDisplayProvider",
        "EmulatorRadioConfig",
        "GoogleSdkSetup",
        "CFSatelliteService"
    };
    for (const auto& appName : emulatorPrivApps) {
        if (pathExists("/system_ext/priv-app/" + appName)) {
            if (!createOverlayWhiteout(upper + "/priv-app/" + appName, error)) {
                return false;
            }
            ++removedCount;
        }
    }

    if (pathExists("/system_ext/lib64/libemulator_multidisplay_jni.so")) {
        if (ensureOverlayDirMirror("/system_ext/lib64", upper + "/lib64", kCtxSystemFile)) {
            (void)createOverlayWhiteout(upper + "/lib64/libemulator_multidisplay_jni.so", error);
        }
    }

    normalizeAOSPFileTimestamp(upper + "/etc");
    normalizeAOSPFileTimestamp(upper + "/priv-app");
    normalizeAOSPFileTimestamp(upper + "/lib64");
    normalizeAOSPFileTimestamp(upper);
    return mountOverlayFS("/system_ext", upper, work, error);
}

bool syncRemainingPartitionBuildProps(
    const std::map<std::string, std::string>& targetProps,
    std::string& error
) {
    const std::string bpDir = std::string(kRuntimeDir) + "/bp";
    if (!ensureDir(bpDir, 0711, kCtxSystemFile)) {
        error = "Cannot create " + bpDir;
        return false;
    }
    const std::vector<std::pair<std::string, std::string>> propFiles = {
        {"/system/build.prop", "sys.prop"},
        {"/vendor/build.prop", "ven.prop"},
        {"/odm/etc/build.prop", "odm.prop"},
        {"/system_dlkm/etc/build.prop", "sdlkm.prop"},
        {"/vendor_dlkm/etc/build.prop", "vdlkm.prop"}
    };
    for (const auto& kv : propFiles) {
        if (!pathExists(kv.first) || isMountPointActive(kv.first)) {
            continue;
        }
        const std::string staged = bpDir + "/" + kv.second;
        const char* ctx = (kv.first.rfind("/vendor", 0) == 0 || kv.first.rfind("/odm", 0) == 0)
            ? kCtxVendorConfigs
            : kCtxSystemFile;
        if (!writeSynchronizedBuildProp(kv.first, staged, targetProps, ctx, error)) {
            return false;
        }
        if (mount(staged.c_str(), kv.first.c_str(), nullptr, MS_BIND, nullptr) != 0) {
            error = "bind mount synced " + kv.first + " failed: " + std::strerror(errno);
            return false;
        }
    }
    return true;
}

void fixDevCPUVariantNode(const std::map<std::string, std::string>& targetProps) {
    const std::string node = "/dev/cpu_variant:arm64";
    if (!pathExists(node)) {
        return;
    }
    std::string variant = "cortex-a76";
    auto it = targetProps.find("ro.bionic.cpu_variant");
    if (it != targetProps.end() && !it->second.empty()) {
        variant = it->second;
    }
    (void)chmod(node.c_str(), 0644);
    std::ofstream out(node, std::ios::binary | std::ios::trunc);
    if (out.is_open()) {
        out.write(variant.data(), static_cast<std::streamsize>(variant.size()));
        out.close();
    }
    (void)chown(node.c_str(), 0, 0);
    (void)chmod(node.c_str(), 0444);
    applySELinuxContext(node, "u:object_r:dev_cpu_variant:s0");
}

bool isOfflineBakedPartitionsActive() {
    return pathExists("/vendor/etc/gpu_fw_cal.bin") &&
           !pathExists("/vendor/lib64/egl/libGLESv2_emulation.so") &&
           !pathExists("/vendor/lib64/hw/vulkan.ranchu.so");
}

}  // namespace

bool installDeepFSOverlays(
    const std::string& sourceDir,
    const std::string& filePrefix,
    const std::string& level,
    FSOverlayResult& result,
    std::string& error
) {
    if (!ensureDir(kRuntimeDir, 0711, kCtxSystemFile)) {
        error = "Cannot create runtime stealth dir " + std::string(kRuntimeDir);
        return false;
    }

    const std::string srcTel = sourceDir + "/" + filePrefix + "telephony_spoof.json";
    std::string targetIMEI;
    if (pathExists(srcTel)) {
        if (!copySingleFile(srcTel, std::string(kRuntimeDir) + "/.qti_ril_nv.dat", 0444, kCtxSystemFile, error)) {
            return false;
        }
        FlatJSONObject telObj;
        std::string telErr;
        if (parseFlatJSONFile(srcTel, telObj, telErr)) {
            (void)telObj.requireString("imei", targetIMEI, telErr);
        }
        result.telephonySpoofConfigInstalled = true;
    }

    const std::string srcNet = sourceDir + "/" + filePrefix + "network_spoof.json";
    std::string targetBluetoothMAC;
    if (pathExists(srcNet)) {
        if (!copySingleFile(srcNet, std::string(kRuntimeDir) + "/.wlan_nv.dat", 0444, kCtxSystemFile, error)) {
            return false;
        }
        FlatJSONObject netObj;
        std::string netErr;
        if (parseFlatJSONFile(srcNet, netObj, netErr)) {
            (void)netObj.requireString("bluetoothMacAddress", targetBluetoothMAC, netErr);
        }
        result.networkSpoofConfigInstalled = true;
    }

    std::map<std::string, std::string> targetProps;
    if (!loadPropsMapFromEnvFile(sourceDir + "/" + filePrefix + "props.env", targetProps, error)) {
        return false;
    }

    ParsedSensorBundle sensorBundle {};
    if (!loadSensorSpoofBundle(sourceDir + "/" + filePrefix + "sensor_spoof.tsv", sensorBundle, error)) {
        return false;
    }

    if (level == "deep_hardware" || level == "paranoid_kernel") {
        if (isOfflineBakedPartitionsActive()) {
            // Partitions (system, vendor, product, system_ext, system_dlkm) were baked offline into
            // read-only ext4/EROFS images: skip ALL 7 overlayfs mounts and ALL 5 build.prop bind-mounts!
            result.gpuSpoofConfigInstalled = true;
            result.vendorEGLMounted = true;
            result.vendorHWMounted = true;
            result.vendorRILMounted = result.telephonySpoofConfigInstalled;
            result.vendorPermissionsMounted = true;
            result.productOverlayMounted = true;
            if (level == "paranoid_kernel") {
                if (!relocateEmulatorDeviceNodesOnly(result.pipeCloak, error)) {
                    return false;
                }
            }
        } else {
        if (!ensureOverlayTmpfs(error)) {
            return false;
        }

        const std::string vLib64U = std::string(kOverlayMountRoot) + "/vl_u";
        const std::string vLib64W = std::string(kOverlayMountRoot) + "/vl_w";
        const std::string vEtcU = std::string(kOverlayMountRoot) + "/ve_u";
        const std::string vEtcW = std::string(kOverlayMountRoot) + "/ve_w";
        const std::string vBinU = std::string(kOverlayMountRoot) + "/vb_u";
        const std::string vBinW = std::string(kOverlayMountRoot) + "/vb_w";

        std::string driverFamily = "adreno";
        if (!prepareVendorEtcOverlay(sourceDir, filePrefix, vEtcU, sensorBundle, targetProps, driverFamily, error)) {
            return false;
        }
        result.gpuSpoofConfigInstalled = true;

        if (!prepareVendorLib64Overlay(
                sourceDir,
                filePrefix,
                driverFamily,
                vLib64U,
                sensorBundle,
                targetIMEI,
                result.sensorPatchesApplied,
                error)) {
            return false;
        }
        if (!prepareVendorBinOverlay(sourceDir, vBinU, targetBluetoothMAC, error)) {
            return false;
        }

        if (level == "paranoid_kernel") {
            if (!hardenVendorHALBinaries(vLib64U, vBinU, vEtcU, targetProps, result.halHardening, error)) {
                return false;
            }
            if (!cloakEmulatorDevicePipes(vLib64U, vBinU, result.pipeCloak, error)) {
                return false;
            }
        }

        // Normalize upperdir directory mtimes to stock AOSP ext4 timestamp before mounting OverlayFS
        for (const std::string& d : {
                vLib64U + "/egl", vLib64U + "/hw", vLib64U,
                vEtcU + "/permissions", vEtcU + "/sensors", vEtcU + "/vintf/manifest", vEtcU + "/vintf", vEtcU,
                vBinU + "/hw", vBinU
             }) {
            if (pathExists(d)) {
                normalizeAOSPFileTimestamp(d);
            }
        }

        if (!mountOverlayFS("/vendor/lib64", vLib64U, vLib64W, error)) return false;
        result.vendorEGLMounted = true;
        result.vendorHWMounted = true;
        result.vendorRILMounted = result.telephonySpoofConfigInstalled;

        if (!mountOverlayFS("/vendor/etc", vEtcU, vEtcW, error)) return false;
        result.vendorPermissionsMounted = true;

        if (!mountOverlayFS("/vendor/bin", vBinU, vBinW, error)) return false;

        if (level == "paranoid_kernel") {
            if (!prepareAndMountVendorUsrOverlay(sensorBundle.koConfig.touchDeviceName, error)) {
                return false;
            }
            if (!prepareAndMountVendorOverlayDir(error)) {
                return false;
            }
        }

        if (!prepareAndMountProductOverlay(sourceDir, targetProps, result.emulatorOverlaysRemoved, error)) {
            return false;
        }
        result.productOverlayMounted = true;

        if (!prepareAndMountSystemExtOverlay(targetProps, result.emulatorPrivAppsRemoved, error)) {
            return false;
        }

        if (!syncRemainingPartitionBuildProps(targetProps, error)) {
            return false;
        }
        }
    }

    if (level == "paranoid_kernel") {
        fixDevCPUVariantNode(targetProps);

        // Reload patched Ring-0 kernel modules BEFORE spoofHardwareSysfs() so
        // isKernelBatteryAlreadyRealistic() sees genuine Ring-0 Li-ion voltage
        // and skips all 5 /sys/class/power_supply/battery/* bind mounts.
        if (!patchAndReloadKernelModules(sensorBundle.koConfig, result.kernelModules, error)) {
            return false;
        }
        if (!spoofHardwareSysfs(sensorBundle.cpuCores, result.sysfsSpoof, error)) {
            return false;
        }
    }

    return true;
}

}  // namespace maddroid
