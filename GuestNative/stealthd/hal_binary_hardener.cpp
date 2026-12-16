#include "hal_binary_hardener.hpp"
#include "fs_utils.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace maddroid {
namespace {

bool ensureUpperCopyOfOrig(
    const std::string& origPath,
    const std::string& upperPath,
    std::string& error
) {
    if (!pathExists(origPath)) {
        return true;
    }
    if (pathExists(upperPath)) {
        return true;
    }
    return copySingleFile(origPath, upperPath, 0, nullptr, error);
}

struct DisplayEDIDIdentity {
    uint8_t pnpByte0 = 0x4c;  // SDC (Samsung Display Co.)
    uint8_t pnpByte1 = 0x83;
    char displayName[14] = "SEC_S928B_AM2";
};

DisplayEDIDIdentity deriveEDIDIdentity(const std::map<std::string, std::string>& targetProps) {
    DisplayEDIDIdentity id {};
    std::string mfr = "samsung";
    auto mIt = targetProps.find("ro.product.manufacturer");
    if (mIt != targetProps.end() && !mIt->second.empty()) {
        mfr = mIt->second;
    }
    std::string mfrLower = mfr;
    for (char& c : mfrLower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }

    std::string prefix = "SEC";
    if (mfrLower.find("samsung") != std::string::npos) {
        id.pnpByte0 = 0x4c;  // SDC
        id.pnpByte1 = 0x83;
        prefix = "SEC";
    } else if (mfrLower.find("sony") != std::string::npos) {
        id.pnpByte0 = 0x4d;  // SNY
        id.pnpByte1 = 0xd9;
        prefix = "SNY";
    } else if (mfrLower.find("google") != std::string::npos) {
        id.pnpByte0 = 0x4c;  // SDC (Pixel AMOLED uses Samsung Display)
        id.pnpByte1 = 0x83;
        prefix = "GGL";
    } else if (mfrLower.find("xiaomi") != std::string::npos) {
        id.pnpByte0 = 0x09;  // BOE
        id.pnpByte1 = 0xe5;
        prefix = "XMI";
    } else if (mfrLower.find("oneplus") != std::string::npos) {
        id.pnpByte0 = 0x09;  // BOE
        id.pnpByte1 = 0xe5;
        prefix = "OPL";
    } else if (mfrLower.find("oppo") != std::string::npos) {
        id.pnpByte0 = 0x09;  // BOE
        id.pnpByte1 = 0xe5;
        prefix = "OPP";
    } else if (mfrLower.find("huawei") != std::string::npos) {
        id.pnpByte0 = 0x09;  // BOE
        id.pnpByte1 = 0xe5;
        prefix = "HWI";
    } else {
        id.pnpByte0 = 0x4c;
        id.pnpByte1 = 0x83;
        prefix = "OEM";
    }

    std::string model = "S928B";
    auto modIt = targetProps.find("ro.product.model");
    if (modIt != targetProps.end() && !modIt->second.empty()) {
        model = modIt->second;
    }
    if (model.rfind("SM-", 0) == 0 && model.size() > 3) {
        model = model.substr(3);
    }
    std::string compactModel;
    for (char c : model) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            compactModel.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        if (compactModel.size() == 5) {
            break;
        }
    }
    while (compactModel.size() < 5) {
        compactModel.push_back('0');
    }

    const std::string built = prefix + "_" + compactModel + "_AM2";
    std::memcpy(id.displayName, built.c_str(), 13);
    id.displayName[13] = '\0';
    return id;
}

bool patchDisplayEDIDInFile(
    const std::string& filePath,
    const DisplayEDIDIdentity& edidId,
    bool& patched,
    std::string& error
) {
    if (!pathExists(filePath)) {
        return true;
    }
    std::ifstream in(filePath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        error = "Cannot open hwcomposer for EDID patching: " + filePath;
        return false;
    }
    const std::streamsize size = in.tellg();
    if (size < 128) {
        return true;
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(buf.data()), size)) {
        error = "Failed reading hwcomposer binary: " + filePath;
        return false;
    }
    in.close();

    struct stat st {};
    (void)lstat(filePath.c_str(), &st);
    char ctxBuf[256] = {0};
    const ssize_t ctxLen = lgetxattr(filePath.c_str(), "security.selinux", ctxBuf, sizeof(ctxBuf) - 1);

    const uint8_t edidMagic[8] = {0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00};
    const char* oldDisplayName = "EMU_display_0";

    bool localPatched = false;
    for (size_t pos = 0; pos + 128 <= buf.size(); ++pos) {
        if (std::memcmp(buf.data() + pos, edidMagic, sizeof(edidMagic)) != 0) {
            continue;
        }
        size_t nameOffset = 0;
        for (size_t off = 54; off + 13 <= 126; ++off) {
            if (std::memcmp(buf.data() + pos + off, oldDisplayName, 13) == 0) {
                nameOffset = off;
                break;
            }
        }
        if (nameOffset == 0) {
            continue;
        }

        // Profile-driven Manufacturer PnP ID (e.g. SDC/BOE/SNY) and panel descriptor
        buf[pos + 8] = edidId.pnpByte0;
        buf[pos + 9] = edidId.pnpByte1;
        // Manufacture date: Week 48 (0x30), Year 2023 (1990 + 33 => 0x21)
        buf[pos + 16] = 0x30;
        buf[pos + 17] = 0x21;
        std::memcpy(buf.data() + pos + nameOffset, edidId.displayName, 13);

        uint32_t sum = 0;
        for (size_t i = 0; i < 127; ++i) {
            sum += buf[pos + i];
        }
        buf[pos + 127] = static_cast<uint8_t>((256u - (sum & 0xFFu)) & 0xFFu);
        localPatched = true;
    }

    if (!localPatched) {
        return true;
    }

    std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write EDID-patched hwcomposer: " + filePath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    out.close();
    if (!out) {
        error = "Failed flushing EDID-patched hwcomposer: " + filePath;
        return false;
    }
    (void)chown(filePath.c_str(), 0, 0);
    (void)chmod(filePath.c_str(), st.st_mode & 0777);
    if (ctxLen > 0) {
        (void)lsetxattr(filePath.c_str(), "security.selinux", ctxBuf, static_cast<size_t>(ctxLen), 0);
    }
    normalizeAOSPFileTimestamp(filePath);
    patched = true;
    return true;
}

bool patchSoundTriggerBinary(const std::string& filePath, bool& patched, std::string& error) {
    if (!pathExists(filePath)) {
        return true;
    }
    int count = 0;
    const std::vector<std::pair<std::string, std::string>> textReplacements = {
        {"The Andtoid Studio Emulator Soundtrigger no-op implementation",
         "Qualcomm Technologies Inc. Snapdragon SoundTrigger HAL"},
        {"The Android Open Source Project", "Qualcomm Technologies, Inc."}
    };
    if (!patchNullTerminatedStringsInPlace(filePath, textReplacements, count, error)) {
        return false;
    }

    std::ifstream in(filePath, std::ios::binary | std::ios::ate);
    if (in.is_open()) {
        const std::streamsize size = in.tellg();
        if (size > 0) {
            in.seekg(0, std::ios::beg);
            std::vector<uint8_t> buf(static_cast<size_t>(size));
            if (in.read(reinterpret_cast<char*>(buf.data()), size)) {
                in.close();
                bool binaryChanged = false;

                auto replaceExactBytes = [&](const std::vector<uint8_t>& oldSeq, const std::vector<uint8_t>& newSeq) {
                    if (oldSeq.size() != newSeq.size() || oldSeq.empty()) return;
                    for (size_t i = 0; i + oldSeq.size() <= buf.size(); ++i) {
                        if (std::memcmp(buf.data() + i, oldSeq.data(), oldSeq.size()) == 0) {
                            std::memcpy(buf.data() + i, newSeq.data(), newSeq.size());
                            binaryChanged = true;
                            ++count;
                        }
                    }
                };

                // rodata: version(0x0f30fdf4) + uuid.timeLow(0x04030201) -> version(2) + timeLow(0x68ab2d40)
                replaceExactBytes(
                    {0xf4, 0xfd, 0x30, 0x0f, 0x01, 0x02, 0x03, 0x04},
                    {0x02, 0x00, 0x00, 0x00, 0x40, 0x2d, 0xab, 0x68}
                );
                // rodata: maxSoundModels(42), maxKeyPhrases(4242), maxUsers(7), recognitionModes(9)
                replaceExactBytes(
                    {0x2a, 0x00, 0x00, 0x00, 0x92, 0x10, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00},
                    {0x08, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00}
                );
                // ARM64 code: 0605-0807-0a09-72616e636875 -> e860-11e3-95ef-0002a5d5c51b
                replaceExactBytes(
                    {0xa8, 0xc0, 0x80, 0x52, 0xe8, 0x00, 0xa1, 0x72},
                    {0x08, 0x0c, 0x9d, 0x52, 0x68, 0x3c, 0xa2, 0x72}
                );
                replaceExactBytes(
                    {0x28, 0x41, 0x81, 0x52},
                    {0xe8, 0xbd, 0x92, 0x52}
                );
                replaceExactBytes(
                    {0x48, 0x2e, 0x8c, 0x52, 0xc8, 0x6d, 0xac, 0x72},
                    {0x08, 0x40, 0x80, 0x52, 0xa8, 0xb4, 0xba, 0x72}
                );
                replaceExactBytes(
                    {0x08, 0xad, 0x8e, 0x52},
                    {0xa8, 0x78, 0x83, 0x52}
                );

                if (binaryChanged) {
                    struct stat st {};
                    (void)lstat(filePath.c_str(), &st);
                    char ctxBuf[256] = {0};
                    const ssize_t ctxLen = lgetxattr(filePath.c_str(), "security.selinux", ctxBuf, sizeof(ctxBuf) - 1);
                    std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
                    if (out.is_open()) {
                        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
                        out.close();
                        (void)chown(filePath.c_str(), 0, 0);
                        (void)chmod(filePath.c_str(), st.st_mode & 0777);
                        if (ctxLen > 0) {
                            (void)lsetxattr(filePath.c_str(), "security.selinux", ctxBuf, static_cast<size_t>(ctxLen), 0);
                        }
                        normalizeAOSPFileTimestamp(filePath);
                    }
                }
            }
        }
    }

    patched = (count > 0);
    return true;
}

bool writeFilteredMediaCodecXML(
    const std::string& srcXML,
    const std::string& dstXML,
    std::string& error
) {
    if (!pathExists(srcXML)) {
        return true;
    }
    std::ifstream in(srcXML);
    if (!in.is_open()) {
        error = "Cannot read media codecs XML: " + srcXML;
        return false;
    }

    std::ostringstream outBuf;
    std::string line;
    bool skippingBlock = false;
    while (std::getline(in, line)) {
        if (skippingBlock) {
            if (line.find("</MediaCodec>") != std::string::npos) {
                skippingBlock = false;
            }
            continue;
        }
        if (line.find("<MediaCodec") != std::string::npos &&
            (line.find("goldfish") != std::string::npos || line.find("OMX.foo.bar") != std::string::npos)) {
            if (line.find("/>") == std::string::npos && line.find("</MediaCodec>") == std::string::npos) {
                skippingBlock = true;
            }
            continue;
        }
        if (line.find("media_codecs_c2_goldfish") != std::string::npos ||
            line.find("media_codecs_google_tv") != std::string::npos ||
            line.find("goldfish") != std::string::npos) {
            continue;
        }
        outBuf << line << "\n";
    }
    in.close();

    std::ofstream out(dstXML, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write filtered media codecs XML: " + dstXML;
        return false;
    }
    const std::string body = outBuf.str();
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    out.close();
    if (!out) {
        error = "Failed flushing filtered media codecs XML: " + dstXML;
        return false;
    }
    (void)chown(dstXML.c_str(), 0, 0);
    (void)chmod(dstXML.c_str(), 0644);
    cloneSELinuxContext(srcXML, dstXML, kCtxVendorConfigs);
    normalizeAOSPFileTimestamp(dstXML);
    return true;
}

std::string neutralizeManifestFilename(const std::string& name) {
    std::string out = name;
    const std::vector<std::pair<std::string, std::string>> subs = {
        {"impl.ranchu", "impl.qti"},
        {"service.ranchu", "service.qti"},
        {"service-mock", "service-qti"},
        {"service.mock", "service.qti"},
        {"service.software", "service.qti"},
        {"service.example", "service.qti"},
        {"service-sample", "service-qti"},
        {"goldfish", "qti"},
        {"ranchu", "qti"}
    };
    for (const auto& kv : subs) {
        size_t pos = 0;
        while ((pos = out.find(kv.first, pos)) != std::string::npos) {
            out.replace(pos, kv.first.size(), kv.second);
            pos += kv.second.size();
        }
    }
    return out;
}

bool stripEmulatorCommentsFromVintfManifest(
    const std::string& vendorEtcUpper,
    std::string& error
) {
    const std::string origManifest = "/vendor/etc/vintf/manifest.xml";
    if (!pathExists(origManifest)) {
        return true;
    }
    if (!ensureOverlayDirMirror("/vendor/etc/vintf", vendorEtcUpper + "/vintf", kCtxVendorConfigs)) {
        error = "Cannot create upperdir for /vendor/etc/vintf";
        return false;
    }
    std::ifstream in(origManifest);
    if (!in.is_open()) {
        return true;
    }
    std::ostringstream outBuf;
    std::string line;
    bool inComment = false;
    while (std::getline(in, line)) {
        if (!inComment && line.find("<!--") != std::string::npos) {
            if (line.find("-->") == std::string::npos) {
                inComment = true;
            }
            continue;
        }
        if (inComment) {
            if (line.find("-->") != std::string::npos) {
                inComment = false;
            }
            continue;
        }
        outBuf << line << "\n";
    }
    in.close();

    const std::string dstPath = vendorEtcUpper + "/vintf/manifest.xml";
    std::ofstream out(dstPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write cleaned VINTF manifest.xml";
        return false;
    }
    const std::string body = outBuf.str();
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
    out.close();
    (void)chown(dstPath.c_str(), 0, 0);
    (void)chmod(dstPath.c_str(), 0644);
    cloneSELinuxContext(origManifest, dstPath, kCtxVendorConfigs);
    normalizeAOSPFileTimestamp(dstPath);
    return true;
}

bool cleanVintfManifestFilenames(
    const std::string& vendorEtcUpper,
    int& cleanedCount,
    std::string& error
) {
    const std::string origManifestDir = "/vendor/etc/vintf/manifest";
    if (!pathExists(origManifestDir)) {
        return true;
    }
    if (!ensureOverlayDirMirror("/vendor/etc/vintf", vendorEtcUpper + "/vintf", kCtxVendorConfigs) ||
        !ensureOverlayDirMirror(origManifestDir, vendorEtcUpper + "/vintf/manifest", kCtxVendorConfigs)) {
        error = "Cannot create upperdir for /vendor/etc/vintf/manifest";
        return false;
    }

    DIR* dir = opendir(origManifestDir.c_str());
    if (dir == nullptr) {
        return true;
    }
    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") continue;

        const std::string upperWhiteout = vendorEtcUpper + "/vintf/manifest/" + name;

        // Purely remove optional AOSP sample NNAPI & Goldfish C2 manifests (optional="true" in FCM8)
        // so <fqname>IDevice/nnapi-sample_*</fqname> and goldfish C2 never appear in VINTF.
        const bool shouldDropCompletely =
            (name.find("neuralnetworks") != std::string::npos && name.find("sample") != std::string::npos) ||
            (name.find("media.c2") != std::string::npos && name.find("goldfish") != std::string::npos);
        if (shouldDropCompletely) {
            if (!createOverlayWhiteout(upperWhiteout, error)) {
                closedir(dir);
                return false;
            }
            ++cleanedCount;
            continue;
        }

        const std::string neutral = neutralizeManifestFilename(name);
        if (neutral == name) {
            continue;
        }
        const std::string origFile = origManifestDir + "/" + name;
        const std::string upperNewFile = vendorEtcUpper + "/vintf/manifest/" + neutral;

        if (!copySingleFile(origFile, upperNewFile, 0644, kCtxVendorConfigs, error)) {
            closedir(dir);
            return false;
        }
        if (!createOverlayWhiteout(upperWhiteout, error)) {
            closedir(dir);
            return false;
        }
        ++cleanedCount;
    }
    closedir(dir);
    return true;
}

}  // namespace

bool hardenVendorHALBinaries(
    const std::string& vendorLib64Upper,
    const std::string& vendorBinUpper,
    const std::string& vendorEtcUpper,
    const std::map<std::string, std::string>& targetProps,
    HALHardeningResult& result,
    std::string& error
) {
    if (!ensureOverlayDirMirror("/vendor/lib64/hw", vendorLib64Upper + "/hw", kCtxVendorFile) ||
        !ensureOverlayDirMirror("/vendor/bin/hw", vendorBinUpper + "/hw", kCtxVendorFile)) {
        error = "Cannot prepare HAL upper directories";
        return false;
    }

    // 1. Profile-driven Display EDID (Android 12 hwcomposer.ranchu.so & Android 14 composer3-service.ranchu)
    const DisplayEDIDIdentity edidId = deriveEDIDIdentity(targetProps);
    const std::string origHwc12 = "/vendor/lib64/hw/hwcomposer.ranchu.so";
    const std::string upperHwc12 = vendorLib64Upper + "/hw/hwcomposer.ranchu.so";
    if (pathExists(origHwc12)) {
        if (!ensureUpperCopyOfOrig(origHwc12, upperHwc12, error) ||
            !patchDisplayEDIDInFile(upperHwc12, edidId, result.displayEDIDPatched, error)) {
            return false;
        }
    }
    const std::string origHwc14 = "/vendor/bin/hw/android.hardware.graphics.composer3-service.ranchu";
    const std::string upperHwc14 = vendorBinUpper + "/hw/android.hardware.graphics.composer3-service.ranchu";
    if (pathExists(origHwc14)) {
        if (!ensureUpperCopyOfOrig(origHwc14, upperHwc14, error) ||
            !patchDisplayEDIDInFile(upperHwc14, edidId, result.displayEDIDPatched, error)) {
            return false;
        }
    }

    // 2. SoundTrigger HAL description, vendor & Qualcomm Snapdragon UUID (Android 12)
    const std::string origST = "/vendor/lib64/hw/android.hardware.soundtrigger@2.2-impl.ranchu.so";
    const std::string upperST = vendorLib64Upper + "/hw/android.hardware.soundtrigger@2.2-impl.ranchu.so";
    if (pathExists(origST)) {
        if (!ensureUpperCopyOfOrig(origST, upperST, error) ||
            !patchSoundTriggerBinary(upperST, result.soundTriggerPatched, error)) {
            return false;
        }
    }

    // 3. Graphics Allocator debug info (Android 12 allocator@3.0-service & Android 14 allocator@3.0-service.ranchu)
    const std::vector<std::string> allocatorBins = {
        "android.hardware.graphics.allocator@3.0-service",
        "android.hardware.graphics.allocator@3.0-service.ranchu"
    };
    for (const auto& binName : allocatorBins) {
        const std::string orig = "/vendor/bin/hw/" + binName;
        const std::string upper = vendorBinUpper + "/hw/" + binName;
        if (pathExists(orig)) {
            if (!ensureUpperCopyOfOrig(orig, upper, error)) {
                return false;
            }
            int count = 0;
            if (!patchNullTerminatedStringsInPlace(
                    upper,
                    {{"GoldfishAllocator::dumpDebugInfo is not implemented",
                      "QtiGrallocAllocator::dumpDebugInfo not implemented"}},
                    count,
                    error)) {
                return false;
            }
            if (count > 0) {
                result.allocatorPatched = true;
            }
        }
    }

    // 4. Thermal HAL mock sensor & cooling device names
    const std::string origThermal = "/vendor/bin/hw/android.hardware.thermal@2.0-service.mock";
    const std::string upperThermal = vendorBinUpper + "/hw/android.hardware.thermal@2.0-service.mock";
    if (pathExists(origThermal)) {
        if (!ensureUpperCopyOfOrig(origThermal, upperThermal, error)) {
            return false;
        }
        int count = 0;
        if (!patchNullTerminatedStringsInPlace(
                upperThermal,
                {
                    {"test temperature sensor", "skin-therm"},
                    {"test cooling device", "cpu-cluster0"}
                },
                count,
                error)) {
            return false;
        }
        result.thermalPatched = (count > 0);
    }

    // 4b. GNSS HAL hardware model name ("Android Studio Emulator GPS" -> profile SoC GNSS chip)
    //     Eliminates public LocationManager.getGnssHardwareModelName() emulator leak for ALL profiles.
    std::string gnssModelName = "Qualcomm IZat Gen9C GNSS";
    auto socIt = targetProps.find("ro.soc.manufacturer");
    if (socIt != targetProps.end()) {
        std::string socLower = socIt->second;
        for (char& c : socLower) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        if (socLower.find("samsung") != std::string::npos || socLower.find("google") != std::string::npos) {
            gnssModelName = "Samsung Exynos S5300 GNSS";
        } else if (socLower.find("mediatek") != std::string::npos) {
            gnssModelName = "MediaTek MT6635 GNSS";
        }
    }
    const std::vector<std::string> gnssBins = {
        "android.hardware.gnss-service.ranchu",
        "android.hardware.gnss@2.1-service.ranchu",
        "android.hardware.gnss@2.0-service.ranchu"
    };
    for (const auto& binName : gnssBins) {
        const std::string orig = "/vendor/bin/hw/" + binName;
        const std::string upper = vendorBinUpper + "/hw/" + binName;
        if (pathExists(orig)) {
            if (!ensureUpperCopyOfOrig(orig, upper, error)) {
                return false;
            }
            int gnssCount = 0;
            if (!patchNullTerminatedStringsInPlace(
                    upper,
                    {{"Android Studio Emulator GPS", gnssModelName}},
                    gnssCount,
                    error)) {
                return false;
            }
        }
    }

    // 5. Filter all goldfish & OMX.foo.bar codecs from BOTH media_codecs.xml and media_codecs_google_video.xml
    const std::vector<std::string> codecFiles = {
        "media_codecs.xml",
        "media_codecs_google_video.xml",
        "media_codecs_google_c2.xml",
        "media_codecs_google_c2_video.xml",
        "media_codecs_c2.xml"
    };
    for (const auto& xmlName : codecFiles) {
        const std::string origXML = "/vendor/etc/" + xmlName;
        const std::string upperXML = vendorEtcUpper + "/" + xmlName;
        if (pathExists(origXML)) {
            if (!writeFilteredMediaCodecXML(origXML, upperXML, error)) {
                return false;
            }
            result.mediaCodecsCleaned = true;
        }
    }

    // 6. Clean emulator/ranchu/mock/sample filenames in /vendor/etc/vintf/manifest/ and comments in manifest.xml
    if (!stripEmulatorCommentsFromVintfManifest(vendorEtcUpper, error)) {
        return false;
    }
    if (!cleanVintfManifestFilenames(vendorEtcUpper, result.vintfManifestsCleaned, error)) {
        return false;
    }

    return true;
}

}  // namespace maddroid
