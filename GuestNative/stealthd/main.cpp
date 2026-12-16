#include "fs_overlay_installer.hpp"
#include "fs_utils.hpp"
#include "network_mac_spoofer.hpp"
#include "../common/gpu_driver_desc.hpp"
#include "../common/json_kv.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

namespace {

constexpr const char* kRuntimeStealthDir = "/dev/.qti_ipc";
constexpr const char* kSELinuxSystemFileContext = "u:object_r:system_file:s0";

bool fileExists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0;
}

bool isExecutable(const std::string& path) {
    return access(path.c_str(), X_OK) == 0;
}

void setSELinuxContext(const std::string& path, const char* context) {
    (void)setxattr(path.c_str(), "security.selinux", context, std::strlen(context) + 1, 0);
}

bool copyFileWithMode(const std::string& src, const std::string& dst, mode_t mode, const char* selinuxCtx, std::string& error) {
    std::ifstream in(src, std::ios::binary);
    if (!in.is_open()) {
        error = "Cannot open source file for copy: " + src;
        return false;
    }
    std::ofstream out(dst, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot open destination file for copy: " + dst + " (" + std::strerror(errno) + ")";
        return false;
    }
    out << in.rdbuf();
    out.close();
    if (!out) {
        error = "Failed writing destination file: " + dst;
        return false;
    }
    (void)chmod(dst.c_str(), mode);
    if (selinuxCtx != nullptr) {
        setSELinuxContext(dst, selinuxCtx);
    }
    return true;
}

int runCommand(const std::vector<std::string>& args) {
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& s : args) {
            argv.push_back(const_cast<char*>(s.c_str()));
        }
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

struct PropToolSpec {
    std::string executable;
    bool invokeViaMagiskSubcommand;
    bool isResetprop;
};

PropToolSpec resolvePropTool(const std::string& sourceDir) {
    const std::vector<std::string> directResetpropCandidates = {
        sourceDir + "/resetprop",
        "/debug_ramdisk/resetprop",
        "/system/bin/resetprop",
        "/data/adb/magisk/resetprop"
    };
    for (const auto& candidate : directResetpropCandidates) {
        if (isExecutable(candidate)) {
            return {candidate, false, true};
        }
    }

    const std::vector<std::string> magiskMultiCallCandidates = {
        sourceDir + "/magisk",
        "/debug_ramdisk/magisk",
        "/system/bin/magisk"
    };
    for (const auto& candidate : magiskMultiCallCandidates) {
        if (isExecutable(candidate)) {
            return {candidate, true, true};
        }
    }

    return {"/system/bin/setprop", false, false};
}

int applySingleProperty(const PropToolSpec& tool, const std::string& key, const std::string& value) {
    if (tool.isResetprop) {
        std::vector<std::string> cmd;
        cmd.push_back(tool.executable);
        if (tool.invokeViaMagiskSubcommand) {
            cmd.push_back("resetprop");
        }
        cmd.push_back("-n");
        if (value.empty()) {
            cmd.push_back("--delete");
            cmd.push_back(key);
        } else {
            cmd.push_back(key);
            cmd.push_back(value);
        }
        return runCommand(cmd);
    }
    return runCommand({tool.executable, key, value});
}

const std::set<std::string>& halCriticalDeferredKeys() {
    static const std::set<std::string> keys = {
        "ro.hardware",
        "ro.boot.hardware",
        "ro.hardware.egl",
        "ro.hardware.vulkan",
        "ro.boot.hardware.vulkan",
        "ro.hardware.audio.primary",
        "ro.hardware.power",
        "dalvik.vm.isa.arm64.variant",
        "ro.kernel.qemu",
        "ro.boot.qemu",
        "ro.boot.qemu.gles",
        "ro.boot.boot_devices",
        "ro.boot.hardware.gltransport",
        "sys.usb.controller",
        "gsm.version.ril-impl",
        "init.svc.qemu-props",
        "init.svc.qemu-adb-keys",
        "init.svc.qemu-adb-setup",
        "init.svc.qemu-device-state",
        "init.svc.ranchu-net",
        "init.svc.ranchu-setup",
        "init.svc.dhcpclient_wifi",
        "init.svc.bt_vhci_forwarder",
        "init.svc.android-hardware-media-c2-goldfish-hal-1-0",
        "init.svc.neuralnetworks_hal_service_sample_all",
        "init.svc.neuralnetworks_hal_service_sample_float_fast",
        "init.svc.neuralnetworks_hal_service_sample_float_slow",
        "init.svc.neuralnetworks_hal_service_sample_minimal",
        "init.svc.neuralnetworks_hal_service_sample_quant",
        "qemu.sf.lcd_density",
        "ro.boot.qemu.avd_name",
        "ro.boot.qemu.camera_hq_edge_processing",
        "ro.boot.qemu.camera_protocol_ver",
        "ro.boot.qemu.cpuvulkan.version",
        "ro.boot.qemu.gltransport.drawFlushInterval",
        "ro.boot.qemu.gltransport.name",
        "ro.boot.qemu.hwcodec.avcdec",
        "ro.boot.qemu.hwcodec.hevcdec",
        "ro.boot.qemu.hwcodec.vpxdec",
        "ro.boot.qemu.settings.system.screen_off_timeout",
        "ro.boot.qemu.skin",
        "ro.boot.qemu.virtiowifi",
        "ro.boot.qemu.vsync",
        "vendor.qemu.sf.fake_camera",
        "vendor.qemu.timezone",
        "vendor.qemu.vport.bluetooth",
        "vendor.qemu.vport.modem"
    };
    return keys;
}

std::string toLowerASCII(const std::string& input) {
    std::string out = input;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool containsEmulatorPropIndicator(const std::string& key, const std::string& value) {
    const std::string k = toLowerASCII(key);
    const std::string v = toLowerASCII(value);
    const char* tokens[] = {
        "qemu", "ranchu", "goldfish", "virtio", "maddroid",
        "cuttlefish", "dummy_udc", "emulator", "bt_vhci", "dhcpclient_wifi",
        "sample_all", "sample_limited", "shim_sample", "sdk_gphone", "emu64a",
        "neuralnetworks_hal_service", "btlinux", "nobootanimation"
    };
    for (const char* tok : tokens) {
        if (k.find(tok) != std::string::npos || v.find(tok) != std::string::npos) {
            return true;
        }
    }
    return false;
}

int sweepResidualEmulatorProperties(const PropToolSpec& propTool) {
    if (!propTool.isResetprop) {
        return 0;
    }
    std::vector<std::string> keysToDelete;
    auto collector = [](const prop_info* pi, void* cookie) {
        auto* list = reinterpret_cast<std::vector<std::string>*>(cookie);
        __system_property_read_callback(
            pi,
            [](void* innerCookie, const char* name, const char* value, uint32_t) {
                if (name == nullptr || value == nullptr) return;
                const std::string k(name);
                const std::string v(value);
                if (containsEmulatorPropIndicator(k, v)) {
                    reinterpret_cast<std::vector<std::string>*>(innerCookie)->push_back(k);
                }
            },
            list
        );
    };
    __system_property_foreach(collector, &keysToDelete);

    int deleted = 0;
    for (const auto& key : keysToDelete) {
        if (applySingleProperty(propTool, key, "") == 0) {
            ++deleted;
        }
    }
    return deleted;
}

void createCanonicalBootDeviceSymlinks() {
    char bootDev[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.boot.bootdevice", bootDev);
    std::string bdev = (bootDev[0] != '\0') ? std::string(bootDev) : "1d84000.ufshc";
    const std::string socDir = "/dev/block/platform/soc";
    const std::string bdevDir = socDir + "/" + bdev;
    const std::string byNameDir = bdevDir + "/by-name";
    (void)mkdir(socDir.c_str(), 0755);
    (void)chmod(socDir.c_str(), 0755);
    (void)mkdir(bdevDir.c_str(), 0755);
    (void)chmod(bdevDir.c_str(), 0755);
    (void)mkdir(byNameDir.c_str(), 0755);
    (void)chmod(byNameDir.c_str(), 0755);
    (void)unlink("/dev/block/bootdevice");
    (void)symlink(bdevDir.c_str(), "/dev/block/bootdevice");

    const char* rawWholeDisks[] = {"sda", "sdb", "sdc"};
    for (const char* diskName : rawWholeDisks) {
        const std::string rawLink = std::string("/dev/block/by-name/") + diskName;
        (void)unlink(rawLink.c_str());
    }
    // Remove QEMU ECAM PCIe block symlink directory once /metadata and /data are mounted via /dev/block/by-name/*
    (void)runCommand({"/system/bin/rm", "-rf", "/dev/block/platform/4010000000.pcie"});

    const char* partNames[] = {"metadata", "super", "vbmeta", "userdata"};
    for (const char* name : partNames) {
        const std::string srcLink = std::string("/dev/block/by-name/") + name;
        char targetBuf[PATH_MAX] = {0};
        ssize_t n = readlink(srcLink.c_str(), targetBuf, sizeof(targetBuf) - 1);
        if (n > 0) {
            targetBuf[n] = '\0';
            const std::string dstLink = byNameDir + "/" + name;
            (void)unlink(dstLink.c_str());
            (void)symlink(targetBuf, dstLink.c_str());
        }
    }

    // Match boot-time mtime of real block nodes so /dev/block/bootdevice does not stand out as late-created.
    struct stat refSt {};
    if (lstat("/dev/block/by-name/super", &refSt) == 0 || stat("/dev/block/sda", &refSt) == 0) {
        struct timespec times[2] = { refSt.st_atim, refSt.st_mtim };
        (void)utimensat(AT_FDCWD, "/dev/block/bootdevice", times, AT_SYMLINK_NOFOLLOW);
        (void)utimensat(AT_FDCWD, socDir.c_str(), times, 0);
        (void)utimensat(AT_FDCWD, bdevDir.c_str(), times, 0);
        (void)utimensat(AT_FDCWD, byNameDir.c_str(), times, 0);
        for (const char* name : partNames) {
            const std::string dstLink = byNameDir + "/" + name;
            (void)utimensat(AT_FDCWD, dstLink.c_str(), times, AT_SYMLINK_NOFOLLOW);
        }
    }
}

void connectHomeWifiIfNeeded() {
    maddroid::FlatJSONObject netCfg;
    std::string cfgErr;
    if (!maddroid::parseFlatJSONFile("/vendor/etc/wlan_nv.conf", netCfg, cfgErr)) {
        return;
    }
    std::string ssid;
    std::string passphrase;
    if (!netCfg.requireString("wifiSsid", ssid, cfgErr) ||
        !netCfg.requireString("wifiPassphrase", passphrase, cfgErr) ||
        ssid.empty() || passphrase.empty()) {
        return;
    }

    auto hasWlan0Ipv4 = []() -> bool {
        FILE* fp = popen("/system/bin/ip -4 addr show dev wlan0 2>/dev/null", "r");
        if (fp == nullptr) return false;
        char buf[512] = {0};
        std::string out;
        while (fgets(buf, sizeof(buf), fp) != nullptr) {
            out += buf;
        }
        pclose(fp);
        return out.find("inet 192.168.") != std::string::npos || out.find("inet 10.") != std::string::npos;
    };

    auto isUsingRandomizedMac = []() -> bool {
        FILE* fp = popen("/system/bin/cmd wifi status 2>/dev/null", "r");
        if (fp == nullptr) return false;
        char buf[512] = {0};
        std::string out;
        while (fgets(buf, sizeof(buf), fp) != nullptr) {
            out += buf;
        }
        pclose(fp);
        return out.find("useRandomizedMac=true") != std::string::npos ||
               out.find("MAC randomization: enabled") != std::string::npos;
    };

    if (hasWlan0Ipv4() && !isUsingRandomizedMac()) {
        (void)runCommand({"/system/bin/cmd", "wifi", "start-scan"});
        return;
    }

    (void)runCommand({"/system/bin/cmd", "wifi", "set-wifi-enabled", "enabled"});
    (void)runCommand({"/system/bin/cmd", "wifi", "start-scan"});
    usleep(1500000);
    (void)runCommand({"/system/bin/cmd", "wifi", "connect-network", ssid, "wpa2", passphrase, "-r", "none"});

    for (int i = 0; i < 16; ++i) {
        if (hasWlan0Ipv4()) {
            break;
        }
        usleep(500000);
    }
    (void)runCommand({"/system/bin/cmd", "wifi", "start-scan"});
}

void acquireKernelWakeLock() {
    std::ofstream wl("/sys/power/wake_lock", std::ios::app);
    if (wl.is_open()) {
        wl << "qcom_pm_wakeup\n";
        wl.close();
    }
}

void syncDevCpuVariantFile() {
    char variant[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.bionic.cpu_variant", variant);
    if (variant[0] == '\0') {
        return;
    }
    const char* path = "/dev/cpu_variant:arm64";
    struct stat st {};
    if (stat(path, &st) != 0) {
        return;
    }
    (void)chmod(path, 0644);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (out.is_open()) {
        out.write(variant, static_cast<std::streamsize>(std::strlen(variant)));
        out.close();
    }
    (void)chown(path, 0, 0);
    (void)chmod(path, 0444);
}

void notifyHostBootCompleteOnce() {
    const char* candidates[] = {
        "/vendor/bin/qti_init_ctl",
        "/vendor/bin/exynos_init_ctl",
        "/vendor/bin/mtk_init_ctl",
        "/vendor/bin/gs_init_ctl",
        "/vendor/bin/arm_init_ctl",
        "/vendor/bin/qemu-props"
    };
    for (const char* bin : candidates) {
        if (isExecutable(bin)) {
            (void)runCommand({bin, "bootcomplete"});
            return;
        }
    }
}

void stopQemuPropsDaemon() {
    // Once host bootcomplete is signaled, stop the lingering qemu-props (qti_init_ctl) oneshot
    // daemon cleanly so zero u:r:qemu_props:s0 process remains in ps -A -Z.
    (void)runCommand({"/system/bin/setprop", "ctl.stop", "qemu-props"});
    (void)runCommand({"/system/bin/setprop", "ctl.stop", "qemu-props-bootcomplete"});

    std::vector<pid_t> targets;
    DIR* procDir = opendir("/proc");
    if (procDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(procDir)) != nullptr) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            pid_t pid = static_cast<pid_t>(std::atoi(e->d_name));
            if (pid <= 1 || pid == getpid()) continue;

            std::ifstream ctxIn(std::string("/proc/") + e->d_name + "/attr/current");
            std::string ctx;
            if (ctxIn.is_open() && std::getline(ctxIn, ctx) &&
                (ctx.find("qemu_props") != std::string::npos || ctx.find("oem_hw_ctl") != std::string::npos)) {
                targets.push_back(pid);
                continue;
            }
            std::ifstream commIn(std::string("/proc/") + e->d_name + "/comm");
            std::string comm;
            if (commIn.is_open() && std::getline(commIn, comm)) {
                if (comm == "qti_init_ctl" || comm == "exynos_init_ctl" ||
                    comm == "mtk_init_ctl" || comm == "gs_init_ctl" ||
                    comm == "arm_init_ctl" || comm == "qemu-props") {
                    targets.push_back(pid);
                }
            }
        }
        closedir(procDir);
    }
    for (pid_t pid : targets) {
        (void)kill(pid, SIGTERM);
    }
    if (!targets.empty()) {
        usleep(60000);
        for (pid_t pid : targets) {
            (void)kill(pid, SIGKILL);
        }
    }
}

void stopOptionalSampleHalServices() {
    // Stop optional AOSP NNAPI sample & Goldfish C2 HAL services cleanly via init ctl.stop
    // so they neither restart nor appear in ps/dumpsys/VINTF.
    const char* optionalSampleServices[] = {
        "neuralnetworks_hal_service_aidl_sample_all",
        "neuralnetworks_hal_service_aidl_sample_limited",
        "neuralnetworks_hal_service_shim_sample",
        "neuralnetworks_hal_service_sample_all",
        "neuralnetworks_hal_service_sample_float_fast",
        "neuralnetworks_hal_service_sample_float_slow",
        "neuralnetworks_hal_service_sample_minimal",
        "neuralnetworks_hal_service_sample_quant",
        "android-hardware-media-c2-goldfish-hal-1-0"
    };
    for (const char* svc : optionalSampleServices) {
        (void)runCommand({"/system/bin/setprop", "ctl.stop", svc});
    }
}

int rewriteVirtualDiskMountProps(const PropToolSpec& propTool) {
    if (!propTool.isResetprop) {
        return 0;
    }
    std::vector<std::pair<std::string, std::string>> updates;
    std::set<std::string> seenKeys;
    auto collector = [](const prop_info* pi, void* cookie) {
        auto* ctx = reinterpret_cast<std::pair<std::vector<std::pair<std::string, std::string>>*, std::set<std::string>*>*>(cookie);
        __system_property_read_callback(
            pi,
            [](void* innerCookie, const char* name, const char* value, uint32_t) {
                if (name == nullptr || value == nullptr) return;
                auto* pairCtx = reinterpret_cast<std::pair<std::vector<std::pair<std::string, std::string>>*, std::set<std::string>*>*>(innerCookie);
                const std::string k(name);
                const std::string v(value);
                if (k.rfind("dev.mnt.", 0) == 0 && v.size() >= 3 && v[0] == 'v' && v[1] == 'd' &&
                    std::isalpha(static_cast<unsigned char>(v[2]))) {
                    std::string ufsDev = v;
                    ufsDev[0] = 's';
                    if (pairCtx->second->insert(k).second) {
                        pairCtx->first->emplace_back(k, ufsDev);
                    }
                }
            },
            ctx
        );
    };
    std::pair<std::vector<std::pair<std::string, std::string>>*, std::set<std::string>*> ctx{&updates, &seenKeys};
    __system_property_foreach(collector, &ctx);

    // Explicit fallback check for known dev.mnt.* keys (including metadata/data)
    const char* explicitKeys[] = {
        "dev.mnt.blk.metadata",
        "dev.mnt.dev.metadata",
        "dev.mnt.rootdisk.metadata",
        "dev.mnt.blk.data",
        "dev.mnt.dev.data",
        "dev.mnt.rootdisk.data",
        "dev.mnt.blk.root",
        "dev.mnt.blk.vendor",
        "dev.mnt.blk.product",
        "dev.mnt.blk.system_ext",
        "dev.mnt.blk.system_dlkm",
        "dev.mnt.rootdisk.root",
        "dev.mnt.rootdisk.vendor",
        "dev.mnt.rootdisk.product",
        "dev.mnt.rootdisk.system_ext",
        "dev.mnt.rootdisk.system_dlkm"
    };
    for (const char* k : explicitKeys) {
        if (seenKeys.count(k) > 0) continue;
        char valBuf[PROP_VALUE_MAX] = {0};
        if (__system_property_get(k, valBuf) >= 3 && valBuf[0] == 'v' && valBuf[1] == 'd' &&
            std::isalpha(static_cast<unsigned char>(valBuf[2]))) {
            std::string ufsDev(valBuf);
            ufsDev[0] = 's';
            seenKeys.insert(k);
            updates.emplace_back(k, ufsDev);
        }
    }

    int rewritten = 0;
    for (const auto& kv : updates) {
        int rc = applySingleProperty(propTool, kv.first, kv.second);
        if (rc != 0) {
            (void)applySingleProperty(propTool, kv.first, "");
            rc = applySingleProperty(propTool, kv.first, kv.second);
        }
        if (rc == 0) {
            ++rewritten;
        }
    }
    return rewritten;
}

std::string captureCommandOutput(const std::vector<std::string>& args) {
    int pipeFds[2] = {-1, -1};
    if (pipe(pipeFds) != 0) {
        return {};
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipeFds[0]);
        close(pipeFds[1]);
        return {};
    }
    if (pid == 0) {
        close(pipeFds[0]);
        dup2(pipeFds[1], STDOUT_FILENO);
        close(pipeFds[1]);
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& s : args) {
            argv.push_back(const_cast<char*>(s.c_str()));
        }
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    close(pipeFds[1]);
    std::string output;
    char buf[1024];
    ssize_t n = 0;
    while ((n = read(pipeFds[0], buf, sizeof(buf))) > 0) {
        output.append(buf, static_cast<size_t>(n));
    }
    close(pipeFds[0]);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return output;
}

std::string buildEncodedAudioTitle(const std::string& filename) {
    std::string base = filename;
    size_t dot = base.rfind('.');
    if (dot != std::string::npos) {
        base = base.substr(0, dot);
    }
    std::string encoded;
    for (char c : base) {
        if (c == '_' || c == ' ') {
            encoded += "%20";
        } else {
            encoded.push_back(c);
        }
    }
    return encoded;
}

void syncOEMDefaultAudioSettings() {
    const std::string queryOut = captureCommandOutput({
        "/system/bin/content", "query",
        "--uri", "content://media/internal/audio/media",
        "--projection", "_id:_display_name"
    });
    if (queryOut.empty()) {
        return;
    }

    const std::vector<std::pair<const char*, const char*>> soundMappings = {
        {"ro.config.ringtone", "ringtone"},
        {"ro.config.notification_sound", "notification_sound"},
        {"ro.config.alarm_alert", "alarm_alert"}
    };

    for (const auto& mapping : soundMappings) {
        char propBuf[PROP_VALUE_MAX] = {0};
        __system_property_get(mapping.first, propBuf);
        if (propBuf[0] == '\0') {
            continue;
        }
        const std::string targetName(propBuf);
        const std::string needle = "_display_name=" + targetName;
        std::istringstream iss(queryOut);
        std::string row;
        while (std::getline(iss, row)) {
            if (row.find(needle) == std::string::npos) {
                continue;
            }
            size_t idPos = row.find("_id=");
            if (idPos == std::string::npos) {
                continue;
            }
            size_t numStart = idPos + 4;
            size_t numEnd = numStart;
            while (numEnd < row.size() && std::isdigit(static_cast<unsigned char>(row[numEnd]))) {
                ++numEnd;
            }
            if (numEnd > numStart) {
                const std::string mediaId = row.substr(numStart, numEnd - numStart);
                const std::string uri = "content://media/internal/audio/media/" + mediaId +
                    "?title=" + buildEncodedAudioTitle(targetName) + "&canonical=1";
                (void)runCommand({
                    "/system/bin/cmd", "settings", "put", "--user", "0", "system",
                    mapping.second, uri
                });
                break;
            }
        }
    }
}

void keepScreenAwakeAndRefreshBattery() {
    // Invoke /system/bin/cmd directly with explicit --user 0 for secure/system tables so
    // device appears fully provisioned, removes Pixel/Wear carrier stubs, keeps settings consistent
    // (development_settings_enabled=1 matching adb_enabled=1, lockscreen.disabled=0), and stays awake.
    (void)runCommand({"/system/bin/cmd", "settings", "put", "global", "device_provisioned", "1"});
    (void)runCommand({"/system/bin/cmd", "settings", "put", "global", "development_settings_enabled", "1"});
    (void)runCommand({"/system/bin/cmd", "settings", "put", "--user", "0", "secure", "user_setup_complete", "1"});
    (void)runCommand({"/system/bin/cmd", "settings", "put", "--user", "0", "secure", "lockscreen.disabled", "0"});
    (void)runCommand({"/system/bin/cmd", "settings", "put", "--user", "0", "secure", "install_non_market_apps", "0"});
    (void)runCommand({"/system/bin/cmd", "settings", "put", "--user", "0", "system", "screen_off_timeout", "60000"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "global", "dropbox:data_app_anr"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "global", "dropbox:data_app_crash"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "global", "dropbox:data_app_wtf"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", "dropbox:data_app_anr"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", "dropbox:data_app_crash"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", "dropbox:data_app_wtf"});
    (void)runCommand({"/system/bin/rm", "-rf", "/data/local/tmp/.studio"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "global", "carrier_app_names"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "global", "android_wear_system_edition"});
    (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", "config_update_certificate"});
    const char* staleFaceKeys[] = {
        "lockscreen.options",
        "active_unlock_on_face_acquire_info",
        "active_unlock_on_face_errors",
        "facelock_detection_threshold",
        "facelock_liveliness_recognition_threshold",
        "facelock_max_center_movement"
    };
    for (const char* fk : staleFaceKeys) {
        (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", fk});
    }
    char mfrBuf[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.product.manufacturer", mfrBuf);
    if (mfrBuf[0] != '\0' && std::strcmp(mfrBuf, "Google") != 0) {
        (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", "screensaver_default_component"});
    }
    char btNameBuf[PROP_VALUE_MAX] = {0};
    __system_property_get("net.bt.name", btNameBuf);
    if (btNameBuf[0] != '\0') {
        const std::string btName(btNameBuf);
        (void)runCommand({"/system/bin/cmd", "settings", "put", "global", "device_name", btName});
        (void)runCommand({"/system/bin/cmd", "settings", "put", "--user", "0", "secure", "bluetooth_name", btName});
    }
    syncOEMDefaultAudioSettings();
    (void)runCommand({"/system/bin/cmd", "input", "keyevent", "KEYCODE_WAKEUP"});
    std::ofstream uev("/sys/class/power_supply/battery/uevent", std::ios::binary);
    if (uev.is_open()) {
        uev << "change\n";
        uev.close();
    }
}

void sealAndRemoveBootstrapDaemon() {
    // 1. Detach Magisk's /system/bin magic-mount overlay so /system/bin/magisk, /system/bin/su,
    //    and "worker /system/bin" vanish cleanly from both filesystem and /proc/mounts.
    (void)umount2("/system/bin/magisk", MNT_DETACH);
    (void)umount2("/system/bin", MNT_DETACH);

    // 2. Terminate magiskd so zero root daemon remains visible in ps -AZ.
    DIR* procDir = opendir("/proc");
    if (procDir != nullptr) {
        struct dirent* e = nullptr;
        while ((e = readdir(procDir)) != nullptr) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            const std::string commPath = std::string("/proc/") + e->d_name + "/comm";
            std::ifstream commIn(commPath);
            std::string comm;
            if (commIn.is_open() && std::getline(commIn, comm)) {
                if (comm == "magiskd") {
                    pid_t pid = static_cast<pid_t>(std::atoi(e->d_name));
                    if (pid > 1 && pid != getpid()) {
                        (void)kill(pid, SIGKILL);
                    }
                }
            }
        }
        closedir(procDir);
    }

    // 3. Detach /debug_ramdisk so "magisk /debug_ramdisk" disappears from /proc/mounts.
    (void)umount2("/debug_ramdisk", MNT_DETACH);

    // 3b. Unmounting /system/bin & /debug_ramdisk wakes init's MountHandler (/proc/mounts epoll),
    //     which re-resolves /dev/block/platform/soc/.../by-name/metadata -> vdd1 and resets
    //     dev.mnt.*.metadata. Wait briefly for MountHandler to settle, then set writable dev.mnt.*
    //     props via /system/bin/setprop (which requires no /debug_ramdisk/resetprop).
    usleep(250000);
    const char* postSealMntKeys[] = {
        "dev.mnt.blk.metadata",
        "dev.mnt.dev.metadata",
        "dev.mnt.rootdisk.metadata",
        "dev.mnt.blk.data",
        "dev.mnt.dev.data",
        "dev.mnt.rootdisk.data",
        "dev.mnt.blk.root",
        "dev.mnt.blk.vendor",
        "dev.mnt.blk.product",
        "dev.mnt.blk.system_ext",
        "dev.mnt.blk.system_dlkm",
        "dev.mnt.rootdisk.root",
        "dev.mnt.rootdisk.vendor",
        "dev.mnt.rootdisk.product",
        "dev.mnt.rootdisk.system_ext",
        "dev.mnt.rootdisk.system_dlkm"
    };
    for (const char* key : postSealMntKeys) {
        char valBuf[PROP_VALUE_MAX] = {0};
        if (__system_property_get(key, valBuf) >= 3 && valBuf[0] == 'v' && valBuf[1] == 'd' &&
            std::isalpha(static_cast<unsigned char>(valBuf[2]))) {
            std::string ufsDev(valBuf);
            ufsDev[0] = 's';
            (void)runCommand({"/system/bin/setprop", key, ufsDev});
        }
    }

    // 4. When all partitions, procfs, and battery sysfs are natively baked/Ring-0 (no bind-mounts backed by /dev/.qti_ipc),
    //    erase /dev/.qti_ipc completely so ls -la /dev contains zero stealth staging directories!
    if (!maddroid::isMountPointActive("/system/build.prop") &&
        !maddroid::isMountPointActive("/proc/cpuinfo") &&
        !maddroid::isMountPointActive("/proc/version") &&
        !maddroid::isMountPointActive("/proc/cmdline") &&
        !maddroid::isMountPointActive("/sys/devices/system/cpu/cpu0/uevent") &&
        !maddroid::isMountPointActive("/sys/class/power_supply/battery/voltage_now")) {
        (void)runCommand({"/system/bin/rm", "-rf", kRuntimeStealthDir});
    }
}

// Builds the exact Linux arch/arm64/kernel/cpuinfo.c Features line matching real kernel
// AT_HWCAP & AT_HWCAP2 bits so /proc/cpuinfo NEVER contradicts getauxval() or cpu/modalias.
std::string buildHostConsistentARM64FeaturesLine() {
    const unsigned long hwcap = getauxval(AT_HWCAP);
    const unsigned long hwcap2 = getauxval(AT_HWCAP2);

    static const char* kHwcapNames[32] = {
        "fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32",
        "atomics", "fphp", "asimdhp", "cpuid", "asimdrdm", "jscvt", "fcma", "lrcpc",
        "dcpop", "sha3", "sm3", "sm4", "asimddp", "sha512", "sve", "asimdfhm",
        "dit", "uscat", "ilrcpc", "flagm", "ssbs", "sb", "paca", "pacg"
    };
    static const char* kHwcap2Names[32] = {
        "dcpodp", "sve2", "sveaes", "svepmull", "svebitperm", "svesha3", "svesm4", "flagm2",
        "frint", "svei8mm", "svef32mm", "svef64mm", "svebf16", "i8mm", "bf16", "dgh",
        "rng", "bti", "mte", "ecv", "afp", "rpres", "mte3", "sme",
        "sme_i16i64", "sme_f64f64", "sme_i8i32", "sme_f16f32", "sme_b16f32", "sme_f32f32", "sme_fa64", "wfxt"
    };

    std::ostringstream out;
    bool first = true;
    for (int bit = 0; bit < 32; ++bit) {
        if ((hwcap & (1UL << bit)) != 0 && kHwcapNames[bit] != nullptr) {
            if (!first) out << ' ';
            out << kHwcapNames[bit];
            first = false;
        }
    }
    for (int bit = 0; bit < 32; ++bit) {
        if ((hwcap2 & (1UL << bit)) != 0 && kHwcap2Names[bit] != nullptr) {
            if (!first) out << ' ';
            out << kHwcap2Names[bit];
            first = false;
        }
    }
    return out.str();
}

bool prepareAndBindMountCpuinfoSynced(
    const std::string& sourceFile,
    std::string& error
) {
    if (maddroid::isMountPointActive("/proc/cpuinfo")) {
        return true;
    }
    std::ifstream in(sourceFile);
    if (!in.is_open()) {
        error = "Missing source stealth cpuinfo: " + sourceFile;
        return false;
    }
    const std::string realFeatures = buildHostConsistentARM64FeaturesLine();
    std::ostringstream outBuf;
    std::string line;
    while (std::getline(in, line)) {
        if (!realFeatures.empty() && line.rfind("Features\t:", 0) == 0) {
            outBuf << "Features\t: " << realFeatures << "\n";
        } else {
            outBuf << line << "\n";
        }
    }
    in.close();

    const std::string runtimeCopy = std::string(kRuntimeStealthDir) + "/c0";
    std::ofstream out(runtimeCopy, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write synced cpuinfo to " + runtimeCopy;
        return false;
    }
    const std::string content = outBuf.str();
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    (void)chown(runtimeCopy.c_str(), 0, 0);
    (void)chmod(runtimeCopy.c_str(), 0444);
    maddroid::cloneSELinuxContext("/proc/cpuinfo", runtimeCopy, kSELinuxSystemFileContext);
    maddroid::normalizeAOSPFileTimestamp(runtimeCopy);

    if (mount(runtimeCopy.c_str(), "/proc/cpuinfo", nullptr, MS_BIND, nullptr) != 0) {
        error = std::string("bind mount synced cpuinfo -> /proc/cpuinfo failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool prepareAndBindMountProcfs(
    const std::string& sourceFile,
    const std::string& runtimeCopyName,
    const std::string& targetProcPath,
    std::string& error
) {
    if (maddroid::isMountPointActive(targetProcPath)) {
        return true;
    }
    if (!fileExists(sourceFile)) {
        error = "Missing source stealth file: " + sourceFile;
        return false;
    }
    const std::string runtimeCopy = std::string(kRuntimeStealthDir) + "/" + runtimeCopyName;
    if (!copyFileWithMode(sourceFile, runtimeCopy, 0444, nullptr, error)) {
        return false;
    }
    maddroid::cloneSELinuxContext(targetProcPath, runtimeCopy, kSELinuxSystemFileContext);
    maddroid::normalizeAOSPFileTimestamp(runtimeCopy);
    if (mount(runtimeCopy.c_str(), targetProcPath.c_str(), nullptr, MS_BIND, nullptr) != 0) {
        error = "bind mount " + runtimeCopy + " -> " + targetProcPath + " failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

void appendLogLine(const std::string& message) {
    std::cout << message << "\n";
    if (fileExists(kRuntimeStealthDir)) {
        const std::string logPath = std::string(kRuntimeStealthDir) + "/.ipc.log";
        std::ofstream logFile(logPath, std::ios::app);
        if (logFile.is_open()) {
            logFile << message << "\n";
            logFile.close();
            (void)chown(logPath.c_str(), 0, 0);
            (void)chmod(logPath.c_str(), 0600);
            setSELinuxContext(logPath, kSELinuxSystemFileContext);
        }
    }
}

void writePhaseMarker(const std::string& phase, const std::string& summary) {
    if (!fileExists(kRuntimeStealthDir)) {
        return;
    }
    const std::string markerPath = std::string(kRuntimeStealthDir) + "/.phase_" + phase + "_done";
    std::ofstream marker(markerPath, std::ios::trunc);
    if (marker.is_open()) {
        marker << summary << "\n";
        marker.close();
        (void)chown(markerPath.c_str(), 0, 0);
        (void)chmod(markerPath.c_str(), 0600);
        setSELinuxContext(markerPath, kSELinuxSystemFileContext);
    }
    if (phase == "late") {
        const std::string readyPath = std::string(kRuntimeStealthDir) + "/.ready";
        std::ofstream ready(readyPath, std::ios::trunc);
        if (ready.is_open()) {
            ready << "1\n";
            ready.close();
            (void)chown(readyPath.c_str(), 0, 0);
            (void)chmod(readyPath.c_str(), 0444);
            setSELinuxContext(readyPath, kSELinuxSystemFileContext);
        }
    }
}

std::string readProcText(const std::string& path) {
    std::ifstream in(path);
    if (!in.is_open()) {
        return {};
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool isNativeKernelCpuinfoActive() {
    const std::string text = readProcText("/proc/cpuinfo");
    if (text.empty()) {
        return false;
    }
    return text.find("Hardware\t:") != std::string::npos &&
           text.find("CPU implementer\t:") != std::string::npos &&
           text.find("0x61") == std::string::npos;
}

bool isNativeKernelVersionActive() {
    const std::string text = readProcText("/proc/version");
    if (text.rfind("Linux version ", 0) != 0) {
        return false;
    }
    return text.find("kleaf@build-host") == std::string::npos &&
           text.find("build-user@build-host") == std::string::npos &&
           text.find("goldfish") == std::string::npos &&
           text.find("ranchu") == std::string::npos;
}

bool isNativeKernelCmdlineActive() {
    const std::string text = readProcText("/proc/cmdline");
    if (text.empty()) {
        return false;
    }
    const std::string lower = toLowerASCII(text);
    return lower.find("androidboot.verifiedbootstate=green") != std::string::npos &&
           lower.find("goldfish") == std::string::npos &&
           lower.find("ranchu") == std::string::npos &&
           lower.find("qemu") == std::string::npos;
}

bool activateProcfsBindMounts(const std::string& sourceDir, const std::string& filePrefix, const std::string& level) {
    if (level != "deep_hardware" && level != "paranoid_kernel") {
        return true;
    }
    if (geteuid() != 0) {
        appendLogLine("WARN: Running unprivileged (uid=" + std::to_string(geteuid()) + "); procfs bind-mounts require root/early-init context");
        return true;
    }

    std::string mountError;
    if (!isNativeKernelCpuinfoActive()) {
        if (!prepareAndBindMountCpuinfoSynced(sourceDir + "/" + filePrefix + "cpuinfo.fake", mountError)) {
            std::cerr << "FATAL: " << mountError << "\n";
            appendLogLine("FATAL: " + mountError);
            return false;
        }
    }
    if (!isNativeKernelVersionActive()) {
        if (!prepareAndBindMountProcfs(sourceDir + "/" + filePrefix + "version.fake", "v0", "/proc/version", mountError)) {
            std::cerr << "FATAL: " << mountError << "\n";
            appendLogLine("FATAL: " + mountError);
            return false;
        }
    }
    if (level == "paranoid_kernel" && !isNativeKernelCmdlineActive()) {
        if (!prepareAndBindMountProcfs(sourceDir + "/" + filePrefix + "cmdline.fake", "k0", "/proc/cmdline", mountError)) {
            std::cerr << "FATAL: " << mountError << "\n";
            appendLogLine("FATAL: " + mountError);
            return false;
        }
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::string sourceDir;
    std::string filePrefix;
    std::string level;
    std::string phase = "all";
    std::string stageDir;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--dir" && i + 1 < argc) {
            sourceDir = argv[++i];
        } else if (arg == "--prefix" && i + 1 < argc) {
            filePrefix = argv[++i];
        } else if (arg == "--level" && i + 1 < argc) {
            level = argv[++i];
        } else if (arg == "--phase" && i + 1 < argc) {
            phase = argv[++i];
        } else if (arg == "--stage-dir" && i + 1 < argc) {
            stageDir = argv[++i];
        } else {
            std::cerr << "FATAL: Unknown or incomplete argument: " << arg << "\n";
            return 2;
        }
    }

    if (sourceDir.empty() || level.empty()) {
        std::cerr << "FATAL: Usage: maddroid-stealthd --dir <dir> [--prefix <pfx>] --level <standard|deep_hardware|paranoid_kernel> [--phase <fs|early|net|late|all>] [--stage-dir <dir>]\n";
        return 2;
    }

    if (phase != "fs" && phase != "early" && phase != "net" && phase != "late" && phase != "seal" && phase != "all") {
        std::cerr << "FATAL: Invalid --phase value '" << phase << "' (expected fs, early, net, late, seal, or all)\n";
        return 2;
    }
    (void)stageDir;

    (void)prctl(PR_SET_NAME, "vendor_init", 0, 0, 0);

    if (geteuid() == 0 && (phase != "net" || !maddroid::pathExists("/vendor/etc/wlan_nv.conf"))) {
        (void)mkdir(kRuntimeStealthDir, 0711);
        (void)chown(kRuntimeStealthDir, 0, 0);
        (void)chmod(kRuntimeStealthDir, 0711);
        setSELinuxContext(kRuntimeStealthDir, kSELinuxSystemFileContext);
    }

    // Phase 'fs' runs at 'on post-fs' BEFORE SurfaceFlinger, Sensor HAL, PackageManager, and OverlayManager start.
    if (phase == "fs") {
        if (geteuid() != 0) {
            std::cerr << "FATAL: --phase fs requires uid=0\n";
            return 7;
        }
        maddroid::FSOverlayResult fsResult {};
        std::string fsError;
        if (!maddroid::installDeepFSOverlays(sourceDir, filePrefix, level, fsResult, fsError)) {
            std::cerr << "FATAL: Deep FS overlay installation failed: " << fsError << "\n";
            appendLogLine("FATAL [phase=fs]: " + fsError);
            return 8;
        }
        if (!activateProcfsBindMounts(sourceDir, filePrefix, level)) {
            return 9;
        }

        // Immediately switch EGL & Vulkan hardware driver properties before SurfaceFlinger & Zygote start
        // so every process loads libEGL_adreno.so / libGLESv2_adreno.so / vulkan.adreno.so natively.
        if (level == "deep_hardware" || level == "paranoid_kernel") {
            std::string gpuDriver = "adreno";
            const auto& gpuDesc = qti_gpu::loadDriverDescriptor();
            if (gpuDesc.loaded &&
                (std::strstr(gpuDesc.desc.glVendor, "ARM") != nullptr ||
                 std::strstr(gpuDesc.desc.glRenderer, "Mali") != nullptr)) {
                gpuDriver = "mali";
            }
            const PropToolSpec fsPropTool = resolvePropTool(sourceDir);
            (void)applySingleProperty(fsPropTool, "ro.hardware.egl", gpuDriver);
            (void)applySingleProperty(fsPropTool, "ro.hardware.vulkan", gpuDriver);
            (void)applySingleProperty(fsPropTool, "ro.boot.hardware.vulkan", gpuDriver);
        }

        std::ostringstream fsSummary;
        fsSummary << "INFO [phase=fs, uid=0]: egl=" << fsResult.vendorEGLMounted
                  << ", hw_vk_sensors=" << fsResult.vendorHWMounted
                  << ", ril=" << fsResult.vendorRILMounted
                  << ", sensor_patches=" << fsResult.sensorPatchesApplied
                  << ", features_xml=" << fsResult.vendorPermissionsMounted
                  << ", clean_rro=" << fsResult.productOverlayMounted
                  << ", removed_rros=" << fsResult.emulatorOverlaysRemoved
                  << ", pipe_reloc=" << fsResult.pipeCloak.relocatedDevices
                  << ", pipe_staged_so=" << fsResult.pipeCloak.patchedStagedLibs
                  << ", pipe_libs=" << fsResult.pipeCloak.patchedSharedLibs
                  << ", pipe_bins=" << fsResult.pipeCloak.patchedExecutables
                  << ", pipe_unlinked=" << fsResult.pipeCloak.unlinkedLegacyNodes
                  << ", ko_vi=" << fsResult.kernelModules.virtioInputReloaded
                  << ", ko_gb=" << fsResult.kernelModules.goldfishBatteryReloaded
                  << ", bat_binds=" << fsResult.sysfsSpoof.batteryNodesMounted;
        appendLogLine(fsSummary.str());
        writePhaseMarker("fs", fsSummary.str());
        appendLogLine("OK: maddroid-stealthd phase=fs completed");
        return 0;
    }

    // Phase 'net' runs when ranchu-net finishes creating wlan0 (BEFORE WifiService reads factory MAC).
    if (phase == "net") {
        if (geteuid() != 0) {
            std::cerr << "FATAL: --phase net requires uid=0\n";
            return 10;
        }
        std::string netConfig = std::string(kRuntimeStealthDir) + "/.wlan_nv.dat";
        if (!maddroid::pathExists(netConfig) && maddroid::pathExists("/vendor/etc/wlan_nv.conf")) {
            netConfig = "/vendor/etc/wlan_nv.conf";
        }
        maddroid::NetworkMACResult macResult {};
        std::string macError;
        if (!maddroid::applyWifiHardwareMAC(netConfig, macResult, macError)) {
            std::cerr << "FATAL: Wi-Fi MAC spoofing failed: " << macError << "\n";
            appendLogLine("FATAL [phase=net]: " + macError);
            return 11;
        }
        std::ostringstream netSummary;
        netSummary << "INFO [phase=net, uid=0]: iface=" << macResult.interfaceName
                   << ", prev_mac=" << macResult.previousMAC
                   << ", active_mac=" << macResult.activeMAC
                   << ", already_matched=" << macResult.alreadyMatched;
        appendLogLine(netSummary.str());
        writePhaseMarker("net", netSummary.str());
        appendLogLine("OK: maddroid-stealthd phase=net completed");
        return 0;
    }

    // Ensure procfs bind-mounts are active for early/late/all phases as well (idempotent)
    if (!activateProcfsBindMounts(sourceDir, filePrefix, level)) {
        return 4;
    }

    const std::string propsPath = sourceDir + "/" + filePrefix + "props.env";
    std::ifstream propsFile(propsPath);
    if (!propsFile.is_open()) {
        const std::string err = "FATAL: Cannot open props file at " + propsPath;
        std::cerr << err << "\n";
        appendLogLine(err);
        return 3;
    }

    const PropToolSpec propTool = resolvePropTool(sourceDir);
    const auto& deferredKeys = halCriticalDeferredKeys();

    int appliedCount = 0;
    int deferredCount = 0;
    int failedCount = 0;
    std::string line;
    while (std::getline(propsFile, line)) {
        if (line.empty()) continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        std::string key = line.substr(0, eq);
        std::string value = line.substr(eq + 1);

        if (phase == "early" && deferredKeys.count(key) > 0) {
            ++deferredCount;
            continue;
        }
        if (!propTool.isResetprop && key.rfind("ro.", 0) == 0) {
            ++failedCount;
            continue;
        }

        int rc = applySingleProperty(propTool, key, value);
        if (rc == 0) {
            ++appliedCount;
        } else {
            ++failedCount;
        }
    }

    // In phase=early (on post-fs-data, AFTER late-fs has finished mounting /data):
    // 1. Ensure persist.sys.usb.config enables adb before 'on boot' runs init.usb.rc.
    // 2. Unlink fstab.ranchu & init.ranchu.rc inside the live /vendor/etc OverlayFS mount.
    if (phase == "early" && geteuid() == 0) {
        char curUsb[PROP_VALUE_MAX] = {0};
        __system_property_get("persist.sys.usb.config", curUsb);
        const std::string usbCfg(curUsb);
        if (usbCfg.empty() || usbCfg == "none") {
            (void)runCommand({"/system/bin/setprop", "persist.sys.usb.config", "adb"});
        }
        // For standalone CustomQemuHVFEngine (no goldfish_pipe qemu-adb-keys), install staged host adbkey.pub
        // directly to /data/misc/adb/adb_keys with authentic system:shell 0640 + adb_keys_file context.
        const std::string stagedAdbPub = sourceDir + "/" + filePrefix + "adbkey.pub";
        if (fileExists(stagedAdbPub)) {
            (void)mkdir("/data/misc/adb", 02750);
            (void)chown("/data/misc/adb", 1000, 2000);
            (void)chmod("/data/misc/adb", 02750);
            setSELinuxContext("/data/misc/adb", "u:object_r:adb_keys_file:s0");
            std::string adbCopyErr;
            if (copyFileWithMode(stagedAdbPub, "/data/misc/adb/adb_keys", 0640, "u:object_r:adb_keys_file:s0", adbCopyErr)) {
                (void)chown("/data/misc/adb/adb_keys", 1000, 2000);
            }
        }
        if (level == "paranoid_kernel") {
            auto pruneStaleCrashDir = [](const char* dirPath) {
                DIR* d = opendir(dirPath);
                if (d == nullptr) return;
                struct dirent* e = nullptr;
                while ((e = readdir(d)) != nullptr) {
                    if (e->d_name[0] == '.') continue;
                    const std::string full = std::string(dirPath) + "/" + e->d_name;
                    (void)unlink(full.c_str());
                }
                closedir(d);
            };
            pruneStaleCrashDir("/data/system/dropbox");
            pruneStaleCrashDir("/data/tombstones");
            (void)unlink("/vendor/etc/fstab.ranchu");
            (void)unlink("/vendor/etc/init/hw/init.ranchu.rc");
            maddroid::normalizeAOSPFileTimestamp("/vendor/etc");
            maddroid::normalizeAOSPFileTimestamp("/vendor/etc/init/hw");
            stopOptionalSampleHalServices();
            (void)rewriteVirtualDiskMountProps(propTool);
        }
        syncDevCpuVariantFile();
    }

    // In phase=late, acquire authentic kernel wake lock so headless Android 14 never enters
    // deep suspend and drops ADB offline, signal QEMU bootcomplete before sweeping qemu props,
    // stop lingering qemu-props daemon & sample/goldfish HAL services, rewrite dev.mnt.* vd*->sd*, and keep HealthLoop active.
    if (phase == "late" && geteuid() == 0) {
        acquireKernelWakeLock();
        notifyHostBootCompleteOnce();
        syncDevCpuVariantFile();
        if (level == "paranoid_kernel") {
            createCanonicalBootDeviceSymlinks();
            stopQemuPropsDaemon();
            stopOptionalSampleHalServices();
            (void)rewriteVirtualDiskMountProps(propTool);
            keepScreenAwakeAndRefreshBattery();
            connectHomeWifiIfNeeded();
        }
    }

    int sweptResidual = 0;
    if ((phase == "late" || phase == "seal" || phase == "all") &&
        (level == "deep_hardware" || level == "paranoid_kernel")) {
        sweptResidual = sweepResidualEmulatorProperties(propTool);
    }

    // In phase=late, wait briefly for final late-boot properties to settle, re-run dev.mnt.* & sweep,
    // write .ready=1, and permanently seal/remove Magisk daemon & magic-mounts in paranoid_kernel.
    if (phase == "late" && geteuid() == 0 && level == "paranoid_kernel") {
        usleep(1200000);
        stopQemuPropsDaemon();
        (void)rewriteVirtualDiskMountProps(propTool);
        // Clear transient early-boot RescueParty counters and boot tombstones once boot settles.
        const char* clearBootCrashKeys[] = {
            "sys.init.updatable_crashing",
            "sys.init.updatable_crashing_process_name",
            "sys.max_rescue_level_attempted",
            "sys.rescue_boot_count",
            "sys.rescue_boot_start",
            "sys.boot_mitigation_count",
            "sys.system_server.crash_java"
        };
        for (const char* key : clearBootCrashKeys) {
            (void)applySingleProperty(propTool, key, "");
        }
        (void)applySingleProperty(propTool, "sys.system_server.start_count", "1");
        auto pruneBootCrashDir = [](const char* dirPath, const char* prefix) {
            DIR* d = opendir(dirPath);
            if (d == nullptr) return;
            const size_t prefixLen = std::strlen(prefix);
            struct dirent* e = nullptr;
            while ((e = readdir(d)) != nullptr) {
                if (e->d_name[0] == '.') continue;
                if (prefixLen > 0 && std::strncmp(e->d_name, prefix, prefixLen) != 0) continue;
                const std::string full = std::string(dirPath) + "/" + e->d_name;
                (void)unlink(full.c_str());
            }
            closedir(d);
        };
        pruneBootCrashDir("/data/tombstones", "tombstone_");
        pruneBootCrashDir("/data/system/dropbox", "SYSTEM_TOMBSTONE");
        // Re-clear face-unlock secure keys in case SettingsProvider/GMS seeded them during late boot.
        const char* lateClearFaceKeys[] = {
            "lockscreen.options",
            "active_unlock_on_face_acquire_info",
            "active_unlock_on_face_errors",
            "facelock_detection_threshold",
            "facelock_liveliness_recognition_threshold",
            "facelock_max_center_movement"
        };
        for (const char* fk : lateClearFaceKeys) {
            (void)runCommand({"/system/bin/cmd", "settings", "delete", "--user", "0", "secure", fk});
        }
        sweptResidual += sweepResidualEmulatorProperties(propTool);
    }

    std::ostringstream propMsg;
    propMsg << "INFO [phase=" << phase << ", uid=" << geteuid() << ", tool=" << propTool.executable
            << "]: applied=" << appliedCount << ", deferred=" << deferredCount
            << ", failed=" << failedCount << ", swept=" << sweptResidual;
    appendLogLine(propMsg.str());

    if (geteuid() == 0) {
        if (phase == "seal") {
            writePhaseMarker("late", propMsg.str());
            sealAndRemoveBootstrapDaemon();
        } else {
            writePhaseMarker(phase, propMsg.str());
            if (phase == "late" && level == "paranoid_kernel") {
                sealAndRemoveBootstrapDaemon();
            }
        }
    }

    appendLogLine("OK: maddroid-stealthd phase=" + phase + " completed");
    return 0;
}
