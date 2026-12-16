#include "../common/json_kv.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#include <cerrno>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct CheckItem {
    std::string id;
    std::string category;
    std::string title;
    std::string expected;
    std::string observed;
    std::string severity;
};

std::string getSystemProperty(const std::string& key) {
    char value[PROP_VALUE_MAX] = {0};
    int len = __system_property_get(key.c_str(), value);
    if (len <= 0) return "";
    return std::string(value, static_cast<size_t>(len));
}

std::string readWholeFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) return "";
    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

std::string trimWhitespace(const std::string& raw) {
    size_t start = 0;
    while (start < raw.size() && std::isspace(static_cast<unsigned char>(raw[start])) != 0) {
        ++start;
    }
    size_t end = raw.size();
    while (end > start && std::isspace(static_cast<unsigned char>(raw[end - 1])) != 0) {
        --end;
    }
    return raw.substr(start, end - start);
}

std::string runShellCapture(const char* command) {
    FILE* pipe = popen(command, "r");
    if (pipe == nullptr) {
        return "";
    }
    std::ostringstream out;
    char buf[4096];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) {
        out << buf;
    }
    (void)pclose(pipe);
    return out.str();
}

bool pathExists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0;
}

bool linkOrPathExists(const std::string& path) {
    struct stat st {};
    return lstat(path.c_str(), &st) == 0;
}

bool containsCaseInsensitive(const std::string& haystack, const std::string& needle) {
    std::string h = haystack;
    std::string n = needle;
    for (char& c : h) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (char& c : n) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return h.find(n) != std::string::npos;
}

void addExactPropCheck(
    std::vector<CheckItem>& checks,
    const std::string& id,
    const std::string& category,
    const std::string& propKey,
    const std::string& expected
) {
    const std::string observed = getSystemProperty(propKey);
    const std::string severity = (observed == expected) ? "pass" : "critical_fail";
    checks.push_back({id, category, propKey, expected, observed, severity});
}

bool probeLiveVulkanDevice(uint32_t& outVendorID, std::string& outDeviceName, std::string& outError) {
    void* libvk = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (libvk == nullptr) {
        outError = "dlopen(libvulkan.so) failed";
        return false;
    }

    auto createInstance = reinterpret_cast<PFN_vkCreateInstance>(dlsym(libvk, "vkCreateInstance"));
    auto destroyInstance = reinterpret_cast<PFN_vkDestroyInstance>(dlsym(libvk, "vkDestroyInstance"));
    auto enumPhys = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(dlsym(libvk, "vkEnumeratePhysicalDevices"));
    auto getProps = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(dlsym(libvk, "vkGetPhysicalDeviceProperties"));
    if (createInstance == nullptr || destroyInstance == nullptr || enumPhys == nullptr || getProps == nullptr) {
        outError = "missing core Vulkan entrypoints";
        return false;
    }

    VkApplicationInfo appInfo {};
    appInfo.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    appInfo.pApplicationName = "maddroid-audit";
    appInfo.apiVersion = VK_API_VERSION_1_0;

    VkInstanceCreateInfo createInfo {};
    createInfo.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    createInfo.pApplicationInfo = &appInfo;

    VkInstance instance = VK_NULL_HANDLE;
    VkResult res = createInstance(&createInfo, nullptr, &instance);
    if (res != VK_SUCCESS || instance == VK_NULL_HANDLE) {
        outError = "vkCreateInstance failed rc=" + std::to_string(res);
        return false;
    }

    uint32_t count = 0;
    res = enumPhys(instance, &count, nullptr);
    if (res != VK_SUCCESS || count == 0) {
        destroyInstance(instance, nullptr);
        outError = "no Vulkan physical devices enumerated";
        return false;
    }

    std::vector<VkPhysicalDevice> devices(count);
    res = enumPhys(instance, &count, devices.data());
    if (res != VK_SUCCESS || count == 0) {
        destroyInstance(instance, nullptr);
        outError = "vkEnumeratePhysicalDevices failed";
        return false;
    }

    VkPhysicalDeviceProperties props {};
    getProps(devices[0], &props);
    outVendorID = props.vendorID;
    outDeviceName = std::string(props.deviceName);
    destroyInstance(instance, nullptr);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::string expectedPath;
    std::string gpuConfigPath;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--expected" && i + 1 < argc) {
            expectedPath = argv[++i];
        } else if (arg == "--gpu-config" && i + 1 < argc) {
            gpuConfigPath = argv[++i];
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return 2;
        }
    }

    if (expectedPath.empty() || gpuConfigPath.empty()) {
        std::cerr << "Usage: maddroid-audit --expected <audit_expected.json> --gpu-config <gpu_spoof.json>\n";
        return 2;
    }

    maddroid::FlatJSONObject expected;
    std::string error;
    if (!maddroid::parseFlatJSONFile(expectedPath, expected, error)) {
        std::cerr << "Failed to parse expected JSON: " << error << "\n";
        return 3;
    }

    maddroid::FlatJSONObject gpuConfig;
    if (!maddroid::parseFlatJSONFile(gpuConfigPath, gpuConfig, error)) {
        std::cerr << "Failed to parse GPU config JSON: " << error << "\n";
        return 4;
    }

    std::string profileID, brand, manufacturer, model, device, fingerprint, boardPlatform, hardware;
    std::string cpuHardwareLine, kernelRelease, glVendor, glRenderer, vulkanDeviceName;
    std::string serialNumber, expectedIMEI, expectedWifiMAC, oemKey, oemValue, primarySensorChip, requiredFeature;
    std::string expectedOperatorName, expectedOperatorNumeric;
    uint32_t vulkanVendorID = 0;

    if (!expected.requireString("profileID", profileID, error) ||
        !expected.requireString("expectedBrand", brand, error) ||
        !expected.requireString("expectedManufacturer", manufacturer, error) ||
        !expected.requireString("expectedModel", model, error) ||
        !expected.requireString("expectedDevice", device, error) ||
        !expected.requireString("expectedFingerprint", fingerprint, error) ||
        !expected.requireString("expectedBoardPlatform", boardPlatform, error) ||
        !expected.requireString("expectedHardware", hardware, error) ||
        !expected.requireString("expectedCPUHardwareLine", cpuHardwareLine, error) ||
        !expected.requireString("expectedKernelRelease", kernelRelease, error) ||
        !expected.requireString("expectedGLVendor", glVendor, error) ||
        !expected.requireString("expectedGLRenderer", glRenderer, error) ||
        !expected.requireUInt32("expectedVulkanVendorID", vulkanVendorID, error) ||
        !expected.requireString("expectedVulkanDeviceName", vulkanDeviceName, error) ||
        !expected.requireString("expectedSerialNumber", serialNumber, error) ||
        !expected.requireString("expectedIMEI", expectedIMEI, error) ||
        !expected.requireString("expectedWifiMAC", expectedWifiMAC, error) ||
        !expected.requireString("requiredOEMPropertyKey", oemKey, error) ||
        !expected.requireString("requiredOEMPropertyValue", oemValue, error) ||
        !expected.requireString("expectedPrimarySensorChip", primarySensorChip, error) ||
        !expected.requireString("requiredSystemFeature", requiredFeature, error) ||
        !expected.requireString("expectedOperatorName", expectedOperatorName, error) ||
        !expected.requireString("expectedOperatorNumeric", expectedOperatorNumeric, error)) {
        std::cerr << "Invalid audit_expected.json: " << error << "\n";
        return 5;
    }

    std::vector<CheckItem> checks;

    // 1. Multi-partition Build & OEM properties
    addExactPropCheck(checks, "prop_brand", "build_properties", "ro.product.brand", brand);
    addExactPropCheck(checks, "prop_manufacturer", "build_properties", "ro.product.manufacturer", manufacturer);
    addExactPropCheck(checks, "prop_model", "build_properties", "ro.product.model", model);
    addExactPropCheck(checks, "prop_device", "build_properties", "ro.product.device", device);
    addExactPropCheck(checks, "prop_characteristics", "build_properties", "ro.build.characteristics", "phone");
    addExactPropCheck(checks, "prop_fingerprint", "build_properties", "ro.build.fingerprint", fingerprint);
    addExactPropCheck(checks, "prop_vendor_fingerprint", "build_properties", "ro.vendor.build.fingerprint", fingerprint);
    addExactPropCheck(checks, "prop_oem", "build_properties", oemKey, oemValue);
    addExactPropCheck(checks, "prop_verified_boot", "build_properties", "ro.boot.verifiedbootstate", "green");
    addExactPropCheck(checks, "prop_flash_locked", "build_properties", "ro.boot.flash.locked", "1");

    // 2. CPU & Kernel fidelity
    const std::string cpuInfo = readWholeFile("/proc/cpuinfo");
    const bool hasCPUHardware = cpuInfo.find(cpuHardwareLine) != std::string::npos;
    const bool leaksAppleImpl = cpuInfo.find("0x61") != std::string::npos;
    checks.push_back({
        "cpuinfo_hardware",
        "cpu_soc",
        "/proc/cpuinfo Hardware & Implementer",
        cpuHardwareLine + " (no 0x61 Apple implementer)",
        hasCPUHardware ? (leaksAppleImpl ? "matched_hardware_but_leaked_0x61" : cpuHardwareLine) : "mismatch_or_unmounted",
        (hasCPUHardware && !leaksAppleImpl) ? "pass" : "critical_fail"
    });

    struct utsname uts {};
    uname(&uts);
    const std::string observedRelease(uts.release);
    checks.push_back({
        "kernel_release",
        "cpu_soc",
        "uname -r / /proc/version",
        kernelRelease,
        observedRelease,
        (observedRelease == kernelRelease) ? "pass" : "critical_fail"
    });

    // 3. LIVE SurfaceFlinger GLES & Live Vulkan HAL Verification
    const std::string sfDump = runShellCapture("dumpsys SurfaceFlinger 2>/dev/null | grep -m 1 '^GLES:'");
    const bool glMatchesVendor = sfDump.find(glVendor) != std::string::npos;
    const bool glMatchesRenderer = sfDump.find(glRenderer) != std::string::npos;
    const bool glLeaksEmulator = containsCaseInsensitive(sfDump, "Emulator") ||
                                 containsCaseInsensitive(sfDump, "Apple") ||
                                 containsCaseInsensitive(sfDump, "Google") ||
                                 sfDump.find("ANDROID_EMU_") != std::string::npos;
    std::string sfObserved = sfDump;
    while (!sfObserved.empty() && (sfObserved.back() == '\n' || sfObserved.back() == '\r')) {
        sfObserved.pop_back();
    }
    if (sfObserved.empty()) {
        sfObserved = "unavailable";
    }
    checks.push_back({
        "gpu_gles_live",
        "gpu_graphics",
        "Live SurfaceFlinger GLES Vendor & Renderer",
        glVendor + ", " + glRenderer + " (no Apple/Emulator/ANDROID_EMU)",
        sfObserved,
        (glMatchesVendor && glMatchesRenderer && !glLeaksEmulator) ? "pass" : "critical_fail"
    });

    uint32_t liveVkVendor = 0;
    std::string liveVkName;
    std::string liveVkError;
    const bool vkOK = probeLiveVulkanDevice(liveVkVendor, liveVkName, liveVkError);
    checks.push_back({
        "gpu_vulkan_live",
        "gpu_graphics",
        "Live Vulkan PhysicalDeviceProperties",
        vulkanDeviceName + " / VK:" + std::to_string(vulkanVendorID),
        vkOK ? (liveVkName + " / VK:" + std::to_string(liveVkVendor)) : liveVkError,
        (vkOK && liveVkVendor == vulkanVendorID && liveVkName == vulkanDeviceName) ? "pass" : "critical_fail"
    });

    // 4. Telephony & Identity (including LIVE RIL IMEI & Carrier from TelephonyFramework)
    addExactPropCheck(checks, "identity_serial", "telephony_identity", "ro.serialno", serialNumber);
    addExactPropCheck(checks, "identity_board", "telephony_identity", "ro.board.platform", boardPlatform);
    addExactPropCheck(checks, "identity_hardware", "telephony_identity", "ro.hardware", hardware);

    const std::string telephonyDump = runShellCapture(
        "dumpsys telephony.registry 2>/dev/null | grep -m 1 'mOperatorAlphaLong='"
    );
    const bool hasRealOperator = telephonyDump.find("mOperatorAlphaLong=" + expectedOperatorName) != std::string::npos;
    const bool hasRealPLMN = telephonyDump.find("rRplmn=" + expectedOperatorNumeric) != std::string::npos;
    const bool leaksVirtualOp = telephonyDump.find("Android Virtual Operator") != std::string::npos ||
                                telephonyDump.find("311740") != std::string::npos;
    checks.push_back({
        "telephony_live_operator",
        "telephony_identity",
        "Live TelephonyFramework Operator & PLMN",
        expectedOperatorName + " (" + expectedOperatorNumeric + ")",
        (hasRealOperator && hasRealPLMN && !leaksVirtualOp)
            ? (expectedOperatorName + " (" + expectedOperatorNumeric + ")")
            : (leaksVirtualOp ? "leaked_android_virtual_operator" : "operator_unavailable_or_mismatch"),
        (hasRealOperator && hasRealPLMN && !leaksVirtualOp) ? "pass" : "critical_fail"
    });

    const std::string parcelDump = runShellCapture("service call iphonesubinfo 1 s16 com.android.shell 2>/dev/null");
    std::string decodedParcelIMEI;
    bool insideQuote = false;
    for (char c : parcelDump) {
        if (c == '\'') {
            insideQuote = !insideQuote;
            continue;
        }
        if (insideQuote && c >= '0' && c <= '9') {
            decodedParcelIMEI.push_back(c);
        }
    }
    const bool imeiConfirmed = (decodedParcelIMEI.find(expectedIMEI) != std::string::npos);
    const bool imeiLeaksDefault = (decodedParcelIMEI.find("867400022047199") != std::string::npos);
    checks.push_back({
        "telephony_live_imei",
        "telephony_identity",
        "Live RIL Modem IMEI (AT+CGSN -> TelephonyManager)",
        expectedIMEI,
        (imeiConfirmed && !imeiLeaksDefault)
            ? expectedIMEI
            : (imeiLeaksDefault ? "867400022047199 (default emulator IMEI)" : (decodedParcelIMEI.empty() ? "imei_not_observed" : decodedParcelIMEI)),
        (imeiConfirmed && !imeiLeaksDefault) ? "pass" : "critical_fail"
    });

    const std::string wifiDump = runShellCapture(
        "dumpsys wifi 2>/dev/null | grep -E 'wifi_sta_factory_mac_address=|mWifiInfo SSID:' | head -n 4"
    );
    const bool wifiMatchesExpected = containsCaseInsensitive(wifiDump, expectedWifiMAC);
    const bool wifiLeaksEmulatorMAC = containsCaseInsensitive(wifiDump, "02:15:b");
    std::string wifiMacObserved = "unavailable";
    if (wifiMatchesExpected && !wifiLeaksEmulatorMAC) {
        wifiMacObserved = expectedWifiMAC;
    } else if (wifiLeaksEmulatorMAC) {
        wifiMacObserved = "leaked_02:15:b*_emulator_mac";
    }
    checks.push_back({
        "network_wifi_mac_live",
        "telephony_identity",
        "Live Wi-Fi Factory & Active Hardware MAC (wlan0)",
        expectedWifiMAC,
        wifiMacObserved,
        (wifiMatchesExpected && !wifiLeaksEmulatorMAC) ? "pass" : "critical_fail"
    });

    // 5. LIVE Sensors HAL & Battery
    const bool batteryPresent = pathExists("/sys/class/power_supply/battery/capacity") ||
                                linkOrPathExists("/sys/class/power_supply/battery");
    checks.push_back({
        "battery_sysfs",
        "sensors_battery",
        "/sys/class/power_supply/battery",
        "present",
        batteryPresent ? "present" : "missing",
        batteryPresent ? "pass" : "critical_fail"
    });

    const std::string sensorDump = runShellCapture("dumpsys sensorservice 2>/dev/null | head -n 40");
    const bool hasRealSensor = sensorDump.find(primarySensorChip) != std::string::npos;
    const bool leaksGoldfishSensor = containsCaseInsensitive(sensorDump, "Goldfish") ||
                                     sensorDump.find("The Android Open Source Project") != std::string::npos;
    checks.push_back({
        "sensors_hal_live",
        "sensors_battery",
        "Live Sensor HAL Chip & Vendor Names",
        primarySensorChip + " (no Goldfish / AOSP vendor)",
        (hasRealSensor && !leaksGoldfishSensor) ? primarySensorChip : (leaksGoldfishSensor ? "leaked_goldfish_sensor" : "sensor_mismatch"),
        (hasRealSensor && !leaksGoldfishSensor) ? "pass" : "critical_fail"
    });

    // 6. System Features & Clean Product RRO Overlays
    const std::string featuresDump = runShellCapture("pm list features 2>/dev/null");
    const bool hasOEMFeature = featuresDump.find("feature:" + requiredFeature) != std::string::npos;
    checks.push_back({
        "system_features_oem",
        "build_properties",
        "PackageManager OEM Hardware Feature",
        requiredFeature,
        hasOEMFeature ? requiredFeature : "missing",
        hasOEMFeature ? "pass" : "critical_fail"
    });

    const bool hasSettingsEmuRRO = linkOrPathExists("/product/overlay/SettingsGoogle__auto_generated_rro_product.apk");
    const bool hasEmuConfigRRO = linkOrPathExists("/product/overlay/EmulatorConfigOverlay.apk");
    const bool hasRealPhoneRRO = linkOrPathExists("/product/overlay/DeviceSettingsOverlay.apk");
    checks.push_back({
        "rro_emulator_overlay_clean",
        "anti_emulator_stealth",
        "/product/overlay Real Phone RRO & Emulator Stripping",
        "stripped + DeviceSettingsOverlay active ('About phone')",
        (!hasSettingsEmuRRO && !hasEmuConfigRRO && hasRealPhoneRRO)
            ? "stripped_and_real_phone_rro_active"
            : (hasSettingsEmuRRO || hasEmuConfigRRO ? "emulator_rro_present" : "missing_real_phone_rro"),
        (!hasSettingsEmuRRO && !hasEmuConfigRRO && hasRealPhoneRRO) ? "pass" : "critical_fail"
    });

    // 7. Anti-Emulator Stealth Checks
    const std::string cmdline = readWholeFile("/proc/cmdline");
    const bool cmdlineReadable = !cmdline.empty();
    const bool leaksEmulatorCmdline = containsCaseInsensitive(cmdline, "goldfish") ||
                                      containsCaseInsensitive(cmdline, "ranchu") ||
                                      containsCaseInsensitive(cmdline, "qemu");
    std::string cmdlineObserved = "clean";
    std::string cmdlineSeverity = "pass";
    if (!cmdlineReadable) {
        struct stat cmdSt {};
        errno = 0;
        int probeFd = open("/proc/cmdline", O_RDONLY);
        const int openErr = errno;
        if (probeFd >= 0) {
            close(probeFd);
        }
        if (openErr == EACCES && lstat("/proc/cmdline", &cmdSt) == 0 && cmdSt.st_size == 0) {
            cmdlineObserved = "protected_kernel_procfs (0440 root:radio)";
            cmdlineSeverity = "pass";
        } else {
            cmdlineObserved = "unreadable_or_empty";
            cmdlineSeverity = "critical_fail";
        }
    } else if (leaksEmulatorCmdline) {
        cmdlineObserved = "leaked_emulator_token";
        cmdlineSeverity = "critical_fail";
    }
    checks.push_back({
        "stealth_cmdline",
        "anti_emulator_stealth",
        "/proc/cmdline emulator tokens",
        "clean or native SELinux-protected procfs (no goldfish/ranchu/qemu)",
        cmdlineObserved,
        cmdlineSeverity
    });

    const unsigned long hwcap = getauxval(AT_HWCAP);
    const unsigned long hwcap2 = getauxval(AT_HWCAP2);
    const bool hasSVE = (hwcap & (1UL << 22)) != 0UL;
    const bool hasSVE2 = (hwcap2 & (1UL << 1)) != 0UL;
    const bool hasAppleHostISA = (hwcap2 & (0xFFUL << 23)) != 0UL; // Apple M4-only SME* bits 23..30 (AFP bit 20 is valid ARMv9.2)
    const bool hwcap2Clean = !hasAppleHostISA && (!hasSVE2 || hasSVE);
    char hwcapHexBuf[32] = {0};
    std::snprintf(hwcapHexBuf, sizeof(hwcapHexBuf), "0x%lx", hwcap2);
    checks.push_back({
        "stealth_hwcap2_clean",
        "cpu_soc",
        "ARM64 AT_HWCAP2 ISA Fidelity",
        "no Apple host SME* or SVE2-without-SVE",
        hwcap2Clean ? std::string("clean (") + hwcapHexBuf + ")" : std::string("leaked_host_isa (") + hwcapHexBuf + ")",
        hwcap2Clean ? "pass" : "critical_fail"
    });

    const std::string btDump = runShellCapture(
        "dumpsys bluetooth_manager 2>/dev/null | grep -m 1 '  address:'"
    );
    const bool btLeaksDefault = containsCaseInsensitive(btDump, "BB:BB:BB");
    const bool btHasAddress = btDump.find("address:") != std::string::npos;
    checks.push_back({
        "network_bt_mac_live",
        "telephony_identity",
        "Live Bluetooth Controller BD_ADDR",
        "OEM OUI address (no BB:BB:BB:00:00:01)",
        (!btLeaksDefault && btHasAddress) ? btDump : (btLeaksDefault ? "leaked_BB:BB:BB:00:00:01" : "unavailable"),
        (!btLeaksDefault && btHasAddress) ? "pass" : "warning"
    });

    const std::string timeInState1 = readWholeFile("/sys/devices/system/cpu/cpu0/cpufreq/stats/time_in_state");
    usleep(80000);
    const std::string timeInState2 = readWholeFile("/sys/devices/system/cpu/cpu0/cpufreq/stats/time_in_state");
    const bool hasDummyFreq = (timeInState1.rfind("1 ", 0) == 0 ||
                               timeInState1.find("\n1 ") != std::string::npos ||
                               timeInState1.find("\n2 ") != std::string::npos);
    bool monotonic = !timeInState1.empty() && !timeInState2.empty();
    {
        std::istringstream s1(timeInState1);
        std::istringstream s2(timeInState2);
        std::string l1, l2;
        while (std::getline(s1, l1) && std::getline(s2, l2)) {
            unsigned long long f1 = 0, t1 = 0, f2 = 0, t2 = 0;
            if (std::sscanf(l1.c_str(), "%llu %llu", &f1, &t1) == 2 &&
                std::sscanf(l2.c_str(), "%llu %llu", &f2, &t2) == 2) {
                if (f1 != f2 || t2 < t1) {
                    monotonic = false;
                    break;
                }
            }
        }
    }
    const bool hasRealisticOpp = !timeInState1.empty() && !hasDummyFreq && monotonic;
    checks.push_back({
        "cpufreq_stats_clean",
        "cpu_soc",
        "CPUFreq stats/time_in_state OPP table & monotonicity",
        "monotonic profile OPP frequencies (no dummy_cpufreq 1/2 kHz)",
        hasRealisticOpp ? "monotonic_profile_opp_table_active"
                        : (hasDummyFreq ? "leaked_dummy_cpufreq_1_2_khz" : "non_monotonic_or_unavailable"),
        hasRealisticOpp ? "pass" : "critical_fail"
    });

    const std::string cpu0ClusterList = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu0/topology/cluster_cpus_list"));
    const std::string cpu0Related = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu0/cpufreq/related_cpus"));
    const std::string cpu0CapacityStr = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu0/cpu_capacity"));
    const int cpu0Capacity = std::atoi(cpu0CapacityStr.c_str());
    const bool multiCoreCluster0 = cpu0Related.find(' ') != std::string::npos;
    const bool clusterListCoherent = !cpu0ClusterList.empty() && (!multiCoreCluster0 || cpu0ClusterList.find('-') != std::string::npos);
    const bool capacityRealistic = (cpu0Capacity >= 200 && cpu0Capacity <= 600) || !multiCoreCluster0;
    checks.push_back({
        "cpu_topology_cluster_coherence",
        "cpu_soc",
        "CPU topology cluster_cpus_list & EAS IPC capacity",
        "cluster_cpus_list matches cluster & realistic IPC capacity",
        "list=" + cpu0ClusterList + " rel=" + cpu0Related + " cap=" + cpu0CapacityStr,
        (clusterListCoherent && capacityRealistic) ? "pass" : "critical_fail"
    });

    const std::string devCpuVariant = trimWhitespace(readWholeFile("/dev/cpu_variant:arm64"));
    const std::string propArtVariant = getSystemProperty("dalvik.vm.isa.arm64.variant");
    const bool cpuVariantSynced = !devCpuVariant.empty() && !propArtVariant.empty() && devCpuVariant == propArtVariant;
    checks.push_back({
        "dev_cpu_variant_sync",
        "cpu_soc",
        "/dev/cpu_variant:arm64 <-> dalvik.vm.isa.arm64.variant",
        propArtVariant,
        devCpuVariant,
        cpuVariantSynced ? "pass" : "critical_fail"
    });

    const bool hasAnyEmulatorPipe =
        linkOrPathExists("/dev/qemu_pipe") ||
        linkOrPathExists("/dev/android_pipe") ||
        linkOrPathExists("/dev/goldfish_pipe_dprctd") ||
        linkOrPathExists("/dev/goldfish_pipe") ||
        linkOrPathExists("/dev/goldfish_sync") ||
        linkOrPathExists("/dev/goldfish_address_space");
    checks.push_back({
        "stealth_qemu_pipe",
        "anti_emulator_stealth",
        "Legacy /dev/qemu_pipe & /dev/goldfish_* devices",
        "hidden",
        hasAnyEmulatorPipe ? "visible_in_dev" : "hidden",
        hasAnyEmulatorPipe ? "warning" : "pass"
    });

    const std::string mountinfo = readWholeFile("/proc/self/mountinfo");
    const bool hasOverlayMount = mountinfo.find("/mnt/.ovl") != std::string::npos ||
                                 mountinfo.find(" - overlay overlay ") != std::string::npos;
    const bool hasPropBindMount = mountinfo.find("/build.prop ") != std::string::npos ||
                                  mountinfo.find(".qti_ipc/bp") != std::string::npos;
    const bool mountinfoClean = !mountinfo.empty() && !hasOverlayMount && !hasPropBindMount;
    checks.push_back({
        "mountinfo_zero_overlays",
        "anti_emulator_stealth",
        "/proc/self/mountinfo zero overlayfs & build.prop bind-mounts",
        "0 overlayfs mounts & 0 build.prop bind-mounts (offline-baked)",
        mountinfoClean ? "clean_native_ro_ext4_erofs"
                       : (hasOverlayMount ? "overlayfs_present" : "build_prop_bind_mount_present"),
        mountinfoClean ? "pass" : "warning"
    });

    struct statvfs dataFs {};
    unsigned long long dataTotalGiB = 0;
    if (statvfs("/data", &dataFs) == 0) {
        dataTotalGiB = (static_cast<unsigned long long>(dataFs.f_blocks) *
                        static_cast<unsigned long long>(dataFs.f_frsize)) /
                       (1024ULL * 1024ULL * 1024ULL);
    }
    const bool storageRealistic = dataTotalGiB >= 64ULL;
    checks.push_back({
        "storage_capacity_realistic",
        "build_properties",
        "/data partition storage capacity",
        ">= 64 GiB (profile sparse userdata)",
        std::to_string(dataTotalGiB) + " GiB",
        storageRealistic ? "pass" : "warning"
    });

    const std::string psOut = runShellCapture("ps -A -o ARGS 2>/dev/null");
    const bool hasEmuProcess =
        psOut.find("qemu-props") != std::string::npos ||
        psOut.find("libgoldfish-rild") != std::string::npos ||
        psOut.find("bt_vhci_forwarder") != std::string::npos ||
        psOut.find(".ranchu") != std::string::npos ||
        psOut.find(".mock") != std::string::npos ||
        psOut.find("-service.example") != std::string::npos ||
        psOut.find("-service.software") != std::string::npos;
    checks.push_back({
        "vendor_hal_process_names_clean",
        "anti_emulator_stealth",
        "Running vendor HAL & init daemon process names",
        "0 ranchu/goldfish/qemu-props/mock/example/bt_vhci processes",
        hasEmuProcess ? "emulator_hal_process_visible" : "clean_oem_hal_daemons",
        hasEmuProcess ? "warning" : "pass"
    });

    const std::string oggTags = trimWhitespace(runShellCapture("grep -l -a -E 'Lavf|Lavc' /product/media/audio/ringtones/*.ogg /product/media/audio/notifications/*.ogg /product/media/audio/alarms/*.ogg 2>/dev/null"));
    const bool audioHeadersClean = oggTags.empty();
    checks.push_back({
        "oem_audio_vorbis_clean",
        "anti_emulator_stealth",
        "OEM Ogg Vorbis audio headers (no FFmpeg Lavf/Lavc)",
        "clean_vorbis_vendor_headers",
        audioHeadersClean ? "clean_vorbis_vendor_headers" : oggTags,
        audioHeadersClean ? "pass" : "warning"
    });

    const std::string procModules = readWholeFile("/proc/modules");
    const bool hasEmuModule =
        procModules.find("goldfish_") != std::string::npos ||
        procModules.find("virtio_") != std::string::npos ||
        procModules.find("mac80211_hwsim") != std::string::npos ||
        procModules.find("dummy_cpufreq") != std::string::npos;
    checks.push_back({
        "proc_modules_zero_emulator",
        "anti_emulator_stealth",
        "/proc/modules free of emulator/virtio/goldfish kernel modules",
        "0 goldfish/virtio/hwsim/dummy_cpufreq modules loaded",
        hasEmuModule ? "emulator_ko_modules_loaded" : "clean_built_in_kernel_modules",
        hasEmuModule ? "warning" : "pass"
    });

    int cpufreqPolicyCount = 0;
    if (DIR* d = opendir("/sys/devices/system/cpu/cpufreq")) {
        while (struct dirent* ent = readdir(d)) {
            if (std::string(ent->d_name).rfind("policy", 0) == 0) {
                ++cpufreqPolicyCount;
            }
        }
        closedir(d);
    }
    const bool cpufreqPoliciesRealistic = cpufreqPolicyCount >= 1 && cpufreqPolicyCount <= 4;
    checks.push_back({
        "cpufreq_cluster_policies",
        "cpu_soc",
        "Linux CPUFreq cluster policy count (/sys/devices/system/cpu/cpufreq)",
        "1..4 authentic cluster policies (not 8 dummy_cpufreq policies)",
        std::to_string(cpufreqPolicyCount) + " policies",
        cpufreqPoliciesRealistic ? "pass" : "warning"
    });

    int validThermalZoneCount = 0;
    if (DIR* d = opendir("/sys/class/thermal")) {
        while (struct dirent* ent = readdir(d)) {
            std::string name(ent->d_name);
            if (name.rfind("thermal_zone", 0) == 0) {
                const std::string zType = trimWhitespace(readWholeFile("/sys/class/thermal/" + name + "/type"));
                const std::string zTemp = trimWhitespace(readWholeFile("/sys/class/thermal/" + name + "/temp"));
                if (!zType.empty() && !zTemp.empty()) {
                    ++validThermalZoneCount;
                }
            }
        }
        closedir(d);
    }
    const bool thermalZonesActive = validThermalZoneCount >= 4;
    checks.push_back({
        "thermal_multi_zone_active",
        "cpu_soc",
        "Hardware thermal zones (/sys/class/thermal/thermal_zone*)",
        ">= 4 active hardware thermal zones",
        std::to_string(validThermalZoneCount) + " zones",
        thermalZonesActive ? "pass" : "warning"
    });

    const bool hasAnyQtiIpcMount = mountinfo.find(".qti_ipc") != std::string::npos;
    checks.push_back({
        "mountinfo_zero_qti_ipc_mounts",
        "anti_emulator_stealth",
        "/proc/self/mountinfo zero .qti_ipc bind-mounts (proc/sysfs native)",
        "0 .qti_ipc mounts",
        hasAnyQtiIpcMount ? "qti_ipc_bind_mount_present" : "zero_qti_ipc_mounts",
        hasAnyQtiIpcMount ? "warning" : "pass"
    });

    const std::string l3CacheSize = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu0/cache/index3/size"));
    const bool hasCacheTopology = !l3CacheSize.empty();
    checks.push_back({
        "cpu_cache_topology_present",
        "cpu_soc",
        "Native ARM64 L1/L2/L3 cache hierarchy (/sys/devices/system/cpu/cpu0/cache)",
        "L3 shared cache size present",
        hasCacheTopology ? ("L3=" + l3CacheSize) : "missing_cache_size",
        hasCacheTopology ? "pass" : "warning"
    });

    const bool hasVendorEmuLib =
        linkOrPathExists("/vendor/lib64/libGoldfishProfiler.so") ||
        linkOrPathExists("/vendor/lib64/libandroidemu.so") ||
        linkOrPathExists("/vendor/lib64/libOpenglSystemCommon.so") ||
        linkOrPathExists("/vendor/lib64/lib_renderControl_enc.so") ||
        linkOrPathExists("/vendor/lib64/libcuttlefish-ril-2.so") ||
        linkOrPathExists("/vendor/lib64/neuralnetworks_sample_sl_driver_prebuilt.so");
    checks.push_back({
        "vendor_lib64_zero_emu_sonames",
        "anti_emulator_stealth",
        "/vendor/lib64 free of goldfish/androidemu/OpenglSystemCommon/cuttlefish SONAMEs",
        "clean_neutralized_vendor_libs",
        hasVendorEmuLib ? "emulator_soname_present" : "clean_neutralized_vendor_libs",
        hasVendorEmuLib ? "warning" : "pass"
    });

    const std::string cpuidleDrv = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpuidle/current_driver"));
    const bool cpuidleActive = !cpuidleDrv.empty() && cpuidleDrv != "none";
    checks.push_back({
        "cpu_cpuidle_active",
        "cpu_soc",
        "ARM64 CPUIdle driver (/sys/devices/system/cpu/cpuidle/current_driver)",
        "psci_idle (not none)",
        cpuidleDrv.empty() ? "missing" : cpuidleDrv,
        cpuidleActive ? "pass" : "warning"
    });

    const std::string socFamily = trimWhitespace(readWholeFile("/sys/devices/soc0/family"));
    const std::string socMachine = trimWhitespace(readWholeFile("/sys/devices/soc0/machine"));
    const bool soc0Present = !socFamily.empty() && !socMachine.empty();
    checks.push_back({
        "soc0_device_present",
        "cpu_soc",
        "Linux SoC bus descriptor (/sys/devices/soc0/{family,machine})",
        "authentic SoC family & machine",
        soc0Present ? (socFamily + "/" + socMachine) : "missing",
        soc0Present ? "pass" : "warning"
    });

    const std::string inputDump = runShellCapture("dumpsys input 2>/dev/null | grep -E 'vendor=0x0627'");
    const bool inputNoQemuVendor = inputDump.empty();
    checks.push_back({
        "input_zero_qemu_vendor_id",
        "anti_emulator_stealth",
        "Input devices free of QEMU Vendor ID (0x0627)",
        "zero_0x0627_devices",
        inputNoQemuVendor ? "zero_0x0627_devices" : trimWhitespace(inputDump),
        inputNoQemuVendor ? "pass" : "warning"
    });

    const std::string otaList = runShellCapture("unzip -l /system/etc/security/otacerts.zip 2>/dev/null");
    std::string otaLower = otaList;
    for (char& ch : otaLower) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    const bool otaClean = !otaList.empty() && otaLower.find("emulator") == std::string::npos;
    checks.push_back({
        "otacerts_clean_oem_key",
        "anti_emulator_stealth",
        "/system/etc/security/otacerts.zip free of emulator key path",
        "clean_oem_releasekey",
        otaClean ? "clean_oem_releasekey" : "emulator_key_path_found",
        otaClean ? "pass" : "warning"
    });

    const bool mountinfoNoVirtioMmio = mountinfo.find("virtio_mmio") == std::string::npos;
    checks.push_back({
        "mountinfo_zero_virtio_mmio",
        "anti_emulator_stealth",
        "/proc/self/mountinfo free of virtio_mmio block paths",
        "zero_virtio_mmio_mounts",
        mountinfoNoVirtioMmio ? "zero_virtio_mmio_mounts" : "virtio_mmio_in_mountinfo",
        mountinfoNoVirtioMmio ? "pass" : "warning"
    });

    bool thermalInertiaOk = true;
    {
        const std::string t0a = trimWhitespace(readWholeFile("/sys/class/thermal/thermal_zone0/temp"));
        const std::string t0b = trimWhitespace(readWholeFile("/sys/class/thermal/thermal_zone0/temp"));
        const std::string t1a = trimWhitespace(readWholeFile("/sys/class/thermal/thermal_zone1/temp"));
        const std::string t1b = trimWhitespace(readWholeFile("/sys/class/thermal/thermal_zone1/temp"));
        if (t0a.empty() || t0b.empty() || t1a.empty() || t1b.empty()) {
            thermalInertiaOk = false;
        } else {
            const int d0 = std::abs(std::atoi(t0a.c_str()) - std::atoi(t0b.c_str()));
            const int d1 = std::abs(std::atoi(t1a.c_str()) - std::atoi(t1b.c_str()));
            if (d0 > 100 || d1 > 100) {
                thermalInertiaOk = false;
            }
        }
    }
    checks.push_back({
        "thermal_coherent_inertia",
        "cpu_soc",
        "Thermal sensors exhibit physical thermal inertia on rapid reads",
        "delta <= 100 mC across immediate back-to-back reads",
        thermalInertiaOk ? "coherent_stable" : "unphysical_prng_jump",
        thermalInertiaOk ? "pass" : "warning"
    });

    const std::string hwPropsFan = runShellCapture("dumpsys hardware_properties 2>/dev/null | grep -i 'Fan speed'");
    const bool zeroFans = hwPropsFan.empty() || hwPropsFan.find("[]") != std::string::npos;
    checks.push_back({
        "hardware_props_zero_fans",
        "anti_emulator_stealth",
        "HardwarePropertiesManager reports zero cooling fans on smartphone",
        "Fan speed: []",
        hwPropsFan.empty() ? "unavailable" : trimWhitespace(hwPropsFan),
        zeroFans ? "pass" : "warning"
    });

    const bool zeroHwsim0 = !linkOrPathExists("/sys/class/net/hwsim0");
    checks.push_back({
        "net_zero_hwsim0",
        "anti_emulator_stealth",
        "Network stack free of mac80211_hwsim monitor interface hwsim0",
        "hwsim0_absent",
        zeroHwsim0 ? "hwsim0_absent" : "hwsim0_present",
        zeroHwsim0 ? "pass" : "warning"
    });

    const bool otaTimestampHistorical = !otaList.empty() && otaList.find("2009-01-01") != std::string::npos;
    checks.push_back({
        "otacerts_not_before_historical",
        "anti_emulator_stealth",
        "/system/etc/security/otacerts.zip historical AOSP entry timestamp",
        "2009-01-01 entry timestamp (no 2026 build-date paradox)",
        otaTimestampHistorical ? "2009-01-01_aligned" : "non_aosp_zip_timestamp",
        otaTimestampHistorical ? "pass" : "warning"
    });

    const std::string mntBlkMeta = getSystemProperty("dev.mnt.blk.metadata");
    const std::string mntDevMeta = getSystemProperty("dev.mnt.dev.metadata");
    const std::string mntRootMeta = getSystemProperty("dev.mnt.rootdisk.metadata");
    const bool mntMetaClean =
        mntBlkMeta.rfind("vd", 0) != 0 &&
        mntDevMeta.rfind("vd", 0) != 0 &&
        mntRootMeta.rfind("vd", 0) != 0;
    checks.push_back({
        "dev_mnt_metadata_ufs",
        "anti_emulator_stealth",
        "dev.mnt.*.metadata storage block names (no virtio vd*)",
        "UFS sd* (no vdd/vdd1)",
        "blk=" + mntBlkMeta + " dev=" + mntDevMeta + " rootdisk=" + mntRootMeta,
        mntMetaClean ? "pass" : "warning"
    });

    const std::string touchMajorDump = runShellCapture("dumpsys input 2>/dev/null | grep -m 1 'TouchMajor:'");
    const bool touchMajorClamped =
        !touchMajorDump.empty() && touchMajorDump.find("2147483647") == std::string::npos;
    checks.push_back({
        "touchscreen_touchmajor_clamped",
        "anti_emulator_stealth",
        "Touchscreen ABS_MT_TOUCH_MAJOR realistic max range (<=255)",
        "max<=255 (no INT32_MAX 2147483647)",
        touchMajorDump.empty() ? "unavailable" : trimWhitespace(touchMajorDump),
        touchMajorClamped ? "pass" : "warning"
    });

    const std::string psQemuProps = trimWhitespace(runShellCapture("ps -A -Z 2>/dev/null | grep -E 'u:r:(qemu_props|oem_hw_ctl):'"));
    checks.push_back({
        "ps_zero_qemu_props_domain",
        "anti_emulator_stealth",
        "Running process table free of u:r:qemu_props:s0 daemon",
        "zero_qemu_props_processes",
        psQemuProps.empty() ? "zero_qemu_props_processes" : psQemuProps,
        psQemuProps.empty() ? "pass" : "warning"
    });

    const std::string gpuSymLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'goldfish_vulkan|getGoldfishSyncFd|EmulatorFeatureInfo|gfxstream2vk|qemu_pipe_open|VirtGpuDevice|renderControl_encoder' "
        "/vendor/lib64/egl/libEGL_qti_hw00.so /vendor/lib64/hw/vulkan.qti_hw.so "
        "/vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/libadreno_render_ctrl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_libs_clean_symbols",
        "gpu_graphics",
        "Vendor GPU shared libraries free of goldfish/gfxstream/qemu_pipe/VirtGpu/renderControl symbols",
        "zero_emulator_gpu_symbols",
        gpuSymLeak.empty() ? "zero_emulator_gpu_symbols" : gpuSymLeak,
        gpuSymLeak.empty() ? "pass" : "warning"
    });

    const std::string sensorFullDump = runShellCapture("dumpsys sensorservice 2>/dev/null | head -n 60");
    const bool sensorsNoDataInject = sensorFullDump.find("data-injection") == std::string::npos;
    const bool sensorsHasSSC = sensorFullDump.find("0x00000101") != std::string::npos;
    const bool sensorsMultiVendor =
        sensorFullDump.find("AKM") != std::string::npos ||
        sensorFullDump.find("Bosch") != std::string::npos ||
        sensorFullDump.find("ams AG") != std::string::npos;
    checks.push_back({
        "sensors_proxy_active_and_noisy",
        "sensors_battery",
        "Sensors HAL proxy active (SSC handles, multi-vendor chips, zero data-injection)",
        "0x00000101 + per-chip vendor + no data-injection",
        (sensorsNoDataInject && sensorsHasSSC && sensorsMultiVendor)
            ? "sensors_proxy_verified_active"
            : ("noInj=" + std::to_string(sensorsNoDataInject) + " ssc=" + std::to_string(sensorsHasSSC) + " multiV=" + std::to_string(sensorsMultiVendor)),
        (sensorsNoDataInject && sensorsHasSSC && sensorsMultiVendor) ? "pass" : "critical_fail"
    });

    const std::string gpioKeysDump = runShellCapture("dumpsys input 2>/dev/null | grep -A 3 'gpio-keys' | head -n 6");
    const bool gpioNoAlpha = !gpioKeysDump.empty() && gpioKeysDump.find("ALPHAKEY") == std::string::npos;
    checks.push_back({
        "gpiokeys_zero_alphakey",
        "anti_emulator_stealth",
        "gpio-keys hardware button input free of QWERTY ALPHAKEY class",
        "Classes: KEYBOARD (no ALPHAKEY)",
        gpioNoAlpha ? "clean_hardware_buttons_only" : trimWhitespace(gpioKeysDump),
        gpioNoAlpha ? "pass" : "warning"
    });

    const bool isMaliGpu = getSystemProperty("ro.hardware.egl") == "mali";
    if (!isMaliGpu) {
        const std::string gpuBusy1 = trimWhitespace(readWholeFile("/sys/class/kgsl/kgsl-3d0/gpubusy"));
        const std::string gpuBusy2 = trimWhitespace(readWholeFile("/sys/class/kgsl/kgsl-3d0/gpubusy"));
        const bool gpuBusyRealistic =
            !gpuBusy1.empty() && !gpuBusy2.empty() &&
            gpuBusy1 != "0 1" && gpuBusy2 != "0 1" &&
            gpuBusy1 != gpuBusy2;
        checks.push_back({
            "gpubusy_non_quantized",
            "gpu_graphics",
            "KGSL gpubusy telemetry dynamic and non-frozen across consecutive reads",
            "dynamic non-zero busy/total windows",
            gpuBusyRealistic ? (gpuBusy1 + " -> " + gpuBusy2) : ("static_or_invalid:" + gpuBusy1),
            gpuBusyRealistic ? "pass" : "warning"
        });
    } else {
        const bool noKgslOnMali = !linkOrPathExists("/sys/class/kgsl/kgsl-3d0");
        checks.push_back({
            "gpubusy_non_quantized",
            "gpu_graphics",
            "ARM Mali profile omits Qualcomm KGSL sysfs cleanly",
            "no_kgsl_on_mali",
            noKgslOnMali ? "no_kgsl_on_mali" : "unexpected_kgsl_on_mali",
            noKgslOnMali ? "pass" : "warning"
        });
    }

    const std::string displaySettingsText = readWholeFile("/vendor/etc/display_settings.xml");
    const bool displaySettingsClean =
        displaySettingsText.find("emulator") == std::string::npos &&
        displaySettingsText.find("goldfish") == std::string::npos &&
        displaySettingsText.find("virtio") == std::string::npos;
    checks.push_back({
        "vendor_display_settings_clean",
        "anti_emulator_stealth",
        "/vendor/etc/display_settings.xml free of emulator multidisplay entries",
        "zero emulator/goldfish/virtio tokens",
        displaySettingsClean ? "clean_display_settings" : "emulator_entries_present",
        displaySettingsClean ? "pass" : "warning"
    });

    const std::string noticeLeak = trimWhitespace(runShellCapture(
        "gzip -dc /vendor/etc/NOTICE.xml.gz /system_ext/etc/NOTICE.xml.gz /product/etc/NOTICE.xml.gz 2>/dev/null "
        "| grep -iE '<file-name[^>]*(goldfish|ranchu|qemu|emulator|virtio_input|cuttlefish)' | head -n 3"
    ));
    checks.push_back({
        "partition_notice_clean",
        "anti_emulator_stealth",
        "Partition NOTICE.xml.gz manifests free of emulator/ranchu/goldfish file entries",
        "zero_emulator_notice_entries",
        noticeLeak.empty() ? "zero_emulator_notice_entries" : noticeLeak,
        noticeLeak.empty() ? "pass" : "warning"
    });

    const std::string geteventDump = runShellCapture("getevent -p 2>/dev/null");
    const bool touchHasDirect = geteventDump.find("INPUT_PROP_DIRECT") != std::string::npos;
    const bool keysHaveNoLeds = geteventDump.find("LED (0011)") == std::string::npos;
    checks.push_back({
        "touchscreen_prop_direct",
        "anti_emulator_stealth",
        "Touchscreen reports INPUT_PROP_DIRECT and hardware keys expose zero PC LEDs",
        "INPUT_PROP_DIRECT=1, PC_LED=0",
        "direct=" + std::to_string(touchHasDirect) + " no_pc_led=" + std::to_string(keysHaveNoLeds),
        (touchHasDirect && keysHaveNoLeds) ? "pass" : "warning"
    });

    const std::string secOverlayCtx = trimWhitespace(runShellCapture("ls -Z /product/overlay/DeviceSettingsOverlay.apk 2>/dev/null"));
    const bool secOverlaySystemCtx = secOverlayCtx.find("u:object_r:system_file:s0") != std::string::npos;
    checks.push_back({
        "sec_overlay_selinux_system_file",
        "anti_emulator_stealth",
        "/product/overlay/DeviceSettingsOverlay.apk labeled u:object_r:system_file:s0",
        "u:object_r:system_file:s0",
        secOverlayCtx.empty() ? "missing" : secOverlayCtx,
        secOverlaySystemCtx ? "pass" : "warning"
    });

    const std::string telDump = runShellCapture("dumpsys telephony.registry 2>/dev/null | grep 'mServiceState=' | head -n 2");
    const bool telMncValid = !telDump.empty() && telDump.find("mMnc=null") == std::string::npos && telDump.find("mMnc=") != std::string::npos;
    checks.push_back({
        "telephony_cell_mnc_valid",
        "telephony_identity",
        "Telephony CellIdentityLte exposes valid non-null MNC",
        "mMnc=<2-3 digits> (no mMnc=null)",
        telMncValid ? "valid_lte_mnc" : (telDump.empty() ? "empty_telephony_dump" : "mnc_null_or_missing"),
        telMncValid ? "pass" : "warning"
    });

    const std::string gpuRodataLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'VIRTGPU_PARAM_|b\\.android\\.com|emuglGLESv|Failed to get host connection|Failed to get Vulkan encoder|stalled on host decoding|host physical devices|CREATE_GUEST_HANDLE|HOST_VISIBLE' "
        "/vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_gl1.so /vendor/lib64/libadreno_gl2.so "
        "/vendor/lib64/libadreno_render_ctrl.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/egl/libGLESv1_CM_adreno.so /vendor/lib64/hw/vulkan.qti_hw.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_rodata_clean_stage10",
        "gpu_graphics",
        "Vendor GPU SP-HAL .rodata free of virtgpu/emugl/host-connection/b.android.com diagnostics",
        "zero_gpu_rodata_leaks",
        gpuRodataLeak.empty() ? "zero_gpu_rodata_leaks" : gpuRodataLeak,
        gpuRodataLeak.empty() ? "pass" : "warning"
    });

    const std::string initSysExtRead = trimWhitespace(runShellCapture("cat /system_ext/etc/init/init.system_ext.rc 2>/dev/null | grep -i qemu"));
    checks.push_back({
        "init_system_ext_rc_locked",
        "anti_emulator_stealth",
        "/system_ext/etc/init/init.system_ext.rc inaccessible to unprivileged shell/apps",
        "locked_0600_root_only",
        initSysExtRead.empty() ? "locked_0600_root_only" : "qemu_triggers_readable",
        initSysExtRead.empty() ? "pass" : "warning"
    });

    const std::string mapperLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'GoldfishMapper|glesv2_enc' /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so /vendor/lib64/libadreno_gl2.so 2>/dev/null"
    ));
    checks.push_back({
        "mapper_clean_no_goldfish",
        "gpu_graphics",
        "Mapper@3.0 and GL2 SP-HAL free of GoldfishMapper/glesv2_enc tokens",
        "zero_mapper_goldfish_leaks",
        mapperLeak.empty() ? "zero_mapper_goldfish_leaks" : mapperLeak,
        mapperLeak.empty() ? "pass" : "warning"
    });

    const std::string frontCamText = runShellCapture("cat /vendor/etc/config/*_camera_front.json 2>/dev/null");
    const bool frontCamSingle =
        !frontCamText.empty() &&
        frontCamText.find("LOGICAL_MULTI_CAMERA") == std::string::npos &&
        frontCamText.find("logicalMultiCamera.physicalIds") == std::string::npos;
    checks.push_back({
        "camera_front_single_sensor_12mp",
        "anti_emulator_stealth",
        "Front camera config is a clean single-sensor 12MP selfie camera (no bogus physicalIds)",
        "single_sensor_front_camera",
        frontCamSingle ? "single_sensor_front_camera" : "logical_multicam_on_front",
        frontCamSingle ? "pass" : "warning"
    });

    const std::string tzTripTemp = trimWhitespace(readWholeFile("/sys/class/thermal/thermal_zone2/trip_point_0_temp"));
    const long tzTripVal = std::strtol(tzTripTemp.c_str(), nullptr, 10);
    const bool hasTrips = tzTripVal >= 40000L && tzTripVal <= 120000L;
    checks.push_back({
        "thermal_zones_have_trip_points",
        "cpu_soc",
        "Thermal zones expose authentic passive/hot/critical trip_point_* thresholds",
        "40000..120000 mC trip_point_0_temp",
        tzTripTemp.empty() ? "missing" : tzTripTemp,
        hasTrips ? "pass" : "warning"
    });

    if (!isMaliGpu) {
        const std::string kgslTempStr = trimWhitespace(readWholeFile("/sys/class/kgsl/kgsl-3d0/temp"));
        const long kgslTempVal = std::strtol(kgslTempStr.c_str(), nullptr, 10);
        std::string gpussTempStr;
        for (int z = 0; z < 20; ++z) {
            const std::string zBase = "/sys/class/thermal/thermal_zone" + std::to_string(z);
            if (trimWhitespace(readWholeFile(zBase + "/type")) == "gpuss-0") {
                gpussTempStr = trimWhitespace(readWholeFile(zBase + "/temp"));
                break;
            }
        }
        const long gpussTempVal = std::strtol(gpussTempStr.c_str(), nullptr, 10);
        const bool kgslTracksGpu = kgslTempVal >= 25000L && gpussTempVal >= 25000L && std::labs(kgslTempVal - gpussTempVal) <= 500L;
        checks.push_back({
            "kgsl_temp_tracks_gpuss",
            "gpu_graphics",
            "KGSL /sys/class/kgsl/kgsl-3d0/temp tracks live gpuss-0 TSENS thermal zone",
            "|kgsl_temp - gpuss0_temp| <= 500 mC",
            "kgsl=" + kgslTempStr + " gpuss0=" + gpussTempStr,
            kgslTracksGpu ? "pass" : "warning"
        });
    } else {
        std::string g3dTempStr;
        for (int z = 0; z < 20; ++z) {
            const std::string zBase = "/sys/class/thermal/thermal_zone" + std::to_string(z);
            if (trimWhitespace(readWholeFile(zBase + "/type")) == "G3D") {
                g3dTempStr = trimWhitespace(readWholeFile(zBase + "/temp"));
                break;
            }
        }
        const long g3dTempVal = std::strtol(g3dTempStr.c_str(), nullptr, 10);
        const bool g3dValid = g3dTempVal >= 25000L && g3dTempVal <= 85000L;
        checks.push_back({
            "kgsl_temp_tracks_gpuss",
            "gpu_graphics",
            "Mali G3D thermal zone active with realistic operating temperature",
            "25000..85000 mC",
            "G3D=" + g3dTempStr,
            g3dValid ? "pass" : "warning"
        });
    }

    const std::string battCtx = trimWhitespace(runShellCapture("ls -Z /sys/class/power_supply/battery/capacity 2>/dev/null"));
    const bool battSelinuxOk = battCtx.find("sysfs_batteryinfo") != std::string::npos;
    checks.push_back({
        "battery_sysfs_selinux_batteryinfo",
        "sensors_battery",
        "Battery power_supply sysfs labeled u:object_r:sysfs_batteryinfo:s0",
        "sysfs_batteryinfo",
        battCtx.empty() ? "unreadable" : battCtx,
        battSelinuxOk ? "pass" : "warning"
    });

    const std::string selinuxLeak = trimWhitespace(runShellCapture(
        "cat /vendor/etc/selinux/vendor_file_contexts /vendor/etc/selinux/vendor_property_contexts /vendor/etc/selinux/vendor_sepolicy.cil 2>/dev/null | head -c 64"
    ));
    checks.push_back({
        "vendor_selinux_policy_locked",
        "anti_emulator_stealth",
        "/vendor/etc/selinux policy & context files locked 0640 root:system (unreadable to apps/shell)",
        "locked_0640_root_system",
        selinuxLeak.empty() ? "locked_0640_root_system" : "readable_by_shell",
        selinuxLeak.empty() ? "pass" : "warning"
    });

    const std::string ranchuEtcLeak = trimWhitespace(runShellCapture(
        "ls /vendor/etc/fstab.ranchu /vendor/etc/init/hw/init.ranchu.rc 2>/dev/null"
    ));
    checks.push_back({
        "vendor_ranchu_fstab_init_hidden",
        "anti_emulator_stealth",
        "No visible /vendor/etc/fstab.ranchu or /vendor/etc/init/hw/init.ranchu.rc to unprivileged apps/shell",
        "zero_ranchu_etc_entries",
        ranchuEtcLeak.empty() ? "zero_ranchu_etc_entries" : ranchuEtcLeak,
        ranchuEtcLeak.empty() ? "pass" : "warning"
    });

    const std::string gpuHostLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'HostDriverCaps|queryAndSetHostComposition|ExtendedRCEncoderContext|rcGetHostExtensionsString|rcComposeWithoutPost|rcFlushWindowColorBuffer|Failed to establish connection with the host' "
        "/vendor/lib64/egl/libEGL_qti_hw00.so /vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_render_ctrl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_host_tokens_clean_stage12",
        "gpu_graphics",
        "Vendor EGL/GSL/RenderCtrl ELFs free of HostDriverCaps/rcCompose/rcFlush/host-connection tokens",
        "zero_gpu_host_tokens",
        gpuHostLeak.empty() ? "zero_gpu_host_tokens" : gpuHostLeak,
        gpuHostLeak.empty() ? "pass" : "warning"
    });

    const std::string idcCursorLeak = trimWhitespace(runShellCapture(
        "grep -i 'cursor\\.' /vendor/usr/idc/*.idc 2>/dev/null"
    ));
    checks.push_back({
        "touchscreen_idc_no_cursor_mode",
        "anti_emulator_stealth",
        "Touchscreen IDC free of emulator cursor.mode / cursor.orientationAware directives",
        "clean_touchscreen_idc",
        idcCursorLeak.empty() ? "clean_touchscreen_idc" : idcCursorLeak,
        idcCursorLeak.empty() ? "pass" : "warning"
    });

    const std::string socSerial = trimWhitespace(readWholeFile("/sys/devices/soc0/serial_number"));
    const std::string socHwPlat = trimWhitespace(readWholeFile("/sys/devices/soc0/hw_platform"));
    const std::string socPmic = trimWhitespace(readWholeFile("/sys/devices/soc0/pmic_model"));
    const bool socExtendedOk = !socSerial.empty() && !socHwPlat.empty() && !socPmic.empty();
    checks.push_back({
        "soc0_qcom_extended_attrs",
        "cpu_soc",
        "/sys/devices/soc0 exposes authentic extended attributes (serial_number, hw_platform, pmic_model, foundry_id)",
        "non-empty extended soc0 attributes",
        socExtendedOk ? ("serial=" + socSerial + " plat=" + socHwPlat + " pmic=" + socPmic) : "missing_extended_soc0",
        socExtendedOk ? "pass" : "warning"
    });

    const std::string cpu0Freq = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"));
    const std::string cpu1Freq = trimWhitespace(readWholeFile("/sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq"));
    const bool cpufreqCoherent = !cpu0Freq.empty() && cpu0Freq == cpu1Freq;
    checks.push_back({
        "cpufreq_cluster_coherence",
        "cpu_soc",
        "Shared affected_cpus (cpu0/cpu1) report coherent scaling_cur_freq",
        "cpu0_freq == cpu1_freq",
        "cpu0=" + cpu0Freq + " cpu1=" + cpu1Freq,
        cpufreqCoherent ? "pass" : "warning"
    });

    const std::string camPixelTagLeak = trimWhitespace(runShellCapture(
        "grep -l -E '2080374781|1703936|1703937|1703938' /vendor/etc/config/*_camera_*.json 2>/dev/null"
    ));
    checks.push_back({
        "camera_zero_pixel_vendor_tags",
        "anti_emulator_stealth",
        "Camera JSON configs free of Pixel hdrplus (-2080374781) and stale logicalMultiCamera key IDs",
        "zero_camera_tag_leaks",
        camPixelTagLeak.empty() ? "zero_camera_tag_leaks" : camPixelTagLeak,
        camPixelTagLeak.empty() ? "pass" : "warning"
    });

    const std::string ueventRead = trimWhitespace(runShellCapture("cat /vendor/etc/ueventd.rc /vendor/ueventd.rc 2>/dev/null | head -c 32"));
    checks.push_back({
        "vendor_ueventd_rc_locked",
        "anti_emulator_stealth",
        "/vendor/etc/ueventd.rc and /vendor/ueventd.rc locked 0600 root:root",
        "locked_0600_root_only",
        ueventRead.empty() ? "locked_0600_root_only" : "readable_by_shell",
        ueventRead.empty() ? "pass" : "warning"
    });

    const std::string gpuRcRpcLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'rcGetRendererVersion|rcGetGLString|rcCreateColorBuffer|rcBindTexture|queryHostExtensions|queryAndSetHostSideTracingSupport|9rcEncoderEv' "
        "/vendor/lib64/egl/libEGL_qti_hw00.so /vendor/lib64/libadreno_render_ctrl.so /vendor/lib64/libadreno_sys_common0.so /vendor/lib64/hw/vulkan.qti_hw.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_rc_rpc_tokens_stage13",
        "gpu_graphics",
        "Vendor GPU ELFs free of rcGet*/rcCreate*/rcBind*/queryHostExtensions/rcEncoder RPC tokens",
        "zero_rc_rpc_tokens",
        gpuRcRpcLeak.empty() ? "zero_rc_rpc_tokens" : gpuRcRpcLeak,
        gpuRcRpcLeak.empty() ? "pass" : "warning"
    });

    const bool isGoogleBrand = containsCaseInsensitive(getSystemProperty("ro.product.brand"), "google");
    const std::string camGoogleSection = isGoogleBrand
        ? ""
        : trimWhitespace(runShellCapture(
            "dumpsys media.camera 2>/dev/null | grep -E 'com\\.google\\.hal\\.logicalcamera|com\\.google\\.internal|hdrplus\\.PayloadFrames'"
        ));
    checks.push_back({
        "camera_hal_zero_google_sections",
        "anti_emulator_stealth",
        "Camera HAL vendor tag sections aligned with device OEM (no Google tags on non-Google OEMs)",
        "oem_aligned_camera_sections",
        camGoogleSection.empty() ? "oem_aligned_camera_sections" : "google_camera_section_present",
        camGoogleSection.empty() ? "pass" : "warning"
    });

    const std::string clangCommentLeak = trimWhitespace(runShellCapture(
        "grep -l -a 'clang version 19\\.' /vendor/lib64/egl/libEGL_adreno.so /vendor/lib64/egl/libGLESv2_adreno.so /vendor/lib64/hw/vulkan.adreno.so 2>/dev/null"
    ));
    checks.push_back({
        "guestnative_no_future_clang_comment",
        "gpu_graphics",
        "Vendor GPU SP-HAL binaries stripped of future clang 19.x .comment toolchain banner",
        "zero_future_clang_comment",
        clangCommentLeak.empty() ? "zero_future_clang_comment" : clangCommentLeak,
        clangCommentLeak.empty() ? "pass" : "warning"
    });

    const std::string guestOpLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E '4base5guest|ScopedTraceGuest|8guestPtr|OP_vk[A-Za-z0-9_]*GOOGLE|getHostHandle|hostFree' "
        "/vendor/lib64/libqti_hw_sys.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/libadreno_sys_common0.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_guest_op_google_stage14",
        "gpu_graphics",
        "Vendor GPU/sys ELFs free of android::base::guest, ScopedTraceGuest, guestPtr, OP_vk*GOOGLE, getHostHandle, hostFree",
        "zero_guest_op_google_leaks",
        guestOpLeak.empty() ? "zero_guest_op_google_leaks" : guestOpLeak,
        guestOpLeak.empty() ? "pass" : "warning"
    });

    const std::string mpHigh1080 = trimWhitespace(runShellCapture(
        "grep -c 'quality=\"1080p\"' /vendor/etc/media_profiles_V1_0.xml 2>/dev/null"
    ));
    const bool mp1080Ok = std::atoi(mpHigh1080.c_str()) >= 2;
    checks.push_back({
        "media_profiles_1080p_high",
        "anti_emulator_stealth",
        "/vendor/etc/media_profiles_V1_0.xml exposes 1080p/AAC high camcorder profiles on back & front cameras",
        ">=2 1080p EncoderProfiles",
        mpHigh1080.empty() ? "0" : mpHigh1080,
        mp1080Ok ? "pass" : "warning"
    });

    const std::string fmTunerLeak = trimWhitespace(runShellCapture(
        "grep -i 'FM_TUNER' /vendor/etc/primary_audio_policy_configuration.xml 2>/dev/null"
    ));
    checks.push_back({
        "audio_policy_no_fm_tuner",
        "anti_emulator_stealth",
        "Primary audio policy configuration free of legacy analog AUDIO_DEVICE_IN_FM_TUNER",
        "zero_fm_tuner_port",
        fmTunerLeak.empty() ? "zero_fm_tuner_port" : "fm_tuner_present",
        fmTunerLeak.empty() ? "pass" : "warning"
    });

    const std::string stage15GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'init_emul_gles|host memory map failed|Host failed to map|host_memory_allocator|restarting process pipe|OP_vkCreateGraphicsPipelines|hostMalloc' "
        "/vendor/lib64/egl/libEGL_qti_hw00.so /vendor/lib64/egl/libGLESv2_qti_hw00.so /vendor/lib64/egl/libGLESv1_CM_adreno.so "
        "/vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage15_tokens",
        "gpu_graphics",
        "Vendor GPU/Mapper ELFs free of init_emul_gles, host_memory_allocator, hostMalloc, and OP_vk* opcodes",
        "zero_stage15_gpu_leaks",
        stage15GpuLeak.empty() ? "zero_stage15_gpu_leaks" : stage15GpuLeak,
        stage15GpuLeak.empty() ? "pass" : "warning"
    });

    const std::string battCurAvg = trimWhitespace(readWholeFile("/sys/class/power_supply/battery/current_avg"));
    const long battAvgVal = std::atol(battCurAvg.c_str());
    const bool battDynamicOk = !battCurAvg.empty() && battAvgVal >= -2500000 && battAvgVal <= 480000 && battAvgVal != 0 && battAvgVal != 365000;
    checks.push_back({
        "battery_coulomb_dynamic_avg",
        "anti_emulator_stealth",
        "Fuel-gauge current_avg dynamically tracks integrated Coulomb current (not hardcoded 365000 uA)",
        "dynamic_load_coupled_non_fixed",
        battCurAvg.empty() ? "missing" : battCurAvg,
        battDynamicOk ? "pass" : "warning"
    });

    const std::string btMgrDump = runShellCapture("dumpsys bluetooth_manager 2>/dev/null | head -n 16");
    const bool btEnabledOn = btMgrDump.find("enabled: true") != std::string::npos &&
                             btMgrDump.find("state: ON") != std::string::npos;
    checks.push_back({
        "bluetooth_adapter_enabled_no_crash",
        "anti_emulator_stealth",
        "Bluetooth HAL binds HCI_CHANNEL_USER cleanly with adapter enabled: true / state: ON",
        "enabled=true state=ON",
        btEnabledOn ? "enabled=true state=ON" : trimWhitespace(runShellCapture("dumpsys bluetooth_manager 2>/dev/null | grep -E 'enabled:|state:' | tr '\\n' ' '")),
        btEnabledOn ? "pass" : "warning"
    });

    const std::string wifi5gLine = trimWhitespace(runShellCapture(
        "dumpsys wifi 2>/dev/null | grep 'SupportedChannelListIn5g' | tail -n 1"
    ));
    const bool wifi5gOk = wifi5gLine.find("SupportedChannelListIn5g[36") != std::string::npos;
    checks.push_back({
        "wifi_5ghz_6ghz_channels_supported",
        "telephony_identity",
        "Wi-Fi driver exposes non-DFS 5GHz channels (36..48 / 149..165) regardless of SIM country code",
        "SupportedChannelListIn5g[36,...]",
        wifi5gOk ? "5ghz_channels_populated" : (wifi5gLine.empty() ? "missing" : "5ghz_empty"),
        wifi5gOk ? "pass" : "warning"
    });

    const std::string stage16GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'rcQueryEGLString|MinigbmGralloc|gslComposeNoPost0000|gslFlushSurfaceColorBuf0|ADRN00' "
        "/vendor/lib64/libadreno_render_ctrl.so /vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage16_rcquery_zero_pad",
        "gpu_graphics",
        "Vendor GPU ELFs free of rcQueryEGLString, MinigbmGralloc, and binary-patch 0000/ADRN00 suffixes",
        "zero_stage16_gpu_leaks",
        stage16GpuLeak.empty() ? "zero_stage16_gpu_leaks" : stage16GpuLeak,
        stage16GpuLeak.empty() ? "pass" : "warning"
    });

    const std::string stage17GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'VulkanStreamGuest|guest_paddr|AdrenoGslAdrenoGsl|TracingMuxerFake|set_address_space_subdevice_type|DRM_IOCTL_KGSLDRV_WAIT|gsGetFBDisplayActiveConfig|AsyncADRENO|BlobADRENO' "
        "/vendor/lib64/libadreno_vk0.so /vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_render_ctrl.so /vendor/lib64/libadreno_gl2.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so /vendor/lib64/libqti_gpu_profiler.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage17_leaks",
        "gpu_graphics",
        "Vendor GPU & profiler ELFs free of VulkanStreamGuest, guest_paddr, AdrenoGslAdrenoGsl, TracingMuxerFake, and ADRENO suffixes",
        "zero_stage17_gpu_leaks",
        stage17GpuLeak.empty() ? "zero_stage17_gpu_leaks" : stage17GpuLeak,
        stage17GpuLeak.empty() ? "pass" : "warning"
    });

    const std::string audioPolicyEarpiece = readWholeFile("/vendor/etc/primary_audio_policy_configuration.xml");
    const bool hasEarpiece = audioPolicyEarpiece.find("AUDIO_DEVICE_OUT_EARPIECE") != std::string::npos;
    checks.push_back({
        "audio_policy_has_earpiece",
        "anti_emulator_stealth",
        "Primary audio policy configuration exposes handset AUDIO_DEVICE_OUT_EARPIECE route",
        "AUDIO_DEVICE_OUT_EARPIECE",
        hasEarpiece ? "AUDIO_DEVICE_OUT_EARPIECE" : "missing_earpiece",
        hasEarpiece ? "pass" : "warning"
    });

    const std::string alphaTagParcel = runShellCapture("service call iphonesubinfo 17 s16 com.android.shell 2>/dev/null");
    const bool alphaTagClean = !alphaTagParcel.empty() && alphaTagParcel.find("00400040") == std::string::npos;
    checks.push_back({
        "telephony_msisdn_alpha_clean",
        "telephony_identity",
        "SIM EF_MSISDN alpha tag clean (zero 0x00 -> @@@@@@@@@@@@@@ placeholder)",
        "clean_msisdn_alpha_tag",
        alphaTagClean ? "clean_msisdn_alpha_tag" : "zero_padded_at_signs",
        alphaTagClean ? "pass" : "warning"
    });

    const std::string crossVendorExtCmd = isMaliGpu
        ? "grep -l -a -E 'GLESv2_emulation|libGLESv2_qti_hw00' /vendor/lib64/egl/libGLESv2_mali.so /vendor/lib64/egl/libGLESv2_mali_hw00.so 2>/dev/null"
        : "grep -l -a -E 'GL_ARM_mali|GLESv2_emulation' /vendor/lib64/egl/libGLESv2_adreno.so /vendor/lib64/egl/libGLESv2_qti_hw00.so 2>/dev/null";
    const std::string crossVendorExtLeak = trimWhitespace(runShellCapture(crossVendorExtCmd.c_str()));
    checks.push_back({
        "gpu_proxy_no_cross_vendor_ext",
        "gpu_graphics",
        "GLES proxy & vendor driver free of cross-vendor and GLESv2_emulation strings",
        "zero_cross_vendor_ext",
        crossVendorExtLeak.empty() ? "zero_cross_vendor_ext" : crossVendorExtLeak,
        crossVendorExtLeak.empty() ? "pass" : "warning"
    });

    const std::string stage18GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'DRM_IOCTL_KGSLGPU|DRM_KGSLGPU|adrenohw_address_space|AdrenoHwAddressSpace' "
        "/vendor/lib64/libadreno_vk0.so /vendor/lib64/hw/vulkan.qti_hw.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage18_leaks",
        "gpu_graphics",
        "Vendor Vulkan & Gralloc ELFs free of DRM_IOCTL_KGSLGPU and adrenohw_address_space leaks",
        "zero_stage18_gpu_leaks",
        stage18GpuLeak.empty() ? "zero_stage18_gpu_leaks" : stage18GpuLeak,
        stage18GpuLeak.empty() ? "pass" : "warning"
    });

    const std::string handheldXml = readWholeFile("/vendor/etc/permissions/handheld_core_hardware.xml");
    const std::string keystoreXml = readWholeFile("/vendor/etc/permissions/android.hardware.hardware_keystore.xml");
    const std::string vendorBuildProp = readWholeFile("/vendor/build.prop");
    const bool isSamsungBrand = containsCaseInsensitive(getSystemProperty("ro.product.brand"), "samsung");
    const bool vendorMetaClean =
        handheldXml.find("goldfish") == std::string::npos &&
        (keystoreXml.find("version=\"300\"") != std::string::npos ||
         keystoreXml.find("version=\"200\"") != std::string::npos) &&
        (!isSamsungBrand || vendorBuildProp.find("fastboot.pid=4EE0") == std::string::npos);
    checks.push_back({
        "vendor_xml_notice_clean_stage18",
        "anti_emulator_stealth",
        "Vendor permissions XML & build.prop free of goldfish comments, KeyMint v300 mismatch, and Pixel fastboot PID",
        "vendor_meta_clean",
        vendorMetaClean ? "vendor_meta_clean" : "vendor_meta_leak",
        vendorMetaClean ? "pass" : "warning"
    });

    const std::string artVariant = getSystemProperty("dalvik.vm.isa.arm64.variant");
    const bool artVariantOk = !artVariant.empty() && artVariant != "generic";
    checks.push_back({
        "art_variant_profile_aligned",
        "build_properties",
        "dalvik.vm.isa.arm64.variant aligned with SoC microarchitecture (kryo785 / cortex-a76)",
        "kryo785_or_cortex_a76",
        artVariant.empty() ? "missing" : artVariant,
        artVariantOk ? "pass" : "warning"
    });

    const std::string btVersionDump = runShellCapture("dumpsys bluetooth_manager 2>/dev/null | grep -A 8 'local_version_information'");
    const bool btVendorAuthentic =
        !btVersionDump.empty() &&
        btVersionDump.find("manufacturer_name: 224") == std::string::npos &&
        btVersionDump.find("hci_revision: 0\n") == std::string::npos;
    checks.push_back({
        "bt_controller_vendor_authentic",
        "anti_emulator_stealth",
        "Bluetooth HCI controller reports OEM SoC vendor ID & firmware revision (not Google RootCanal 224/0)",
        "non_rootcanal_bt_controller",
        btVendorAuthentic ? "oem_bt_controller" : trimWhitespace(btVersionDump),
        btVendorAuthentic ? "pass" : "warning"
    });

    const std::string noticeStage19Leaks = trimWhitespace(runShellCapture(
        "zcat /vendor/etc/NOTICE.xml.gz 2>/dev/null | grep -oE '<file-name[^>]*>[^<]+</file-name>' | "
        "grep -E 'libandroidemu|bt_vhci|mac80211_create_radios|modem_simulator|-service\\.software|neuralnetworks.*sample' | head -n 5"
    ));
    checks.push_back({
        "vendor_notice_zero_stage19_leaks",
        "anti_emulator_stealth",
        "/vendor/etc/NOTICE.xml.gz free of libandroidemu, bt_vhci, mac80211_create_radios, modem_simulator, sample/software HALs",
        "zero_notice_stage19_leaks",
        noticeStage19Leaks.empty() ? "zero_notice_stage19_leaks" : noticeStage19Leaks,
        noticeStage19Leaks.empty() ? "pass" : "warning"
    });

    const std::string stage19GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'AEMU|rcSelectChecksumHelper|lockHostImpl|unlockHostImpl|DRM_IOCTL_GEM_CLOSE' "
        "/vendor/lib64/egl/libGLESv2_qti_hw00.so /vendor/lib64/libadreno_gl2.so /vendor/lib64/libadreno_render_ctrl.so "
        "/vendor/lib64/libadreno_vk0.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage19_aemu_leaks",
        "gpu_graphics",
        "Vendor GPU & Mapper ELFs free of AEMU, rcSelectChecksumHelper, lockHostImpl, unlockHostImpl, DRM_IOCTL_GEM_CLOSE",
        "zero_stage19_gpu_leaks",
        stage19GpuLeak.empty() ? "zero_stage19_gpu_leaks" : stage19GpuLeak,
        stage19GpuLeak.empty() ? "pass" : "warning"
    });

    const bool audioCommentClean = audioPolicyEarpiece.find("Default Primary Audio HAL Module") == std::string::npos;
    checks.push_back({
        "audio_policy_no_default_stub_comment",
        "anti_emulator_stealth",
        "Primary audio policy XML free of AOSP Default Primary Audio HAL Module stub banner",
        "clean_audio_policy_banner",
        audioCommentClean ? "clean_audio_policy_banner" : "default_stub_comment",
        audioCommentClean ? "pass" : "warning"
    });

    const std::string stage20GpuLeak = trimWhitespace(runShellCapture(
        "grep -l -a -E 'ro\\.boot\\.qemu\\.gltransport|doEmulatedDescriptorCopy|kgslgpu_address_space' "
        "/vendor/lib64/libadreno_sys_common0.so /vendor/lib64/libadreno_vk0.so /vendor/lib64/hw/android.hardware.graphics.mapper@3.0-impl.so 2>/dev/null"
    ));
    checks.push_back({
        "gpu_elf_zero_stage20_leaks",
        "gpu_graphics",
        "Vendor GPU ELFs free of ro.boot.qemu.gltransport, doEmulatedDescriptorCopy, and kgslgpu_address_space",
        "zero_stage20_gpu_leaks",
        stage20GpuLeak.empty() ? "zero_stage20_gpu_leaks" : stage20GpuLeak,
        stage20GpuLeak.empty() ? "pass" : "warning"
    });

    const std::string powerStatsDump = runShellCapture("dumpsys powerstats 2>/dev/null | grep 'ChannelName:'");
    const bool powerStatsClean = !powerStatsDump.empty() && powerStatsDump.find("Rail1") == std::string::npos;
    checks.push_back({
        "powerstats_no_example_rails",
        "anti_emulator_stealth",
        "PowerStats HAL reports PMIC buck rail names (not AOSP example stub Rail1/Rail2/Rail3)",
        "pmic_rail_names",
        powerStatsClean ? "pmic_rail_names" : trimWhitespace(powerStatsDump),
        powerStatsClean ? "pass" : "warning"
    });

    const std::string btLeDleDump = runShellCapture("dumpsys bluetooth_manager 2>/dev/null | grep -A 5 'le_maximum_data_length'");
    const bool btLeDleOk = btLeDleDump.find("supported_max_tx_octets: 251") != std::string::npos;
    checks.push_back({
        "bt_le_max_data_length_bt53",
        "anti_emulator_stealth",
        "Bluetooth HCI LE max data length matches BT 5.3 standard (251 octets, not RootCanal 74/64)",
        "supported_max_tx_octets=251",
        btLeDleOk ? "supported_max_tx_octets=251" : trimWhitespace(btLeDleDump),
        btLeDleOk ? "pass" : "warning"
    });

    const bool vendorAdbHeapSync =
        vendorBuildProp.find("ro.recovery.usb.adb.pid=D001") == std::string::npos &&
        vendorBuildProp.find("dalvik.vm.heapsize=576m") != std::string::npos;
    checks.push_back({
        "vendor_adb_pid_and_heapsize_aligned",
        "build_properties",
        "/vendor/build.prop USB ADB PID matches OEM and dalvik.vm.heapsize aligns with 576m",
        "vendor_adb_heap_aligned",
        vendorAdbHeapSync ? "vendor_adb_heap_aligned" : "mismatch",
        vendorAdbHeapSync ? "pass" : "warning"
    });

    const std::string ipAddrOut = runShellCapture("ip -4 addr 2>/dev/null");
    const std::string connOut = runShellCapture("dumpsys connectivity 2>/dev/null");
    const std::string wifiStatusOut = runShellCapture("cmd wifi status 2>/dev/null");

    const bool wifiHasLanIp =
        ipAddrOut.find("wlan0") != std::string::npos &&
        ipAddrOut.find("inet 192.168.") != std::string::npos &&
        wifiStatusOut.find("Wifi is connected to") != std::string::npos;
    checks.push_back({
        "b1_wifi_connected_lan_ip",
        "telephony_identity",
        "wlan0 connected over 5GHz WPA2 Wi-Fi with realistic 192.168.x.x LAN IPv4",
        "wlan0 connected + 192.168.x.x",
        wifiHasLanIp ? "wlan0_connected_lan_ip" : trimWhitespace(wifiStatusOut),
        wifiHasLanIp ? "pass" : "warning"
    });

    const bool zeroSlirp =
        ipAddrOut.find("10.0.2.") == std::string::npos &&
        connOut.find("10.0.2.15") == std::string::npos &&
        connOut.find("10.0.2.2") == std::string::npos &&
        connOut.find("10.0.2.3") == std::string::npos &&
        connOut.find("fec0::3") == std::string::npos;
    checks.push_back({
        "b1_no_slirp_10_0_2",
        "anti_emulator_stealth",
        "Zero QEMU SLIRP 10.0.2.15/10.0.2.2/10.0.2.3/fec0::3 in ip addr & ConnectivityManager",
        "zero_slirp_signatures",
        zeroSlirp ? "zero_slirp_signatures" : "slirp_address_detected",
        zeroSlirp ? "pass" : "warning"
    });

    const bool noEthTransport =
        ipAddrOut.find("eth0") == std::string::npos &&
        connOut.find("Transports: ETHERNET") == std::string::npos &&
        connOut.find("Transports: WIFI") != std::string::npos;
    checks.push_back({
        "b1_no_eth0_transport_ethernet",
        "anti_emulator_stealth",
        "Active default transport is TRANSPORT_WIFI (zero eth0 & zero TRANSPORT_ETHERNET)",
        "transport_wifi_no_eth0",
        noEthTransport ? "transport_wifi_no_eth0" : "eth0_or_missing_wifi_transport",
        noEthTransport ? "pass" : "warning"
    });

    const bool noAndroidWifiSsid =
        wifiStatusOut.find("AndroidWifi") == std::string::npos &&
        wifiStatusOut.find("00:13:10:95:fe:0b") == std::string::npos;
    checks.push_back({
        "b1_no_androidwifi_ssid",
        "anti_emulator_stealth",
        "Connected Wi-Fi SSID/BSSID is authentic consumer 5GHz AP (not AndroidWifi / 00:13:10:95:fe:0b)",
        "authentic_5ghz_ssid_bssid",
        noAndroidWifiSsid ? "authentic_5ghz_ssid_bssid" : trimWhitespace(wifiStatusOut),
        noAndroidWifiSsid ? "pass" : "warning"
    });

    const std::string cellIfName =
        (ipAddrOut.find("rmnet_data0") != std::string::npos) ? "rmnet_data0" :
        ((ipAddrOut.find("rmnet0") != std::string::npos) ? "rmnet0" : "");
    const bool rmnetPresent =
        !cellIfName.empty() &&
        ipAddrOut.find("inet 100.64.") != std::string::npos;
    checks.push_back({
        "b1_cellular_rmnet_data0",
        "telephony_identity",
        "Cellular interface (rmnet_data0/rmnet0) present with carrier CGNAT 100.64.x.x IPv4",
        "rmnet_100_64",
        rmnetPresent ? (cellIfName + "_100_64") : "missing_rmnet",
        rmnetPresent ? "pass" : "warning"
    });

    const std::string rmnetLinkCmd = "ip addr show dev " + cellIfName + " 2>/dev/null";
    const std::string rmnetLinkOut = cellIfName.empty()
        ? ""
        : runShellCapture(rmnetLinkCmd.c_str());
    const bool rmnetL3Tun =
        rmnetLinkOut.find("POINTOPOINT") != std::string::npos &&
        rmnetLinkOut.find("NOARP") != std::string::npos &&
        rmnetLinkOut.find("link/ether") == std::string::npos &&
        rmnetLinkOut.find("link-netnsid") == std::string::npos;
    checks.push_back({
        "b1_rmnet_l3_tun_noarp",
        "anti_emulator_stealth",
        "Cellular rmnet interface is pure L3 raw-IP POINTOPOINT NOARP (zero MAC/ARP/link-netnsid)",
        "l3_pointopoint_noarp",
        rmnetL3Tun ? "l3_pointopoint_noarp" : trimWhitespace(rmnetLinkOut),
        rmnetL3Tun ? "pass" : "warning"
    });

    const bool dynamicRssi =
        wifiStatusOut.find("RSSI: -30,") == std::string::npos &&
        wifiStatusOut.find("RSSI: -") != std::string::npos;
    checks.push_back({
        "b1_wifi_dynamic_rssi",
        "anti_emulator_stealth",
        "Wi-Fi RSSI reports realistic indoor attenuation (not static hwsim -30 dBm)",
        "realistic_indoor_rssi",
        dynamicRssi ? "realistic_indoor_rssi" : "static_minus30_or_missing",
        dynamicRssi ? "pass" : "warning"
    });

    const std::string ttlOut = trimWhitespace(runShellCapture("ping -c 1 -W 3 1.1.1.1 2>/dev/null | grep -oE 'ttl=[0-9]+' | head -n 1"));
    int pingTtl = 0;
    if (ttlOut.rfind("ttl=", 0) == 0) {
        pingTtl = std::atoi(ttlOut.c_str() + 4);
    }
    const bool ttlNormalized = pingTtl > 0 && pingTtl <= 128;
    checks.push_back({
        "b1_non_slirp_ttl",
        "anti_emulator_stealth",
        "Internet ICMP reply TTL normalized to real-world ISP range (not SLIRP ttl=254)",
        "ttl<=128",
        ttlOut.empty() ? "no_ping_reply" : ttlOut,
        ttlNormalized ? "pass" : "warning"
    });

    const std::string vkJsonOut = runShellCapture("cmd gpu vkjson 2>/dev/null | grep -iE 'driverName|driverID|MoltenVK|SwiftShader'");
    const bool zeroMoltenVk =
        !vkJsonOut.empty() &&
        !containsCaseInsensitive(vkJsonOut, "MoltenVK") &&
        !containsCaseInsensitive(vkJsonOut, "SwiftShader") &&
        vkJsonOut.find("\"driverID\" : 14") == std::string::npos;
    checks.push_back({
        "vulkan_no_moltenvk_driver",
        "gpu_graphics",
        "Vulkan VK_KHR_driver_properties reports OEM GPU driver (zero MoltenVK / driverID 14)",
        "oem_vulkan_driver_properties",
        zeroMoltenVk ? "oem_vulkan_driver_properties" : trimWhitespace(vkJsonOut),
        zeroMoltenVk ? "pass" : "critical_fail"
    });

    const std::string psEmuSelinux = trimWhitespace(runShellCapture(
        "ps -A -Z 2>/dev/null | grep -E 'bt_vhci_forwarder|qemu_props|qemu_export_property|goldfish_setup|mac80211_create_radios'"
    ));
    checks.push_back({
        "b3a_selinux_zero_emulator_types",
        "anti_emulator_stealth",
        "Running process table & SELinux contexts free of bt_vhci_forwarder/qemu_props/goldfish_setup/mac80211_create_radios",
        "zero_emulator_selinux_domains",
        psEmuSelinux.empty() ? "zero_emulator_selinux_domains" : psEmuSelinux,
        psEmuSelinux.empty() ? "pass" : "critical_fail"
    });

    const std::string roQemu = getSystemProperty("ro.kernel.qemu");
    checks.push_back({
        "stealth_ro_kernel_qemu",
        "anti_emulator_stealth",
        "ro.kernel.qemu",
        "0 or empty",
        roQemu,
        (roQemu.empty() || roQemu == "0") ? "pass" : "critical_fail"
    });

    // Emit JSON report
    std::cout << "{\n";
    std::cout << "  \"profileID\": \"" << maddroid::escapeJSONString(profileID) << "\",\n";
    std::cout << "  \"checks\": [\n";
    for (size_t i = 0; i < checks.size(); ++i) {
        const auto& c = checks[i];
        std::cout << "    {\n";
        std::cout << "      \"id\": \"" << maddroid::escapeJSONString(c.id) << "\",\n";
        std::cout << "      \"category\": \"" << maddroid::escapeJSONString(c.category) << "\",\n";
        std::cout << "      \"title\": \"" << maddroid::escapeJSONString(c.title) << "\",\n";
        std::cout << "      \"expected\": \"" << maddroid::escapeJSONString(c.expected) << "\",\n";
        std::cout << "      \"observed\": \"" << maddroid::escapeJSONString(c.observed) << "\",\n";
        std::cout << "      \"severity\": \"" << maddroid::escapeJSONString(c.severity) << "\"\n";
        std::cout << "    }" << (i + 1 < checks.size() ? "," : "") << "\n";
    }
    std::cout << "  ]\n";
    std::cout << "}\n";
    return 0;
}
