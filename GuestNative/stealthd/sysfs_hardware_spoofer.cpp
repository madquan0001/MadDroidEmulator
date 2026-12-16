#include "sysfs_hardware_spoofer.hpp"
#include "fs_utils.hpp"

#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace maddroid {
namespace {

struct CoreClusterSpec {
    std::string midrHex;
    std::string compatible;
    std::string capacity;
    std::string minFreqKHz;
    std::string curFreqKHz;
    std::string maxFreqKHz;
    std::string availFreqsKHz;
    std::string clusterId;
    std::string relatedCpus;
    std::string scalingDriver;
};

CoreClusterSpec resolveCoreSpec(const std::vector<SpoofedCoreSpec>& coreSpecs, int cpuIndex) {
    if (!coreSpecs.empty()) {
        for (const auto& entry : coreSpecs) {
            if (entry.coreIndex == cpuIndex) {
                return {
                    entry.midrHex + "\n",
                    entry.compatible,
                    entry.capacity + "\n",
                    entry.minFreqKHz + "\n",
                    entry.curFreqKHz + "\n",
                    entry.maxFreqKHz + "\n",
                    entry.availFreqsKHz + " \n",
                    std::to_string(entry.clusterId) + "\n",
                    entry.relatedCpus + "\n",
                    entry.scalingDriver + "\n"
                };
            }
        }
        const auto& last = coreSpecs.back();
        return {
            last.midrHex + "\n",
            last.compatible,
            last.capacity + "\n",
            last.minFreqKHz + "\n",
            last.curFreqKHz + "\n",
            last.maxFreqKHz + "\n",
            last.availFreqsKHz + " \n",
            std::to_string(last.clusterId) + "\n",
            last.relatedCpus + "\n",
            last.scalingDriver + "\n"
        };
    }

    // Fallback default if no #CPU rows were supplied
    if (cpuIndex <= 1) {
        return {
            "0x00000000410fd801\n", "arm,cortex-a520", "384\n",
            "556800\n", "1536000\n", "2265600\n",
            "556800 748800 940800 1113600 1324800 1536000 1728000 1920000 2092800 2265600 \n",
            "0\n", "0 1\n", "qcom-cpufreq-hw\n"
        };
    }
    if (cpuIndex <= 3) {
        return {
            "0x00000000410fd811\n", "arm,cortex-a720", "768\n",
            "672000\n", "1996800\n", "2956800\n",
            "672000 960000 1248000 1516800 1785600 1996800 2265600 2534400 2745600 2956800 \n",
            "1\n", "2 3\n", "qcom-cpufreq-hw\n"
        };
    }
    if (cpuIndex <= 6) {
        return {
            "0x00000000410fd811\n", "arm,cortex-a720", "850\n",
            "729600\n", "2150400\n", "3148800\n",
            "729600 1017600 1305600 1612800 1881600 2150400 2438400 2726400 2937600 3148800 \n",
            "2\n", "4 5 6\n", "qcom-cpufreq-hw\n"
        };
    }
    return {
        "0x00000000410fd821\n", "arm,cortex-x4", "1024\n",
        "844800\n", "2361600\n", "3398400\n",
        "844800 1152000 1459200 1766400 2073600 2361600 2668800 2956800 3187200 3398400 \n",
        "3\n", "7\n", "qcom-cpufreq-hw\n"
    };
}

std::string trimWhitespace(const std::string& raw) {
    size_t start = 0;
    while (start < raw.size() && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n')) {
        ++start;
    }
    size_t end = raw.size();
    while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' || raw[end - 1] == '\n')) {
        --end;
    }
    return raw.substr(start, end - start);
}

bool readSysfsTrimmed(const std::string& path, std::string& outValue) {
    std::ifstream in(path);
    if (!in.is_open()) {
        return false;
    }
    std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    outValue = trimWhitespace(body);
    return !outValue.empty();
}

bool sysfsAlreadyMatches(const std::string& targetSysfsPath, const std::string& expectedContent) {
    std::string live;
    if (!readSysfsTrimmed(targetSysfsPath, live)) {
        return false;
    }
    return live == trimWhitespace(expectedContent);
}

bool isNativeDynamicCurFreqActive(
    const std::string& curFreqPath,
    const std::string& minFreqKHz,
    const std::string& maxFreqKHz,
    const std::string& driverPath,
    const std::string& expectedDriver
) {
    if (!sysfsAlreadyMatches(driverPath, expectedDriver)) {
        return false;
    }
    std::string liveCur;
    if (!readSysfsTrimmed(curFreqPath, liveCur)) {
        return false;
    }
    const long curVal = std::strtol(liveCur.c_str(), nullptr, 10);
    const long minVal = std::strtol(minFreqKHz.c_str(), nullptr, 10);
    const long maxVal = std::strtol(maxFreqKHz.c_str(), nullptr, 10);
    return curVal >= minVal && curVal <= maxVal && curVal >= 300000L;
}

bool writeAndBindMountSysfsFile(
    const std::string& stagePath,
    const std::string& targetSysfsPath,
    const std::string& content,
    const char* selinuxContext,
    std::string& error
) {
    if (!pathExists(targetSysfsPath) || isMountPointActive(targetSysfsPath)) {
        return true;
    }
    // Skip bind-mount when Ring-0 kernel sysfs handler already serves the exact profile value natively.
    if (sysfsAlreadyMatches(targetSysfsPath, content)) {
        return true;
    }

    std::ofstream out(stagePath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write spoofed sysfs file " + stagePath;
        return false;
    }
    out << content;
    out.close();
    if (!out) {
        error = "Failed flushing spoofed sysfs file " + stagePath;
        return false;
    }

    struct stat origSt {};
    if (lstat(targetSysfsPath.c_str(), &origSt) == 0) {
        (void)chown(stagePath.c_str(), origSt.st_uid, origSt.st_gid);
        (void)chmod(stagePath.c_str(), origSt.st_mode & 0777);
    } else {
        (void)chown(stagePath.c_str(), 0, 0);
        (void)chmod(stagePath.c_str(), 0444);
    }
    applySELinuxContext(stagePath, selinuxContext);
    normalizeAOSPFileTimestamp(stagePath);

    if (mount(stagePath.c_str(), targetSysfsPath.c_str(), nullptr, MS_BIND, nullptr) != 0) {
        error = "bind mount " + stagePath + " -> " + targetSysfsPath + " failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

int runToolWait(const std::vector<std::string>& args) {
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

bool isKernelBatteryAlreadyRealistic() {
    std::ifstream in("/sys/class/power_supply/battery/voltage_now");
    if (!in.is_open()) {
        return false;
    }
    long microVolts = 0;
    in >> microVolts;
    return microVolts >= 3400000 && microVolts <= 4480000;
}

bool tryActivateZramSwap() {
    std::ifstream swaps("/proc/swaps");
    if (swaps.is_open()) {
        std::string line;
        int lineCount = 0;
        while (std::getline(swaps, line)) {
            ++lineCount;
        }
        if (lineCount > 1) {
            return true;
        }
    }

    const std::string zramDisksize = "/sys/block/zram0/disksize";
    const std::string zramDev = "/dev/block/zram0";
    if (!pathExists(zramDisksize) || !pathExists(zramDev)) {
        return false;
    }

    std::ofstream sizeOut(zramDisksize, std::ios::trunc);
    if (!sizeOut.is_open()) {
        return false;
    }
    sizeOut << "4294967296\n";
    sizeOut.close();
    if (!sizeOut) {
        return false;
    }

    const std::string mkswapBin = pathExists("/system/bin/mkswap") ? "/system/bin/mkswap" : "/vendor/bin/mkswap";
    const std::string swaponBin = pathExists("/system/bin/swapon") ? "/system/bin/swapon" : "/vendor/bin/swapon";
    if (runToolWait({mkswapBin, zramDev}) != 0) {
        return false;
    }
    return runToolWait({swaponBin, zramDev}) == 0;
}

}  // namespace

bool spoofHardwareSysfs(
    const std::vector<SpoofedCoreSpec>& coreSpecs,
    SysfsHardwareSpoofResult& result,
    std::string& error
) {
    const std::string stageSysfs = std::string(kRuntimeDir) + "/sysfs";
    if (!ensureDir(stageSysfs, 0711, kCtxSystemFile)) {
        error = "Cannot create " + stageSysfs;
        return false;
    }

    // 1. Profile-driven CPU sysfs topology: ONLY bind-mount legacy /.qti_ipc/sysfs fallback when running on
    //    a stock kernel (dummy_cpufreq). On MadDroidEmu's native Stage 5 custom Linux 6.1 kernel, MIDR_EL1,
    //    cpu_capacity, cluster_id, and multi-cluster cpufreq policies are served natively from Ring-0!
    std::string activeCpuFreqDrv;
    {
        std::ifstream drvIn("/sys/devices/system/cpu/cpufreq/policy0/scaling_driver");
        std::getline(drvIn, activeCpuFreqDrv);
    }
    const bool nativeKernelCpuFreqActive =
        !activeCpuFreqDrv.empty() && activeCpuFreqDrv.find("dummy") == std::string::npos;

    for (int cpu = 0; !nativeKernelCpuFreqActive && cpu < 16; ++cpu) {
        const std::string cpuDir = "/sys/devices/system/cpu/cpu" + std::to_string(cpu);
        if (!pathExists(cpuDir)) {
            break;
        }
        const CoreClusterSpec spec = resolveCoreSpec(coreSpecs, cpu);
        const std::string idx = std::to_string(cpu);

        const std::string midrTarget = cpuDir + "/regs/identification/midr_el1";
        if (pathExists(midrTarget)) {
            std::ifstream midrIn(midrTarget);
            std::string existingMidr;
            std::getline(midrIn, existingMidr);
            if (existingMidr + "\n" != spec.midrHex) {
                if (!writeAndBindMountSysfsFile(stageSysfs + "/c" + idx + "_m", midrTarget, spec.midrHex, kCtxSystemFile, error)) {
                    return false;
                }
                ++result.cpuMidrMounted;
            }
        }

        const std::string ueventTarget = cpuDir + "/uevent";
        if (pathExists(ueventTarget)) {
            std::ifstream uevIn(ueventTarget);
            std::string uevAll((std::istreambuf_iterator<char>(uevIn)), std::istreambuf_iterator<char>());
            if (uevAll.find("OF_COMPATIBLE_0=") == std::string::npos) {
                const std::string ueventBody =
                    "OF_NAME=cpu\n"
                    "OF_FULLNAME=/cpus/cpu@" + idx + "\n"
                    "OF_TYPE=cpu\n"
                    "OF_COMPATIBLE_0=" + spec.compatible + "\n"
                    "OF_COMPATIBLE_N=1\n";
                if (!writeAndBindMountSysfsFile(stageSysfs + "/c" + idx + "_u", ueventTarget, ueventBody, kCtxSystemFile, error)) {
                    return false;
                }
            }
        }

        const std::string capTarget = cpuDir + "/cpu_capacity";
        if (pathExists(capTarget)) {
            if (!writeAndBindMountSysfsFile(stageSysfs + "/c" + idx + "_c", capTarget, spec.capacity, kCtxSystemFile, error)) {
                return false;
            }
        }

        const std::string clusterIdTarget = cpuDir + "/topology/cluster_id";
        if (pathExists(clusterIdTarget)) {
            if (!writeAndBindMountSysfsFile(stageSysfs + "/c" + idx + "_cl", clusterIdTarget, spec.clusterId, kCtxSystemFile, error)) {
                return false;
            }
        }

        const std::string policyDir = "/sys/devices/system/cpu/cpufreq/policy" + idx;
        const std::string freqBase = pathExists(policyDir) ? policyDir : (cpuDir + "/cpufreq");
        const std::vector<std::pair<std::string, std::string>> freqNodes = {
            {"cpuinfo_max_freq", spec.maxFreqKHz},
            {"scaling_max_freq", spec.maxFreqKHz},
            {"cpuinfo_min_freq", spec.minFreqKHz},
            {"scaling_min_freq", spec.minFreqKHz},
            {"scaling_cur_freq", spec.curFreqKHz},
            {"scaling_driver", spec.scalingDriver},
            {"scaling_available_frequencies", spec.availFreqsKHz},
            {"related_cpus", spec.relatedCpus},
            {"affected_cpus", spec.relatedCpus}
        };
        for (const auto& kv : freqNodes) {
            const std::string target = freqBase + "/" + kv.first;
            if (pathExists(target)) {
                if (kv.first == "scaling_cur_freq" &&
                    isNativeDynamicCurFreqActive(
                        target,
                        spec.minFreqKHz,
                        spec.maxFreqKHz,
                        freqBase + "/scaling_driver",
                        spec.scalingDriver
                    )) {
                    continue;
                }
                const std::string stage = stageSysfs + "/c" + idx + "_" + kv.first;
                if (!writeAndBindMountSysfsFile(stage, target, kv.second, kCtxSystemFile, error)) {
                    return false;
                }
                if (kv.first == "cpuinfo_max_freq") {
                    ++result.cpuFreqMounted;
                }
            }
        }
    }

    // 2. Battery sysfs fallback ONLY if Ring-0 kernel battery driver hasn't already provided real Li-ion voltage
    if (!isKernelBatteryAlreadyRealistic()) {
        const std::vector<std::pair<std::string, std::string>> batteryNodes = {
            {"voltage_now", "4182000\n"},
            {"temp", "296\n"},
            {"charge_counter", "4100000\n"},
            {"charge_full", "5000000\n"},
            {"current_now", "-312000\n"}
        };
        for (const auto& kv : batteryNodes) {
            const std::string target = "/sys/class/power_supply/battery/" + kv.first;
            if (pathExists(target)) {
                const std::string stage = stageSysfs + "/b_" + kv.first;
                if (!writeAndBindMountSysfsFile(stage, target, kv.second, kCtxVendorConfigs, error)) {
                    return false;
                }
                ++result.batteryNodesMounted;
            }
        }
    }

    // 2b. Label native Stage 5/6/8 sysfs classes with domain-authentic SELinux types:
    //     thermal -> sysfs_thermal, kgsl-3d0 -> sysfs_gpu, soc0 -> sysfs_devices_system_cpu
    //     and grant shell/apps/thermal HAL read access cleanly.
    const char* kCtxSysfsThermal = "u:object_r:sysfs_thermal:s0";
    const char* kCtxSysfsGpu = "u:object_r:sysfs_gpu:s0";
    const char* kCtxSysfsCpu = "u:object_r:sysfs_devices_system_cpu:s0";
    bool labeledAnySysfsClass = false;
    if (DIR* tdir = opendir("/sys/devices/virtual/thermal")) {
        applySELinuxContext("/sys/devices/virtual/thermal", kCtxSysfsThermal);
        struct dirent* ent = nullptr;
        while ((ent = readdir(tdir)) != nullptr) {
            std::string name(ent->d_name);
            if (name.rfind("thermal_zone", 0) == 0) {
                const std::string zPath = "/sys/devices/virtual/thermal/" + name;
                applySELinuxContext(zPath, kCtxSysfsThermal);
                applySELinuxContext(zPath + "/type", kCtxSysfsThermal);
                applySELinuxContext(zPath + "/temp", kCtxSysfsThermal);
                applySELinuxContext(zPath + "/mode", kCtxSysfsThermal);
                applySELinuxContext(zPath + "/policy", kCtxSysfsThermal);
                for (int tripIdx = 0; tripIdx < 3; ++tripIdx) {
                    const std::string pfx = zPath + "/trip_point_" + std::to_string(tripIdx);
                    applySELinuxContext(pfx + "_temp", kCtxSysfsThermal);
                    applySELinuxContext(pfx + "_type", kCtxSysfsThermal);
                    applySELinuxContext(pfx + "_hyst", kCtxSysfsThermal);
                }
            } else if (name.rfind("cooling_device", 0) == 0) {
                const std::string cPath = "/sys/devices/virtual/thermal/" + name;
                applySELinuxContext(cPath, kCtxSysfsThermal);
                applySELinuxContext(cPath + "/type", kCtxSysfsThermal);
                applySELinuxContext(cPath + "/max_state", kCtxSysfsThermal);
                applySELinuxContext(cPath + "/cur_state", kCtxSysfsThermal);
            }
        }
        closedir(tdir);
        labeledAnySysfsClass = true;
    }
    const char* kgslRoots[] = {
        "/sys/devices/platform/3d00000.qcom,kgsl-3d0/kgsl/kgsl-3d0",
        "/sys/devices/virtual/kgsl/kgsl-3d0"
    };
    for (const char* kgslDevPtr : kgslRoots) {
        const std::string kgslDev(kgslDevPtr);
        if (pathExists(kgslDev)) {
            applySELinuxContext("/sys/devices/platform/3d00000.qcom,kgsl-3d0", kCtxSysfsGpu);
            applySELinuxContext("/sys/devices/platform/3d00000.qcom,kgsl-3d0/kgsl", kCtxSysfsGpu);
            applySELinuxContext(kgslDev, kCtxSysfsGpu);
            const char* kgslAttrs[] = {
                "gpu_model", "gpuclk", "clock_mhz", "max_gpuclk", "max_clock_mhz",
                "min_gpuclk", "min_clock_mhz", "gpu_available_frequencies",
                "gpubusy", "gpu_busy_percentage", "thermal_pwrlevel",
                "max_pwrlevel", "min_pwrlevel", "default_pwrlevel",
                "num_pwrlevels", "idle_timer", "pwrscale", "bus_split",
                "reset_count", "force_clk_on", "force_bus_on", "temp"
            };
            for (const char* a : kgslAttrs) {
                applySELinuxContext(kgslDev + "/" + a, kCtxSysfsGpu);
            }
            labeledAnySysfsClass = true;
        }
    }
    if (DIR* sdir = opendir("/sys/devices/soc0")) {
        applySELinuxContext("/sys/devices/soc0", kCtxSysfsCpu);
        struct dirent* sent = nullptr;
        while ((sent = readdir(sdir)) != nullptr) {
            if (sent->d_name[0] == '.') continue;
            const std::string spath = std::string("/sys/devices/soc0/") + sent->d_name;
            struct stat sst {};
            if (lstat(spath.c_str(), &sst) == 0 && S_ISREG(sst.st_mode)) {
                applySELinuxContext(spath, kCtxSysfsCpu);
            }
        }
        closedir(sdir);
        labeledAnySysfsClass = true;
    }
    const char* kCtxSysfsBattery = "u:object_r:sysfs_batteryinfo:s0";
    const char* psyNames[] = {"battery", "usb", "ac"};
    for (const char* psyName : psyNames) {
        char resolvedBuf[PATH_MAX] = {0};
        const std::string linkPath = std::string("/sys/class/power_supply/") + psyName;
        if (realpath(linkPath.c_str(), resolvedBuf) != nullptr) {
            const std::string psyDir(resolvedBuf);
            const size_t slash = psyDir.rfind('/');
            if (slash != std::string::npos) {
                const std::string parentDir = psyDir.substr(0, slash);
                applySELinuxContext(parentDir, kCtxSysfsBattery);
                const size_t slash2 = parentDir.rfind('/');
                if (slash2 != std::string::npos) {
                    applySELinuxContext(parentDir.substr(0, slash2), kCtxSysfsBattery);
                }
            }
            applySELinuxContext(psyDir, kCtxSysfsBattery);
            constexpr const char* kCtxSysfsWakeup = "u:object_r:sysfs_wakeup:s0";
            if (DIR* pdir = opendir(psyDir.c_str())) {
                struct dirent* pent = nullptr;
                while ((pent = readdir(pdir)) != nullptr) {
                    if (pent->d_name[0] == '.') continue;
                    const std::string fpath = psyDir + "/" + pent->d_name;
                    struct stat st {};
                    if (lstat(fpath.c_str(), &st) == 0) {
                        if (S_ISREG(st.st_mode)) {
                            applySELinuxContext(fpath, kCtxSysfsBattery);
                        } else if (S_ISDIR(st.st_mode) && std::strncmp(pent->d_name, "wakeup", 6) == 0) {
                            applySELinuxContext(fpath, kCtxSysfsWakeup);
                            if (DIR* wdir = opendir(fpath.c_str())) {
                                struct dirent* went = nullptr;
                                while ((went = readdir(wdir)) != nullptr) {
                                    if (went->d_name[0] == '.') continue;
                                    const std::string wpath = fpath + "/" + went->d_name;
                                    struct stat wst {};
                                    if (lstat(wpath.c_str(), &wst) == 0 && S_ISREG(wst.st_mode)) {
                                        applySELinuxContext(wpath, kCtxSysfsWakeup);
                                    }
                                }
                                closedir(wdir);
                            }
                        }
                    }
                }
                closedir(pdir);
            }
            labeledAnySysfsClass = true;
        }
    }
    // Keep /dev/rfkill at stock 0600 root:root so AOSP 14's inverted rfkill(1) bug in
    // android.hardware.bluetooth-service.default does not soft-block hci0 before HCI_CHANNEL_USER bind.
    if (labeledAnySysfsClass) {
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
        if (policyBin != nullptr) {
            pid_t pid = fork();
            if (pid == 0) {
                execl(
                    policyBin,
                    "magiskpolicy",
                    "--live",
                    "allow shell sysfs_thermal dir { search read open getattr }",
                    "allow shell sysfs_thermal file { read open getattr }",
                    "allow shell sysfs_thermal lnk_file { read getattr }",
                    "allow untrusted_app_all sysfs_thermal dir { search read open getattr }",
                    "allow untrusted_app_all sysfs_thermal file { read open getattr }",
                    "allow untrusted_app_all sysfs_thermal lnk_file { read getattr }",
                    "allow hal_thermal_default sysfs_thermal dir { search read open getattr }",
                    "allow hal_thermal_default sysfs_thermal file { read open getattr }",
                    "allow shell sysfs_gpu dir { search read open getattr }",
                    "allow shell sysfs_gpu file { read open getattr }",
                    "allow shell sysfs_gpu lnk_file { read getattr }",
                    "allow untrusted_app_all sysfs_gpu dir { search read open getattr }",
                    "allow untrusted_app_all sysfs_gpu file { read open getattr }",
                    "allow untrusted_app_all sysfs_gpu lnk_file { read getattr }",
                    "allow shell sysfs_devices_system_cpu dir { search read open getattr }",
                    "allow shell sysfs_devices_system_cpu file { read open getattr }",
                    "allow shell sysfs_devices_system_cpu lnk_file { read getattr }",
                    "allow untrusted_app_all sysfs_devices_system_cpu dir { search read open getattr }",
                    "allow untrusted_app_all sysfs_devices_system_cpu file { read open getattr }",
                    "allow untrusted_app_all sysfs_devices_system_cpu lnk_file { read getattr }",
                    "allow shell sysfs_batteryinfo dir { search read open getattr }",
                    "allow shell sysfs_batteryinfo file { read open getattr }",
                    "allow shell sysfs_batteryinfo lnk_file { read getattr }",
                    "allow untrusted_app_all sysfs_batteryinfo dir { search read open getattr }",
                    "allow untrusted_app_all sysfs_batteryinfo file { read open getattr }",
                    "allow untrusted_app_all sysfs_batteryinfo lnk_file { read getattr }",
                    static_cast<char*>(nullptr)
                );
                _exit(127);
            }
            if (pid > 0) {
                int st = 0;
                (void)waitpid(pid, &st, 0);
            }
        }
    }

    // 3. Activate 4 GB ZRAM swap so /proc/meminfo SwapTotal matches Samsung RAM Plus
    result.zramSwapActivated = tryActivateZramSwap();
    return true;
}

}  // namespace maddroid
