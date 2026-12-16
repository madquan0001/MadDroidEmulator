#include "network_mac_spoofer.hpp"
#include "../common/json_kv.hpp"

#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace maddroid {
namespace {

constexpr const char* kPrimaryWifiInterface = "wlan0";
constexpr int kInterfaceWaitMaxAttempts = 60;
constexpr useconds_t kInterfaceWaitStepUs = 50000;  // 50ms -> 3s max

bool parseMACAddress(const std::string& text, std::array<uint8_t, 6>& outBytes) {
    unsigned int b[6] = {0};
    if (std::sscanf(text.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    if (text.size() != 17) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        if (b[i] > 0xFF) {
            return false;
        }
        outBytes[static_cast<size_t>(i)] = static_cast<uint8_t>(b[i]);
    }
    // Enforce valid unicast Ethernet MAC (LSB of first octet must be 0)
    if ((outBytes[0] & 0x01u) != 0) {
        return false;
    }
    return true;
}

std::string formatMACLower(const std::array<uint8_t, 6>& bytes) {
    char buf[18] = {0};
    std::snprintf(
        buf,
        sizeof(buf),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    );
    return std::string(buf);
}

bool readInterfaceMAC(int sockFd, const char* ifName, std::array<uint8_t, 6>& outBytes) {
    struct ifreq ifr {};
    std::strncpy(ifr.ifr_name, ifName, IFNAMSIZ - 1);
    if (ioctl(sockFd, SIOCGIFHWADDR, &ifr) != 0) {
        return false;
    }
    for (size_t i = 0; i < 6; ++i) {
        outBytes[i] = static_cast<uint8_t>(ifr.ifr_hwaddr.sa_data[i]);
    }
    return true;
}

void runBinaryWait(const char* path, const char* arg1, const char* arg2) {
    if (access(path, X_OK) != 0) {
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        execl(path, path, arg1, arg2, static_cast<char*>(nullptr));
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0);
    }
}

void ensureDualHwsimRadios() {
    // Ensure both wlan0 (OEM STA) and wlan1 (router AP for isolated wan_ns) exist before router setup.
    // Running from phase=net (root) avoids restricted goldfish_setup SELinux denials reading wlan_nv.conf.
    if (access("/sys/class/net/wlan1", F_OK) == 0) {
        return;
    }
    runBinaryWait("/vendor/bin/wlan_phy_init", "2", "5555");
}

void runRouterSetup() {
    const char* candidates[] = {
        "/vendor/bin/cnss-daemon",
        "/vendor/bin/wl_service"
    };
    for (const char* path : candidates) {
        if (access(path, X_OK) == 0) {
            runBinaryWait(path, "--setup-and-daemonize", nullptr);
            return;
        }
    }
}

}  // namespace

bool applyWifiHardwareMAC(
    const std::string& networkConfigPath,
    NetworkMACResult& result,
    std::string& error
) {
    ensureDualHwsimRadios();
    maddroid::FlatJSONObject config;
    if (!maddroid::parseFlatJSONFile(networkConfigPath, config, error)) {
        return false;
    }

    std::string targetMACText;
    if (!config.requireString("wifiMacAddress", targetMACText, error)) {
        return false;
    }

    std::array<uint8_t, 6> targetBytes {};
    if (!parseMACAddress(targetMACText, targetBytes)) {
        error = "Invalid unicast wifiMacAddress in " + networkConfigPath + ": '" + targetMACText + "'";
        return false;
    }

    const int sockFd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockFd < 0) {
        error = "socket(AF_INET) failed: " + std::string(std::strerror(errno));
        return false;
    }

    struct ifreq ifrFlags {};
    std::strncpy(ifrFlags.ifr_name, kPrimaryWifiInterface, IFNAMSIZ - 1);

    bool ifaceReady = false;
    for (int attempt = 0; attempt < kInterfaceWaitMaxAttempts; ++attempt) {
        if (ioctl(sockFd, SIOCGIFFLAGS, &ifrFlags) == 0) {
            ifaceReady = true;
            break;
        }
        usleep(kInterfaceWaitStepUs);
    }

    if (!ifaceReady) {
        close(sockFd);
        error = "Interface wlan0 did not appear within 3s (" + std::string(std::strerror(errno)) + ")";
        return false;
    }

    result.interfaceName = kPrimaryWifiInterface;

    std::array<uint8_t, 6> currentBytes {};
    if (!readInterfaceMAC(sockFd, kPrimaryWifiInterface, currentBytes)) {
        close(sockFd);
        error = "ioctl(SIOCGIFHWADDR, wlan0) failed: " + std::string(std::strerror(errno));
        return false;
    }
    result.previousMAC = formatMACLower(currentBytes);

    // Also replace classic QEMU eth0 MAC (52:54:00:12:34:56) with OEM-derived unicast MAC if present.
    {
        struct ifreq ethFlags {};
        std::strncpy(ethFlags.ifr_name, "eth0", IFNAMSIZ - 1);
        if (ioctl(sockFd, SIOCGIFFLAGS, &ethFlags) == 0) {
            std::array<uint8_t, 6> ethCur {};
            if (readInterfaceMAC(sockFd, "eth0", ethCur) &&
                ethCur[0] == 0x52 && ethCur[1] == 0x54 && ethCur[2] == 0x00) {
                const bool ethWasUp = (ethFlags.ifr_flags & IFF_UP) != 0;
                if (ethWasUp) {
                    struct ifreq downReq = ethFlags;
                    downReq.ifr_flags = static_cast<short>(ethFlags.ifr_flags & ~IFF_UP);
                    (void)ioctl(sockFd, SIOCSIFFLAGS, &downReq);
                }
                struct ifreq ethAddr {};
                std::strncpy(ethAddr.ifr_name, "eth0", IFNAMSIZ - 1);
                ethAddr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
                for (size_t i = 0; i < 6; ++i) {
                    uint8_t b = targetBytes[i];
                    if (i == 5) b = static_cast<uint8_t>(b ^ 0x02u);
                    ethAddr.ifr_hwaddr.sa_data[i] = static_cast<char>(b);
                }
                (void)ioctl(sockFd, SIOCSIFHWADDR, &ethAddr);
                if (ethWasUp) {
                    (void)ioctl(sockFd, SIOCSIFFLAGS, &ethFlags);
                }
            }
        }
    }

    if (currentBytes == targetBytes) {
        close(sockFd);
        runRouterSetup();
        result.applied = true;
        result.alreadyMatched = true;
        result.activeMAC = result.previousMAC;
        return true;
    }

    const short savedFlags = ifrFlags.ifr_flags;
    const bool wasUp = (savedFlags & IFF_UP) != 0;

    if (wasUp) {
        ifrFlags.ifr_flags = static_cast<short>(savedFlags & ~IFF_UP);
        if (ioctl(sockFd, SIOCSIFFLAGS, &ifrFlags) != 0) {
            close(sockFd);
            error = "ioctl(SIOCSIFFLAGS down, wlan0) failed: " + std::string(std::strerror(errno));
            return false;
        }
    }

    struct ifreq ifrAddr {};
    std::strncpy(ifrAddr.ifr_name, kPrimaryWifiInterface, IFNAMSIZ - 1);
    ifrAddr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
    for (size_t i = 0; i < 6; ++i) {
        ifrAddr.ifr_hwaddr.sa_data[i] = static_cast<char>(targetBytes[i]);
    }

    if (ioctl(sockFd, SIOCSIFHWADDR, &ifrAddr) != 0) {
        const std::string ioctlErr = std::strerror(errno);
        if (wasUp) {
            ifrFlags.ifr_flags = savedFlags;
            (void)ioctl(sockFd, SIOCSIFFLAGS, &ifrFlags);
        }
        close(sockFd);
        error = "ioctl(SIOCSIFHWADDR, wlan0 -> " + formatMACLower(targetBytes) + ") failed: " + ioctlErr;
        return false;
    }

    if (wasUp) {
        ifrFlags.ifr_flags = savedFlags;
        if (ioctl(sockFd, SIOCSIFFLAGS, &ifrFlags) != 0) {
            close(sockFd);
            error = "ioctl(SIOCSIFFLAGS up, wlan0) failed: " + std::string(std::strerror(errno));
            return false;
        }
    }

    std::array<uint8_t, 6> verifiedBytes {};
    if (!readInterfaceMAC(sockFd, kPrimaryWifiInterface, verifiedBytes)) {
        close(sockFd);
        error = "Failed verifying wlan0 MAC after SIOCSIFHWADDR";
        return false;
    }
    close(sockFd);

    result.activeMAC = formatMACLower(verifiedBytes);
    if (verifiedBytes != targetBytes) {
        error = "Kernel rejected wlan0 MAC change: expected " + formatMACLower(targetBytes) +
                ", observed " + result.activeMAC;
        return false;
    }

    // Launch isolated-netns 5GHz AP + NAT + rmnet_data0 cellular router BEFORE netd/EthernetService start.
    runRouterSetup();

    result.applied = true;
    return true;
}

}  // namespace maddroid
