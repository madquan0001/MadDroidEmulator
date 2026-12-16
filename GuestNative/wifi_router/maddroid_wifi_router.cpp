#include "../common/json_kv.hpp"

#include <android/log.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/if_tun.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <linux/rtnetlink.h>
#include <linux/uinput.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr const char* kLogTag = "WlanService";
constexpr const char* kNetworkConfigPath = "/vendor/etc/wlan_nv.conf";
constexpr const char* kApConfigDir = "/data/vendor/wifi/hostapd";
constexpr const char* kApConfigPath = "/data/vendor/wifi/hostapd/wlan_ap.conf";
constexpr const char* kWanPidPath = "/data/vendor/wifi/hostapd/.wl_ap.pid";
constexpr const char* kWanGoPath = "/data/vendor/wifi/hostapd/.wl_ap.go";
constexpr const char* kRmnetSockPath = "/data/vendor/wifi/hostapd/.rmnet.sock";
constexpr const char* kApFirmwareBinary = "/vendor/bin/wlan_ap_fw";

struct RouterConfig {
    std::string wifiSsid;
    std::string wifiPassphrase;
    std::string wifiApBssid;
    int wifiApChannel = 36;
    std::string wifiCountryCode;
    std::string wifiLanGateway;
    std::string wifiLanClientIp;
    std::string uplinkClientIp;
    std::string uplinkGateway;
    std::string uplinkDns;
    std::string cellInterfaceName;
    std::string cellClientIp;
    std::string cellGateway;
    int adbForwardPort = 0;
};

bool loadRouterConfig(RouterConfig& out, std::string& error) {
    maddroid::FlatJSONObject obj;
    if (!maddroid::parseFlatJSONFile(kNetworkConfigPath, obj, error)) {
        return false;
    }
    std::string chanStr;
    std::string adbPortStr;
    if (!obj.requireString("wifiSsid", out.wifiSsid, error) ||
        !obj.requireString("wifiPassphrase", out.wifiPassphrase, error) ||
        !obj.requireString("wifiApBssid", out.wifiApBssid, error) ||
        !obj.requireString("wifiApChannel", chanStr, error) ||
        !obj.requireString("wifiCountryCode", out.wifiCountryCode, error) ||
        !obj.requireString("wifiLanGateway", out.wifiLanGateway, error) ||
        !obj.requireString("wifiLanClientIp", out.wifiLanClientIp, error) ||
        !obj.requireString("uplinkClientIp", out.uplinkClientIp, error) ||
        !obj.requireString("uplinkGateway", out.uplinkGateway, error) ||
        !obj.requireString("uplinkDns", out.uplinkDns, error) ||
        !obj.requireString("cellInterfaceName", out.cellInterfaceName, error) ||
        !obj.requireString("cellClientIp", out.cellClientIp, error) ||
        !obj.requireString("cellGateway", out.cellGateway, error) ||
        !obj.requireString("adbForwardPort", adbPortStr, error)) {
        return false;
    }
    out.wifiApChannel = std::atoi(chanStr.c_str());
    if (out.wifiApChannel <= 0) out.wifiApChannel = 36;
    out.adbForwardPort = std::atoi(adbPortStr.c_str());
    return true;
}

int runExec(const std::vector<std::string>& args) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devNull = open("/dev/null", O_RDWR);
        if (devNull >= 0) {
            dup2(devNull, STDIN_FILENO);
            dup2(devNull, STDOUT_FILENO);
            dup2(devNull, STDERR_FILENO);
            if (devNull > 2) close(devNull);
        }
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
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

bool writeTextFile(const std::string& path, const std::string& content, mode_t mode) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    size_t total = 0;
    while (total < content.size()) {
        ssize_t n = write(fd, content.data() + total, content.size() - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        total += static_cast<size_t>(n);
    }
    fchmod(fd, mode);
    close(fd);
    return true;
}

bool readFileInt(const std::string& path, int& outVal) {
    std::ifstream in(path);
    if (!in.is_open()) return false;
    in >> outVal;
    return !in.fail();
}

// Pure rtnetlink RTM_SETLINK(IFLA_NET_NS_PID) to move any netdev into another network namespace.
bool moveNetdevToNetns(const char* ifName, pid_t targetPid) {
    const unsigned int ifIndex = if_nametoindex(ifName);
    if (ifIndex == 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "if_nametoindex(%s) failed", ifName);
        return false;
    }

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return false;

    struct {
        nlmsghdr nlh;
        ifinfomsg ifi;
        char attrBuf[64];
    } req {};

    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
    req.nlh.nlmsg_type = RTM_SETLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.nlh.nlmsg_seq = 1;
    req.ifi.ifi_family = AF_UNSPEC;
    req.ifi.ifi_index = static_cast<int>(ifIndex);

    auto* rta = reinterpret_cast<rtattr*>(
        reinterpret_cast<char*>(&req) + NLMSG_ALIGN(req.nlh.nlmsg_len)
    );
    const uint32_t pidU32 = static_cast<uint32_t>(targetPid);
    rta->rta_type = IFLA_NET_NS_PID;
    rta->rta_len = static_cast<unsigned short>(RTA_LENGTH(sizeof(pidU32)));
    std::memcpy(RTA_DATA(rta), &pidU32, sizeof(pidU32));
    req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

    struct sockaddr_nl sa {};
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) < 0) {
        close(fd);
        return false;
    }

    alignas(4) uint8_t resp[4096] = {0};
    ssize_t n = recv(fd, resp, sizeof(resp), 0);
    close(fd);
    if (n < static_cast<ssize_t>(NLMSG_HDRLEN)) return false;

    const auto* nlh = reinterpret_cast<const nlmsghdr*>(resp);
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        if (err->error != 0) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "RTM_SETLINK(%s -> pid %d) err=%d", ifName, targetPid, err->error);
            return false;
        }
    }
    return true;
}

struct GenlPacket {
    alignas(4) uint8_t buf[2048];
    size_t len = 0;

    void init(uint16_t type, uint16_t flags, uint32_t seq, uint8_t cmd, uint8_t ver) {
        std::memset(buf, 0, sizeof(buf));
        auto* nlh = reinterpret_cast<nlmsghdr*>(buf);
        nlh->nlmsg_type = type;
        nlh->nlmsg_flags = flags;
        nlh->nlmsg_seq = seq;
        nlh->nlmsg_pid = static_cast<uint32_t>(getpid());
        auto* gh = reinterpret_cast<genlmsghdr*>(buf + NLMSG_HDRLEN);
        gh->cmd = cmd;
        gh->version = ver;
        len = NLMSG_HDRLEN + GENL_HDRLEN;
        nlh->nlmsg_len = static_cast<uint32_t>(len);
    }

    bool putAttr(uint16_t attrType, const void* data, size_t dataLen) {
        const size_t total = NLA_ALIGN(NLA_HDRLEN + dataLen);
        if (len + total > sizeof(buf)) return false;
        auto* nla = reinterpret_cast<nlattr*>(buf + len);
        nla->nla_type = attrType;
        nla->nla_len = static_cast<uint16_t>(NLA_HDRLEN + dataLen);
        if (dataLen > 0) std::memcpy(buf + len + NLA_HDRLEN, data, dataLen);
        len += total;
        reinterpret_cast<nlmsghdr*>(buf)->nlmsg_len = static_cast<uint32_t>(len);
        return true;
    }
};

int resolveGenlFamily(int fd, const char* name) {
    GenlPacket req {};
    req.init(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, 1, CTRL_CMD_GETFAMILY, 1);
    req.putAttr(CTRL_ATTR_FAMILY_NAME, name, std::strlen(name) + 1);
    struct sockaddr_nl sa {};
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.len, 0, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) < 0) return -1;

    alignas(4) uint8_t resp[4096] = {0};
    ssize_t n = recv(fd, resp, sizeof(resp), 0);
    if (n < static_cast<ssize_t>(NLMSG_HDRLEN)) return -1;
    const auto* nlh = reinterpret_cast<const nlmsghdr*>(resp);
    if (nlh->nlmsg_type == NLMSG_ERROR) return -1;

    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (off + NLA_HDRLEN <= static_cast<size_t>(n) && off + NLA_HDRLEN <= nlh->nlmsg_len) {
        const auto* attr = reinterpret_cast<const nlattr*>(resp + off);
        if (attr->nla_len < NLA_HDRLEN) break;
        if ((attr->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && attr->nla_len >= NLA_HDRLEN + 2) {
            uint16_t id = 0;
            std::memcpy(&id, resp + off + NLA_HDRLEN, 2);
            return static_cast<int>(id);
        }
        off += NLA_ALIGN(attr->nla_len);
    }
    return -1;
}

// Pure Generic Netlink NL80211_CMD_SET_WIPHY_NETNS to move phy1 (wlan1) into wan_ns.
bool moveWiphyToNetns(uint32_t wiphyIdx, pid_t targetPid) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) return false;
    struct sockaddr_nl local {};
    local.nl_family = AF_NETLINK;
    local.nl_pid = static_cast<uint32_t>(getpid());
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&local), sizeof(local)) != 0) {
        close(fd);
        return false;
    }
    int fam = resolveGenlFamily(fd, "nl80211");
    if (fam < 0) {
        close(fd);
        return false;
    }

    GenlPacket req {};
    req.init(static_cast<uint16_t>(fam), NLM_F_REQUEST | NLM_F_ACK, 2, NL80211_CMD_SET_WIPHY_NETNS, 1);
    const uint32_t pidU32 = static_cast<uint32_t>(targetPid);
    req.putAttr(NL80211_ATTR_WIPHY, &wiphyIdx, sizeof(wiphyIdx));
    req.putAttr(NL80211_ATTR_PID, &pidU32, sizeof(pidU32));

    struct sockaddr_nl sa {};
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.len, 0, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) < 0) {
        close(fd);
        return false;
    }
    alignas(4) uint8_t resp[4096] = {0};
    ssize_t n = recv(fd, resp, sizeof(resp), 0);
    close(fd);
    if (n < static_cast<ssize_t>(NLMSG_HDRLEN)) return false;
    const auto* nlh = reinterpret_cast<const nlmsghdr*>(resp);
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        if (err->error != 0) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "NL80211_CMD_SET_WIPHY_NETNS(phy%u -> pid %d) err=%d",
                                wiphyIdx, targetPid, err->error);
            return false;
        }
    }
    return true;
}

int openTunDevice(const char* devName) {
    int fd = open("/dev/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    }
    if (fd < 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "open(/dev/tun) failed: %s", std::strerror(errno));
        return -1;
    }
    struct ifreq ifr {};
    ifr.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI);
    std::strncpy(ifr.ifr_name, devName, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "TUNSETIFF(%s) failed: %s", devName, std::strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

bool sendTwoFdsOverUnixSocket(const char* sockPath, int fd0, int fd1) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return false;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sockPath, sizeof(addr.sun_path) - 1);
    if (connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(s);
        return false;
    }

    char payload = 'R';
    struct iovec iov {};
    iov.iov_base = &payload;
    iov.iov_len = 1;

    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {0};
    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * 2);
    int fds[2] = {fd0, fd1};
    std::memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

    const ssize_t sent = sendmsg(s, &msg, 0);
    close(s);
    return sent == 1;
}

bool recvTwoFdsFromUnixListener(int listenFd, int timeoutMs, int& outFd0, int& outFd1) {
    outFd0 = -1;
    outFd1 = -1;
    struct pollfd pfd {listenFd, POLLIN, 0};
    if (poll(&pfd, 1, timeoutMs) <= 0 || !(pfd.revents & POLLIN)) {
        return false;
    }
    int client = accept4(listenFd, nullptr, nullptr, SOCK_CLOEXEC);
    if (client < 0) return false;

    char payload = 0;
    struct iovec iov {};
    iov.iov_base = &payload;
    iov.iov_len = 1;

    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 2)] = {0};
    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    const ssize_t n = recvmsg(client, &msg, MSG_CMSG_CLOEXEC);
    close(client);
    if (n <= 0) return false;

    for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(int) * 2)) {
            int fds[2] = {-1, -1};
            std::memcpy(fds, CMSG_DATA(cmsg), sizeof(fds));
            outFd0 = fds[0];
            outFd1 = fds[1];
            return outFd0 >= 0 && outFd1 >= 0;
        }
    }
    return false;
}

std::string deriveBssidWithSlot(const std::string& baseBssid, uint8_t slotOffset) {
    unsigned int b[6] = {0};
    if (std::sscanf(baseBssid.c_str(), "%x:%x:%x:%x:%x:%x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return baseBssid;
    }
    const unsigned int last = (b[5] & 0xFCu) | (slotOffset & 0x03u);
    char buf[32] = {0};
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  b[0] & 0xFFu, b[1] & 0xFFu, b[2] & 0xFFu, b[3] & 0xFFu, b[4] & 0xFFu, last);
    return std::string(buf);
}

std::string buildHostapdConfig(const RouterConfig& cfg, bool enableAX, bool enableMultiBss) {
    int seg0 = 42;
    if (cfg.wifiApChannel >= 149) {
        seg0 = 155;
    } else if (cfg.wifiApChannel >= 36 && cfg.wifiApChannel <= 48) {
        seg0 = 42;
    }
    std::ostringstream out;
    out << "interface=ap0\n"
        << "driver=nl80211\n"
        << "ssid=" << cfg.wifiSsid << "\n"
        << "bssid=" << deriveBssidWithSlot(cfg.wifiApBssid, 0) << "\n"
        << "hw_mode=a\n"
        << "channel=" << cfg.wifiApChannel << "\n"
        << "wmm_enabled=1\n"
        << "ieee80211n=1\n"
        << "ht_capab=[HT40+][SHORT-GI-20][SHORT-GI-40]\n"
        << "ieee80211ac=1\n"
        << "vht_oper_chwidth=1\n"
        << "vht_oper_centr_freq_seg0_idx=" << seg0 << "\n";
    if (enableAX) {
        out << "ieee80211ax=1\n"
            << "he_oper_chwidth=1\n"
            << "he_oper_centr_freq_seg0_idx=" << seg0 << "\n";
    }
    out << "auth_algs=1\n"
        << "wpa=2\n"
        << "wpa_key_mgmt=WPA-PSK\n"
        << "rsn_pairwise=CCMP\n"
        << "wpa_passphrase=" << cfg.wifiPassphrase << "\n"
        << "ignore_broadcast_ssid=0\n"
        << "beacon_int=100\n"
        << "dtim_period=2\n";

    if (enableMultiBss) {
        // Multi-BSS interfaces on the same physical ONT/router legitimately share consecutive
        // BSSIDs under the same hardware OUI on the same channel (Primary + Guest + Mesh SSIDs).
        std::string brandPrefix = "HomeWiFi";
        const size_t sep = cfg.wifiSsid.find_first_of("_-");
        if (sep != std::string::npos && sep > 0) {
            brandPrefix = cfg.wifiSsid.substr(0, sep);
        }
        const std::string n1 = brandPrefix + "_Guest_5G";
        const std::string n2 = brandPrefix + "_Mesh_5G";

        out << "\nbss=ap0_1\n"
            << "bssid=" << deriveBssidWithSlot(cfg.wifiApBssid, 1) << "\n"
            << "ssid=" << n1 << "\n"
            << "auth_algs=1\n"
            << "wpa=2\n"
            << "wpa_key_mgmt=WPA-PSK\n"
            << "rsn_pairwise=CCMP\n"
            << "wpa_passphrase=GuestNet8819!\n"
            << "ignore_broadcast_ssid=0\n";

        out << "\nbss=ap0_2\n"
            << "bssid=" << deriveBssidWithSlot(cfg.wifiApBssid, 2) << "\n"
            << "ssid=" << n2 << "\n"
            << "auth_algs=1\n"
            << "wpa=2\n"
            << "wpa_key_mgmt=WPA-PSK\n"
            << "rsn_pairwise=CCMP\n"
            << "wpa_passphrase=MeshBackhaul7742!\n"
            << "ignore_broadcast_ssid=0\n";
    }
    return out.str();
}

void ensureAp0InterfaceIP(const RouterConfig& cfg) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;

    struct ifreq ifr {};
    std::strncpy(ifr.ifr_name, "ap0", IFNAMSIZ - 1);

    auto* sin = reinterpret_cast<struct sockaddr_in*>(&ifr.ifr_addr);
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, cfg.wifiLanGateway.c_str(), &sin->sin_addr);
    (void)ioctl(fd, SIOCSIFADDR, &ifr);

    inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
    (void)ioctl(fd, SIOCSIFNETMASK, &ifr);

    struct ifreq flagsReq {};
    std::strncpy(flagsReq.ifr_name, "ap0", IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFFLAGS, &flagsReq) == 0) {
        flagsReq.ifr_flags = static_cast<short>(flagsReq.ifr_flags | IFF_UP | IFF_RUNNING);
        (void)ioctl(fd, SIOCSIFFLAGS, &flagsReq);
    }
    close(fd);
}

// ============================================================================
// RFC 2131 Minimal DHCPv4 Server (bound strictly to ap0 inside wan_ns)
// ============================================================================
#pragma pack(push, 1)
struct DhcpPacket {
    uint8_t op;
    uint8_t htype;
    uint8_t hlen;
    uint8_t hops;
    uint32_t xid;
    uint16_t secs;
    uint16_t flags;
    uint32_t ciaddr;
    uint32_t yiaddr;
    uint32_t siaddr;
    uint32_t giaddr;
    uint8_t chaddr[16];
    uint8_t sname[64];
    uint8_t file[128];
    uint32_t magic;
    uint8_t options[308];
};
#pragma pack(pop)

constexpr uint32_t kDhcpMagic = 0x63825363u;

void handleDhcpPacket(int sockFd, const RouterConfig& cfg) {
    DhcpPacket req {};
    struct sockaddr_in src {};
    socklen_t srcLen = sizeof(src);
    ssize_t n = recvfrom(sockFd, &req, sizeof(req), 0, reinterpret_cast<struct sockaddr*>(&src), &srcLen);
    if (n < 240) return;
    if (req.op != 1 || ntohl(req.magic) != kDhcpMagic) return;

    uint8_t msgType = 0;
    const size_t optLen = static_cast<size_t>(n) - 240;
    size_t i = 0;
    while (i < optLen) {
        uint8_t code = req.options[i++];
        if (code == 0) continue;
        if (code == 255) break;
        if (i >= optLen) break;
        uint8_t len = req.options[i++];
        if (i + len > optLen) break;
        if (code == 53 && len >= 1) {
            msgType = req.options[i];
        }
        i += len;
    }

    uint8_t replyType = 0;
    if (msgType == 1) {
        replyType = 2;  // DHCPOFFER
    } else if (msgType == 3 || msgType == 8) {
        replyType = 5;  // DHCPACK
    } else {
        return;
    }

    struct in_addr gwAddr {}, clientAddr {}, maskAddr {}, bcastAddr {}, dns2Addr {};
    inet_pton(AF_INET, cfg.wifiLanGateway.c_str(), &gwAddr);
    inet_pton(AF_INET, cfg.wifiLanClientIp.c_str(), &clientAddr);
    inet_pton(AF_INET, "255.255.255.0", &maskAddr);
    inet_pton(AF_INET, "8.8.8.8", &dns2Addr);
    bcastAddr.s_addr = (gwAddr.s_addr & maskAddr.s_addr) | (~maskAddr.s_addr);

    DhcpPacket rep {};
    rep.op = 2;
    rep.htype = req.htype;
    rep.hlen = req.hlen;
    rep.xid = req.xid;
    rep.flags = htons(0x8000);  // Broadcast reply so client receives before IP is bound
    rep.yiaddr = (msgType == 8) ? 0 : clientAddr.s_addr;
    rep.siaddr = gwAddr.s_addr;
    std::memcpy(rep.chaddr, req.chaddr, sizeof(rep.chaddr));
    rep.magic = htonl(kDhcpMagic);

    size_t pos = 0;
    auto pushOpt = [&](uint8_t code, const void* data, uint8_t len) {
        if (pos + 2 + len + 1 >= sizeof(rep.options)) return;
        rep.options[pos++] = code;
        rep.options[pos++] = len;
        std::memcpy(rep.options + pos, data, len);
        pos += len;
    };

    pushOpt(53, &replyType, 1);
    pushOpt(54, &gwAddr.s_addr, 4);
    if (msgType != 8) {
        uint32_t lease = htonl(86400);
        uint32_t t1 = htonl(43200);
        uint32_t t2 = htonl(75600);
        pushOpt(51, &lease, 4);
        pushOpt(58, &t1, 4);
        pushOpt(59, &t2, 4);
    }
    pushOpt(1, &maskAddr.s_addr, 4);
    pushOpt(3, &gwAddr.s_addr, 4);
    pushOpt(28, &bcastAddr.s_addr, 4);
    uint32_t dnsPair[2] = {gwAddr.s_addr, dns2Addr.s_addr};
    pushOpt(6, dnsPair, 8);
    rep.options[pos++] = 255;

    struct sockaddr_in dst {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(68);
    dst.sin_addr.s_addr = INADDR_BROADCAST;
    (void)sendto(sockFd, &rep, 240 + pos, 0, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
}

// ============================================================================
// Lightweight Async UDP DNS Forwarder (wifiLanGateway:53 -> 1.1.1.1 / 8.8.8.8)
// ============================================================================
struct DnsPendingSlot {
    int upFd = -1;
    struct sockaddr_in client {};
    time_t createdAt = 0;
};

constexpr size_t kMaxDnsSlots = 48;

int createStandaloneUinputTouchscreen() {
    if (access("/dev/kgsl-3d0", F_OK) == 0) {
        return -1;
    }
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "uinput open failed: %s", strerror(errno));
        return -1;
    }

    int width = 1080;
    int height = 2400;
    {
        std::ifstream modeFile("/sys/class/drm/card0-Virtual-1/modes");
        std::string line;
        if (std::getline(modeFile, line)) {
            int w = 0;
            int h = 0;
            if (std::sscanf(line.c_str(), "%dx%d", &w, &h) == 2 && w >= 320 && h >= 480) {
                width = w;
                height = h;
            }
        }
    }

    char mfg[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.product.vendor.manufacturer", mfg);
    const char* tsName = "synaptics_dsx";
    uint16_t tsVendor = 0x06CB;
    uint16_t tsProduct = 0x2810;
    if (strncasecmp(mfg, "Google", 6) == 0) {
        tsName = "fts";
        tsVendor = 0x0483;   // STMicroelectronics FTS touchscreen controller
        tsProduct = 0x5246;
    } else if (strncasecmp(mfg, "Samsung", 7) == 0) {
        tsName = "sec_touchscreen";
        tsVendor = 0x04E8;
        tsProduct = 0x5010;
    } else if (strncasecmp(mfg, "Xiaomi", 6) == 0) {
        tsName = "goodix_ts";
        tsVendor = 0x27C6;
        tsProduct = 0x0113;
    } else if (strncasecmp(mfg, "Sony", 4) == 0) {
        tsName = "clearpad";
        tsVendor = 0x06CB;
        tsProduct = 0x2810;
    }

    int32_t physRes = 18;  // units/mm fallback (~460 dpi)
    char dpiProp[PROP_VALUE_MAX] = {0};
    if (__system_property_get("ro.sf.lcd_density", dpiProp) > 0) {
        const int dpi = std::atoi(dpiProp);
        if (dpi >= 120 && dpi <= 800) {
            physRes = static_cast<int32_t>((dpi * 10 + 127) / 254);
        }
    }

    (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
    (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
    (void)ioctl(fd, UI_SET_KEYBIT, BTN_TOUCH);
    (void)ioctl(fd, UI_SET_EVBIT, EV_ABS);
    (void)ioctl(fd, UI_SET_PROPBIT, INPUT_PROP_DIRECT);

    auto setupAbs = [&](uint16_t code, int32_t minVal, int32_t maxVal, int32_t resolution = 0) {
        (void)ioctl(fd, UI_SET_ABSBIT, code);
        struct uinput_abs_setup absSetup {};
        absSetup.code = code;
        absSetup.absinfo.minimum = minVal;
        absSetup.absinfo.maximum = maxVal;
        absSetup.absinfo.resolution = resolution;
        (void)ioctl(fd, UI_ABS_SETUP, &absSetup);
    };

    setupAbs(ABS_MT_SLOT, 0, 9);
    setupAbs(ABS_MT_TRACKING_ID, 0, 65535);
    setupAbs(ABS_MT_POSITION_X, 0, width - 1, physRes);
    setupAbs(ABS_MT_POSITION_Y, 0, height - 1, physRes);
    setupAbs(ABS_MT_TOUCH_MAJOR, 0, 255);
    setupAbs(ABS_MT_PRESSURE, 0, 255);

    struct uinput_setup usetup {};
    usetup.id.bustype = BUS_I2C;
    usetup.id.vendor = tsVendor;
    usetup.id.product = tsProduct;
    usetup.id.version = 0x0001;
    std::strncpy(usetup.name, tsName, UINPUT_MAX_NAME_SIZE - 1);

    if (ioctl(fd, UI_DEV_SETUP, &usetup) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
        __android_log_print(ANDROID_LOG_WARN, kLogTag, "uinput setup/create failed: %s", strerror(errno));
        close(fd);
        return -1;
    }

    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Standalone I2C touchscreen '%s' active (%dx%d)", tsName, width, height);
    return fd;
}

int createStandaloneUinputVolumeKeys() {
    if (access("/dev/kgsl-3d0", F_OK) == 0) {
        return -1;
    }
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
    (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
    const int keyCodes[] = {
        KEY_VOLUMEUP, KEY_VOLUMEDOWN, KEY_POWER,
        KEY_BACK, KEY_HOMEPAGE, KEY_APPSELECT,
        KEY_ENTER, KEY_BACKSPACE, KEY_DELETE,
        KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT
    };
    for (int code : keyCodes) {
        (void)ioctl(fd, UI_SET_KEYBIT, code);
    }

    struct uinput_setup usetup {};
    usetup.id.bustype = BUS_HOST;
    usetup.id.vendor = 0x0001;
    usetup.id.product = 0x0002;
    usetup.id.version = 0x0100;
    std::strncpy(usetup.name, "gpio-keys-vol", UINPUT_MAX_NAME_SIZE - 1);

    if (ioctl(fd, UI_DEV_SETUP, &usetup) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct DirectInputBridgeCtx {
    int touchFd;
    int keyFd;
};

struct DirectInputPacket {
    uint32_t magic;
    uint16_t type;
    uint16_t slot;
    int32_t arg1;
    int32_t arg2;
};

void emitUinputEvent(int fd, uint16_t type, uint16_t code, int32_t value) {
    if (fd < 0) return;
    struct input_event ev {};
    gettimeofday(&ev.time, nullptr);
    ev.type = type;
    ev.code = code;
    ev.value = value;
    (void)write(fd, &ev, sizeof(ev));
}

void* directInputServerThread(void* rawCtx) {
    auto* ctx = reinterpret_cast<DirectInputBridgeCtx*>(rawCtx);
    const int touchFd = ctx->touchFd;
    const int keyFd = ctx->keyFd;
    delete ctx;

    if (touchFd < 0 && keyFd < 0) {
        return nullptr;
    }

    int listenFd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd < 0) {
        return nullptr;
    }
    int one = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5556);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listenFd, 4) != 0) {
        close(listenFd);
        return nullptr;
    }

    int32_t nextTrackingId = 1;
    bool slotActive = false;

    while (true) {
        int clientFd = accept(listenFd, nullptr, nullptr);
        if (clientFd < 0) {
            if (errno == EINTR) continue;
            usleep(100000);
            continue;
        }
        int nodelay = 1;
        setsockopt(clientFd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        while (true) {
            DirectInputPacket pkt {};
            uint8_t* dst = reinterpret_cast<uint8_t*>(&pkt);
            size_t got = 0;
            bool ok = true;
            while (got < sizeof(pkt)) {
                ssize_t n = recv(clientFd, dst + got, sizeof(pkt) - got, 0);
                if (n > 0) {
                    got += static_cast<size_t>(n);
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    ok = false;
                    break;
                }
            }
            if (!ok) {
                break;
            }
            if (pkt.magic != 0x4D44494EU) {
                break;
            }
            switch (pkt.type) {
                case 1: { // Touch Down
                    if (touchFd >= 0) {
                        const int32_t tid = nextTrackingId++;
                        if (nextTrackingId > 60000) nextTrackingId = 1;
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_SLOT, static_cast<int32_t>(pkt.slot));
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_TRACKING_ID, tid);
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_POSITION_X, pkt.arg1);
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_POSITION_Y, pkt.arg2);
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_TOUCH_MAJOR, 14);
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_PRESSURE, 64);
                        emitUinputEvent(touchFd, EV_KEY, BTN_TOUCH, 1);
                        emitUinputEvent(touchFd, EV_SYN, SYN_REPORT, 0);
                        slotActive = true;
                    }
                    break;
                }
                case 2: { // Touch Move
                    if (touchFd >= 0 && slotActive) {
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_SLOT, static_cast<int32_t>(pkt.slot));
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_POSITION_X, pkt.arg1);
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_POSITION_Y, pkt.arg2);
                        emitUinputEvent(touchFd, EV_SYN, SYN_REPORT, 0);
                    }
                    break;
                }
                case 3: { // Touch Up
                    if (touchFd >= 0 && slotActive) {
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_SLOT, static_cast<int32_t>(pkt.slot));
                        emitUinputEvent(touchFd, EV_ABS, ABS_MT_TRACKING_ID, -1);
                        emitUinputEvent(touchFd, EV_KEY, BTN_TOUCH, 0);
                        emitUinputEvent(touchFd, EV_SYN, SYN_REPORT, 0);
                        slotActive = false;
                    }
                    break;
                }
                case 4: { // Key Down
                    if (keyFd >= 0 && pkt.arg1 > 0) {
                        emitUinputEvent(keyFd, EV_KEY, static_cast<uint16_t>(pkt.arg1), 1);
                        emitUinputEvent(keyFd, EV_SYN, SYN_REPORT, 0);
                    }
                    break;
                }
                case 5: { // Key Up
                    if (keyFd >= 0 && pkt.arg1 > 0) {
                        emitUinputEvent(keyFd, EV_KEY, static_cast<uint16_t>(pkt.arg1), 0);
                        emitUinputEvent(keyFd, EV_SYN, SYN_REPORT, 0);
                    }
                    break;
                }
                case 6: { // Key Tap (Down + Up)
                    if (keyFd >= 0 && pkt.arg1 > 0) {
                        emitUinputEvent(keyFd, EV_KEY, static_cast<uint16_t>(pkt.arg1), 1);
                        emitUinputEvent(keyFd, EV_SYN, SYN_REPORT, 0);
                        usleep(12000);
                        emitUinputEvent(keyFd, EV_KEY, static_cast<uint16_t>(pkt.arg1), 0);
                        emitUinputEvent(keyFd, EV_SYN, SYN_REPORT, 0);
                    }
                    break;
                }
                default:
                    break;
            }
        }
        if (slotActive && touchFd >= 0) {
            emitUinputEvent(touchFd, EV_ABS, ABS_MT_SLOT, 0);
            emitUinputEvent(touchFd, EV_ABS, ABS_MT_TRACKING_ID, -1);
            emitUinputEvent(touchFd, EV_KEY, BTN_TOUCH, 0);
            emitUinputEvent(touchFd, EV_SYN, SYN_REPORT, 0);
            slotActive = false;
        }
        close(clientFd);
    }
    close(listenFd);
    return nullptr;
}

int runWanServiceLoop(const RouterConfig& cfg, int rmnetHostTunFd, int rmnetWanTunFd) {
    signal(SIGPIPE, SIG_IGN);
    const int uinputTouchFd = createStandaloneUinputTouchscreen();
    const int uinputVolFd = createStandaloneUinputVolumeKeys();
    if (uinputTouchFd >= 0 || uinputVolFd >= 0) {
        pthread_t inputTid {};
        auto* ctx = new DirectInputBridgeCtx{uinputTouchFd, uinputVolFd};
        if (pthread_create(&inputTid, nullptr, &directInputServerThread, ctx) == 0) {
            pthread_detach(inputTid);
        } else {
            delete ctx;
        }
    }

    auto spawnAp = [&](bool withAX, bool withMultiBss) -> pid_t {
        (void)writeTextFile(kApConfigPath, buildHostapdConfig(cfg, withAX, withMultiBss), 0600);
        pid_t p = fork();
        if (p == 0) {
            int devNull = open("/dev/null", O_RDWR);
            if (devNull >= 0) {
                dup2(devNull, STDIN_FILENO);
                dup2(devNull, STDOUT_FILENO);
                dup2(devNull, STDERR_FILENO);
                if (devNull > 2) close(devNull);
            }
            execl(kApFirmwareBinary, kApFirmwareBinary, kApConfigPath, static_cast<char*>(nullptr));
            _exit(127);
        }
        return p;
    };

    bool useAX = true;
    bool useMultiBss = true;
    pid_t apPid = spawnAp(useAX, useMultiBss);
    time_t apStartedAt = time(nullptr);
    bool apIpRefreshed = false;

    // Bind DHCPv4 server socket (UDP 67 on ap0)
    int dhcpFd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (dhcpFd >= 0) {
        int one = 1;
        setsockopt(dhcpFd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(dhcpFd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
        setsockopt(dhcpFd, SOL_SOCKET, SO_BINDTODEVICE, "ap0", 4);
        struct sockaddr_in bindAddr {};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_port = htons(67);
        bindAddr.sin_addr.s_addr = INADDR_ANY;
        if (bind(dhcpFd, reinterpret_cast<struct sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "DHCP bind(:67) failed: %s", std::strerror(errno));
            close(dhcpFd);
            dhcpFd = -1;
        }
    }

    // Bind DNS forwarder socket (UDP 53 on wifiLanGateway)
    int dnsFd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (dnsFd >= 0) {
        int one = 1;
        setsockopt(dnsFd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in bindAddr {};
        bindAddr.sin_family = AF_INET;
        bindAddr.sin_port = htons(53);
        inet_pton(AF_INET, cfg.wifiLanGateway.c_str(), &bindAddr.sin_addr);
        if (bind(dnsFd, reinterpret_cast<struct sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "DNS bind(%s:53) failed: %s",
                                cfg.wifiLanGateway.c_str(), std::strerror(errno));
            close(dnsFd);
            dnsFd = -1;
        }
    }

    struct sockaddr_in upPrimary {}, upSecondary {};
    upPrimary.sin_family = AF_INET;
    upPrimary.sin_port = htons(53);
    inet_pton(AF_INET, "1.1.1.1", &upPrimary.sin_addr);
    upSecondary.sin_family = AF_INET;
    upSecondary.sin_port = htons(53);
    inet_pton(AF_INET, "8.8.8.8", &upSecondary.sin_addr);

    std::array<DnsPendingSlot, kMaxDnsSlots> slots {};
    size_t nextSlot = 0;

    while (true) {
        const time_t now = time(nullptr);
        if (!apIpRefreshed && (now - apStartedAt) >= 1) {
            ensureAp0InterfaceIP(cfg);
            apIpRefreshed = true;
        }

        // Supervise wcnss_ap_fw (3-tier fallback: multi-BSS AX -> single-BSS AX -> single-BSS AC)
        if (apPid > 0) {
            int st = 0;
            pid_t exited = waitpid(apPid, &st, WNOHANG);
            if (exited == apPid) {
                if ((now - apStartedAt) <= 4) {
                    if (useMultiBss) {
                        useMultiBss = false;
                    } else if (useAX) {
                        useAX = false;
                    }
                }
                usleep(300000);
                apPid = spawnAp(useAX, useMultiBss);
                apStartedAt = time(nullptr);
                apIpRefreshed = false;
            }
        }

        std::vector<struct pollfd> pfds;
        pfds.reserve(4 + kMaxDnsSlots);
        if (dhcpFd >= 0) pfds.push_back({dhcpFd, POLLIN, 0});
        if (dnsFd >= 0) pfds.push_back({dnsFd, POLLIN, 0});
        if (rmnetHostTunFd >= 0 && rmnetWanTunFd >= 0) {
            pfds.push_back({rmnetHostTunFd, POLLIN, 0});
            pfds.push_back({rmnetWanTunFd, POLLIN, 0});
        }
        std::vector<size_t> slotMap;
        for (size_t s = 0; s < kMaxDnsSlots; ++s) {
            if (slots[s].upFd >= 0) {
                if ((now - slots[s].createdAt) > 4) {
                    close(slots[s].upFd);
                    slots[s].upFd = -1;
                    continue;
                }
                pfds.push_back({slots[s].upFd, POLLIN, 0});
                slotMap.push_back(s);
            }
        }

        int ready = poll(pfds.data(), pfds.size(), 500);
        if (ready <= 0) continue;

        size_t idx = 0;
        if (dhcpFd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                handleDhcpPacket(dhcpFd, cfg);
            }
            ++idx;
        }
        if (dnsFd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                uint8_t qbuf[1500];
                struct sockaddr_in cli {};
                socklen_t cliLen = sizeof(cli);
                ssize_t qn = recvfrom(dnsFd, qbuf, sizeof(qbuf), 0, reinterpret_cast<struct sockaddr*>(&cli), &cliLen);
                if (qn >= 12) {
                    int up = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
                    if (up >= 0) {
                        size_t sIdx = nextSlot;
                        nextSlot = (nextSlot + 1) % kMaxDnsSlots;
                        if (slots[sIdx].upFd >= 0) close(slots[sIdx].upFd);
                        slots[sIdx].upFd = up;
                        slots[sIdx].client = cli;
                        slots[sIdx].createdAt = now;
                        (void)sendto(up, qbuf, static_cast<size_t>(qn), 0,
                                     reinterpret_cast<struct sockaddr*>(&upPrimary), sizeof(upPrimary));
                        (void)sendto(up, qbuf, static_cast<size_t>(qn), 0,
                                     reinterpret_cast<struct sockaddr*>(&upSecondary), sizeof(upSecondary));
                    }
                }
            }
            ++idx;
        }
        if (rmnetHostTunFd >= 0 && rmnetWanTunFd >= 0) {
            if (pfds[idx].revents & POLLIN) {
                uint8_t pkt[2048];
                for (int burst = 0; burst < 32; ++burst) {
                    ssize_t n = read(rmnetHostTunFd, pkt, sizeof(pkt));
                    if (n <= 0) break;
                    (void)write(rmnetWanTunFd, pkt, static_cast<size_t>(n));
                }
            }
            ++idx;
            if (pfds[idx].revents & POLLIN) {
                uint8_t pkt[2048];
                for (int burst = 0; burst < 32; ++burst) {
                    ssize_t n = read(rmnetWanTunFd, pkt, sizeof(pkt));
                    if (n <= 0) break;
                    (void)write(rmnetHostTunFd, pkt, static_cast<size_t>(n));
                }
            }
            ++idx;
        }

        for (size_t m = 0; m < slotMap.size(); ++m, ++idx) {
            if (pfds[idx].revents & POLLIN) {
                const size_t sIdx = slotMap[m];
                uint8_t rbuf[1500];
                ssize_t rn = recv(slots[sIdx].upFd, rbuf, sizeof(rbuf), 0);
                if (rn >= 12 && dnsFd >= 0) {
                    (void)sendto(dnsFd, rbuf, static_cast<size_t>(rn), 0,
                                 reinterpret_cast<struct sockaddr*>(&slots[sIdx].client),
                                 sizeof(slots[sIdx].client));
                }
                close(slots[sIdx].upFd);
                slots[sIdx].upFd = -1;
            }
        }
    }
    return 0;
}

int runDaemonMode(const RouterConfig& cfg) {
    if (unshare(CLONE_NEWNET) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "unshare(CLONE_NEWNET) failed: %s", std::strerror(errno));
        return 10;
    }

    mkdir("/data/vendor/wifi", 0771);
    mkdir(kApConfigDir, 0770);
    (void)unlink(kWanGoPath);
    (void)unlink(kRmnetSockPath);

    // Bind local UNIX socket to receive L3 raw-IP TUN fds (rmnet_data0 + rmnet_gw0) via SCM_RIGHTS
    int listenFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd >= 0) {
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, kRmnetSockPath, sizeof(addr.sun_path) - 1);
        if (bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0 &&
            listen(listenFd, 2) == 0) {
            chmod(kRmnetSockPath, 0600);
        } else {
            close(listenFd);
            listenFd = -1;
        }
    }

    const std::string pidText = std::to_string(static_cast<long>(getpid())) + "\n";
    if (!writeTextFile(kWanPidPath, pidText, 0600)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed writing %s: %s", kWanPidPath, std::strerror(errno));
        if (listenFd >= 0) close(listenFd);
        return 11;
    }

    int rmnetHostTunFd = -1;
    int rmnetWanTunFd = -1;
    bool ready = false;
    if (listenFd >= 0) {
        ready = recvTwoFdsFromUnixListener(listenFd, 15000, rmnetHostTunFd, rmnetWanTunFd);
        close(listenFd);
        (void)unlink(kRmnetSockPath);
    }
    if (!ready) {
        for (int i = 0; i < 300; ++i) {
            if (access(kWanGoPath, F_OK) == 0) {
                ready = true;
                break;
            }
            usleep(50000);
        }
    }
    (void)unlink(kWanPidPath);
    (void)unlink(kWanGoPath);
    if (!ready) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Timed out waiting for wan_ns handoff");
        return 12;
    }

    return runWanServiceLoop(cfg, rmnetHostTunFd, rmnetWanTunFd);
}

int setupIsolatedWanAndLaunch(const RouterConfig& cfg) {
    // Locate wlan1 wiphy index BEFORE starting wan_ns service
    int wlan1Wiphy = -1;
    for (int attempt = 0; attempt < 40; ++attempt) {
        if (readFileInt("/sys/class/net/wlan1/phy80211/index", wlan1Wiphy) && wlan1Wiphy >= 0) {
            break;
        }
        usleep(50000);
    }
    if (wlan1Wiphy < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "wlan1 phy80211/index not found; cannot start isolated AP");
        return 2;
    }

    mkdir("/data/vendor/wifi", 0771);
    mkdir(kApConfigDir, 0770);

    // WAN namespace supervisor is started non-blocking by init on post-fs-data BEFORE this exec runs,
    // avoiding single-threaded init deadlock during phase=net. Wait briefly for its PID file.
    int wanPidInt = -1;
    for (int i = 0; i < 120; ++i) {
        if (readFileInt(kWanPidPath, wanPidInt) && wanPidInt > 1) {
            break;
        }
        usleep(50000);
    }
    if (wanPidInt <= 1) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "wan namespace router did not publish PID at %s", kWanPidPath);
        return 5;
    }
    const pid_t wanPid = static_cast<pid_t>(wanPidInt);

    // 1. Move eth0 out of Android's init_net into isolated wan_ns (eliminates eth0 & TRANSPORT_ETHERNET)
    if (if_nametoindex("eth0") != 0) {
        if (!moveNetdevToNetns("eth0", wanPid)) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed moving eth0 to wan_ns pid=%d", wanPid);
        }
    }

    // 2. Move phy1 (wlan1) into wan_ns (preserves init_net mac80211_hwsim netgroup with wlan0!)
    if (!moveWiphyToNetns(static_cast<uint32_t>(wlan1Wiphy), wanPid)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed moving phy%d to wan_ns pid=%d", wlan1Wiphy, wanPid);
        return 6;
    }

    // 3. Open pure L3 raw-IP TUN rmnet_data0 (link/none, POINTOPOINT, NOARP, zero MAC, zero link-netnsid)
    //    in init_net as unrestricted root, then pass both TUN fds into wan_ns daemon via SCM_RIGHTS!
    int rmnetHostTunFd = openTunDevice(cfg.cellInterfaceName.c_str());
    if (rmnetHostTunFd >= 0) {
        (void)writeTextFile("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n", 0644);
        (void)writeTextFile("/proc/sys/net/ipv4/conf/" + cfg.cellInterfaceName + "/rp_filter", "0\n", 0644);
        (void)runExec({"/system/bin/ip", "addr", "add", cfg.cellClientIp + "/24", "dev", cfg.cellInterfaceName});
        (void)runExec({"/system/bin/ip", "link", "set", cfg.cellInterfaceName, "up"});
        (void)runExec({"/system/bin/ip", "route", "replace", cfg.cellGateway + "/32", "dev", cfg.cellInterfaceName});
        if (cfg.adbForwardPort > 0) {
            // Table local (priority 0) survives Android netd's RouteController::Init() ip-rule flushes,
            // guaranteeing adbd TCP SYN-ACK replies (cellClientIp -> cellGateway) always egress rmnet_data0.
            (void)runExec({"/system/bin/ip", "route", "replace", cfg.cellGateway + "/32",
                           "dev", cfg.cellInterfaceName, "scope", "link", "table", "local"});
            (void)runExec({"/system/bin/ip", "rule", "add", "priority", "10500",
                           "from", cfg.cellClientIp + "/32", "to", cfg.cellGateway + "/32", "lookup", "main"});
        }
    }

    // 4. Enter wan_ns briefly in a helper child (with unrestricted root/magisk capabilities) to configure
    //    eth0, rmnet_gw0 (L3 TUN), ap0, ip_forward=1, iptables NAT/TTL, and hand off TUN fds cleanly.
    pid_t cfgChild = fork();
    if (cfgChild == 0) {
        const std::string nsPath = "/proc/" + std::to_string(static_cast<long>(wanPid)) + "/ns/net";
        int nsFd = open(nsPath.c_str(), O_RDONLY | O_CLOEXEC);
        if (nsFd < 0 || setns(nsFd, CLONE_NEWNET) != 0) {
            if (nsFd >= 0) close(nsFd);
            _exit(20);
        }
        close(nsFd);

        (void)runExec({"/system/bin/ip", "link", "set", "lo", "up"});

        if (if_nametoindex("eth0") != 0) {
            (void)writeTextFile("/proc/sys/net/ipv4/conf/all/rp_filter", "0\n", 0644);
            (void)writeTextFile("/proc/sys/net/ipv4/conf/eth0/rp_filter", "0\n", 0644);
            (void)runExec({"/system/bin/ip", "addr", "flush", "dev", "eth0"});
            (void)runExec({"/system/bin/ip", "addr", "add", cfg.uplinkClientIp + "/24", "dev", "eth0"});
            (void)runExec({"/system/bin/ip", "link", "set", "eth0", "up"});
            (void)runExec({"/system/bin/ip", "route", "replace", "default", "via", cfg.uplinkGateway, "dev", "eth0"});
            // Warm up QEMU SLIRP's ARP table for uplinkClientIp immediately so hostfwd TCP SYNs deliver without delay.
            int probeFd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (probeFd >= 0) {
                struct sockaddr_in gw {};
                gw.sin_family = AF_INET;
                gw.sin_port = htons(53);
                inet_pton(AF_INET, cfg.uplinkGateway.c_str(), &gw.sin_addr);
                const uint8_t b = 0;
                (void)sendto(probeFd, &b, 1, 0, reinterpret_cast<struct sockaddr*>(&gw), sizeof(gw));
                close(probeFd);
            }
        }

        int rmnetWanTunFd = (rmnetHostTunFd >= 0) ? openTunDevice("rmnet_gw0") : -1;
        if (rmnetWanTunFd >= 0) {
            (void)writeTextFile("/proc/sys/net/ipv4/conf/rmnet_gw0/rp_filter", "0\n", 0644);
            (void)runExec({"/system/bin/ip", "addr", "add", cfg.cellGateway + "/24", "dev", "rmnet_gw0"});
            (void)runExec({"/system/bin/ip", "link", "set", "rmnet_gw0", "up"});
        }

        const char* movedWifi = nullptr;
        if (if_nametoindex("wlan1") != 0) {
            movedWifi = "wlan1";
        } else if (if_nametoindex("wlan0") != 0) {
            movedWifi = "wlan0";
        }
        if (movedWifi != nullptr) {
            (void)runExec({"/system/bin/ip", "link", "set", movedWifi, "down"});
            (void)runExec({"/system/bin/ip", "link", "set", movedWifi, "name", "ap0"});
        }
        ensureAp0InterfaceIP(cfg);

        (void)writeTextFile("/proc/sys/net/ipv4/ip_forward", "1\n", 0644);
        (void)runExec({"/system/bin/iptables", "-t", "nat", "-F"});
        (void)runExec({"/system/bin/iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "eth0", "-j", "MASQUERADE"});
        // Transparently relay carrier DNS queries over rmnet_gw0 to reliable upstream DNS
        (void)runExec({"/system/bin/iptables", "-t", "nat", "-A", "PREROUTING",
                       "-i", "rmnet_gw0", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "1.1.1.1:53"});
        // Normalize QEMU SLIRP's synthetic TTL=255 replies down to realistic internet TTL=57 (56 after forward)
        (void)runExec({"/system/bin/iptables", "-t", "mangle", "-F"});
        (void)runExec({"/system/bin/iptables", "-t", "mangle", "-A", "PREROUTING",
                       "-i", "eth0", "-m", "ttl", "--ttl-gt", "200", "-j", "TTL", "--ttl-set", "57"});
        (void)runExec({"/system/bin/iptables", "-P", "FORWARD", "ACCEPT"});
        if (cfg.adbForwardPort > 0) {
            const std::string portStr = std::to_string(cfg.adbForwardPort);
            const std::string dstStr = cfg.cellClientIp + ":" + portStr;
            (void)runExec({"/system/bin/iptables", "-t", "nat", "-A", "PREROUTING",
                           "-i", "eth0", "-p", "tcp", "--dport", portStr,
                           "-j", "DNAT", "--to-destination", dstStr});
            (void)runExec({"/system/bin/iptables", "-t", "nat", "-A", "POSTROUTING",
                           "-o", "rmnet_gw0", "-p", "tcp", "--dport", portStr,
                           "-j", "MASQUERADE"});
        }

        (void)writeTextFile(kApConfigPath, buildHostapdConfig(cfg, true, true), 0600);
        if (rmnetHostTunFd >= 0 && rmnetWanTunFd >= 0) {
            (void)sendTwoFdsOverUnixSocket(kRmnetSockPath, rmnetHostTunFd, rmnetWanTunFd);
        }
        if (rmnetWanTunFd >= 0) close(rmnetWanTunFd);
        if (rmnetHostTunFd >= 0) close(rmnetHostTunFd);
        _exit(0);
    }
    if (cfgChild > 0) {
        int st = 0;
        (void)waitpid(cfgChild, &st, 0);
    }
    if (rmnetHostTunFd >= 0) close(rmnetHostTunFd);

    // 5. Fallback release if socket handoff wasn't used
    (void)writeTextFile(kWanGoPath, "1\n", 0600);
    usleep(300000);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    RouterConfig cfg {};
    std::string err;
    if (!loadRouterConfig(cfg, err)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Config load failed: %s", err.c_str());
        return 1;
    }
    if (argc == 1 || (argc >= 2 && std::strcmp(argv[1], "--daemon") == 0)) {
        return runDaemonMode(cfg);
    }
    if (argc >= 2 && std::strcmp(argv[1], "--serve-wan") == 0) {
        return runWanServiceLoop(cfg, -1, -1);
    }
    if (argc >= 2 && std::strcmp(argv[1], "--setup-and-daemonize") == 0) {
        return setupIsolatedWanAndLaunch(cfg);
    }
    return 1;
}
