#include "../common/json_kv.hpp"

#include <android/log.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

constexpr const char* kLogTag = "WlanHal";
constexpr const char* kNetworkConfigPath = "/vendor/etc/wlan_nv.conf";
constexpr const char* kHwsimFamilyName = "MAC80211_HWSIM";

// Verified Linux mac80211_hwsim Generic Netlink constants (drivers/net/wireless/mac80211_hwsim.h)
constexpr uint8_t kHwsimCmdNewRadio = 4;
constexpr uint8_t kHwsimCmdDelRadio = 5;
constexpr uint8_t kHwsimVersion = 1;
constexpr uint16_t kHwsimAttrChannels = 9;
constexpr uint16_t kHwsimAttrRadioId = 11;
constexpr uint16_t kHwsimAttrSupportP2PDevice = 14;
constexpr uint16_t kHwsimAttrPermAddr = 22;

struct NetlinkBuffer {
    alignas(4) uint8_t data[4096];
    size_t len = 0;

    nlmsghdr* hdr() { return reinterpret_cast<nlmsghdr*>(data); }
    genlmsghdr* genl() { return reinterpret_cast<genlmsghdr*>(data + NLMSG_HDRLEN); }

    void init(uint16_t type, uint16_t flags, uint32_t seq, uint8_t cmd, uint8_t version) {
        std::memset(data, 0, sizeof(data));
        auto* nlh = hdr();
        nlh->nlmsg_type = type;
        nlh->nlmsg_flags = flags;
        nlh->nlmsg_seq = seq;
        nlh->nlmsg_pid = static_cast<uint32_t>(getpid());

        auto* gh = genl();
        gh->cmd = cmd;
        gh->version = version;
        gh->reserved = 0;

        len = NLMSG_HDRLEN + GENL_HDRLEN;
        nlh->nlmsg_len = static_cast<uint32_t>(len);
    }

    bool putAttr(uint16_t attrType, const void* payload, size_t payloadLen) {
        const size_t total = NLA_ALIGN(NLA_HDRLEN + payloadLen);
        if (len + total > sizeof(data)) {
            return false;
        }
        auto* nla = reinterpret_cast<nlattr*>(data + len);
        nla->nla_type = attrType;
        nla->nla_len = static_cast<uint16_t>(NLA_HDRLEN + payloadLen);
        if (payloadLen > 0 && payload != nullptr) {
            std::memcpy(data + len + NLA_HDRLEN, payload, payloadLen);
        }
        len += total;
        hdr()->nlmsg_len = static_cast<uint32_t>(len);
        return true;
    }
};

bool parseUnicastMAC(const std::string& text, std::array<uint8_t, 6>& outBytes) {
    unsigned int b[6] = {0};
    if (text.size() != 17 ||
        std::sscanf(text.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        if (b[i] > 0xFF) return false;
        outBytes[static_cast<size_t>(i)] = static_cast<uint8_t>(b[i]);
    }
    return (outBytes[0] & 0x01u) == 0;
}

bool sendAndReceiveNetlink(int sockFd, const NetlinkBuffer& req, uint8_t* respBuf, size_t respCap, ssize_t& outLen) {
    struct sockaddr_nl kernelAddr {};
    kernelAddr.nl_family = AF_NETLINK;
    kernelAddr.nl_pid = 0;
    kernelAddr.nl_groups = 0;

    if (sendto(sockFd, req.data, req.len, 0,
               reinterpret_cast<const struct sockaddr*>(&kernelAddr), sizeof(kernelAddr)) < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "netlink sendto failed: %s", std::strerror(errno));
        return false;
    }

    outLen = recv(sockFd, respBuf, respCap, 0);
    if (outLen < static_cast<ssize_t>(NLMSG_HDRLEN)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "netlink recv failed: %s", std::strerror(errno));
        return false;
    }
    return true;
}

int resolveGenlFamilyId(int sockFd, const char* familyName) {
    NetlinkBuffer req {};
    req.init(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, 1, CTRL_CMD_GETFAMILY, 1);
    if (!req.putAttr(CTRL_ATTR_FAMILY_NAME, familyName, std::strlen(familyName) + 1)) {
        return -1;
    }

    alignas(4) uint8_t resp[4096] = {0};
    ssize_t respLen = 0;
    if (!sendAndReceiveNetlink(sockFd, req, resp, sizeof(resp), respLen)) {
        return -1;
    }

    const auto* nlh = reinterpret_cast<const nlmsghdr*>(resp);
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "CTRL_CMD_GETFAMILY error=%d", err->error);
        return -1;
    }

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;
    while (offset + NLA_HDRLEN <= static_cast<size_t>(respLen) && offset + NLA_HDRLEN <= nlh->nlmsg_len) {
        const auto* attr = reinterpret_cast<const nlattr*>(resp + offset);
        if (attr->nla_len < NLA_HDRLEN) {
            break;
        }
        if ((attr->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && attr->nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
            uint16_t familyId = 0;
            std::memcpy(&familyId, resp + offset + NLA_HDRLEN, sizeof(uint16_t));
            return static_cast<int>(familyId);
        }
        offset += NLA_ALIGN(attr->nla_len);
    }
    return -1;
}

void deleteDefaultHwsimRadios(int sockFd, uint16_t familyId) {
    // Clean up any default radios (02:00:00:00:00:00 / 02:00:00:00:01:00) auto-created
    // when mac80211_hwsim.ko loaded without radios=0 in /proc/cmdline, so ONLY our single
    // OEM-OUI wlan0 radio exists (zero stray wlan1/wlan2 interfaces).
    for (uint32_t radioId = 0; radioId < 4; ++radioId) {
        NetlinkBuffer req {};
        req.init(familyId, NLM_F_REQUEST | NLM_F_ACK, 100U + radioId, kHwsimCmdDelRadio, kHwsimVersion);
        if (!req.putAttr(kHwsimAttrRadioId, &radioId, sizeof(radioId))) {
            continue;
        }
        alignas(4) uint8_t resp[4096] = {0};
        ssize_t respLen = 0;
        (void)sendAndReceiveNetlink(sockFd, req, resp, sizeof(resp), respLen);
    }
}

bool createSingleHwsimRadio(int sockFd, uint16_t familyId, uint32_t seq, const std::array<uint8_t, 6>& permMac) {
    NetlinkBuffer req {};
    req.init(familyId, NLM_F_REQUEST | NLM_F_ACK, seq, kHwsimCmdNewRadio, kHwsimVersion);

    const uint32_t channels = 2;
    if (!req.putAttr(kHwsimAttrPermAddr, permMac.data(), permMac.size()) ||
        !req.putAttr(kHwsimAttrSupportP2PDevice, nullptr, 0) ||
        !req.putAttr(kHwsimAttrChannels, &channels, sizeof(channels))) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed encoding HWSIM_CMD_NEW_RADIO netlink attrs");
        return false;
    }

    alignas(4) uint8_t resp[4096] = {0};
    ssize_t respLen = 0;
    if (!sendAndReceiveNetlink(sockFd, req, resp, sizeof(resp), respLen)) {
        return false;
    }

    const auto* nlh = reinterpret_cast<const nlmsghdr*>(resp);
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        if (err->error < 0) {
            __android_log_print(
                ANDROID_LOG_ERROR,
                kLogTag,
                "HWSIM_CMD_NEW_RADIO rejected by kernel: %d (%s)",
                err->error,
                std::strerror(-err->error)
            );
            return false;
        }
    }

    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "Usage: mac80211_create_radios n_radios mac_prefix\n");
        return 1;
    }

    int nRadios = 0;
    int macPrefix = 0;
    if (std::sscanf(argv[1], "%d", &nRadios) != 1 || nRadios <= 0 || nRadios > 100 ||
        std::sscanf(argv[2], "%d", &macPrefix) != 1 || macPrefix < 0 || macPrefix > 65535) {
        std::fprintf(stderr, "Invalid arguments for mac80211_create_radios\n");
        return 1;
    }

    maddroid::FlatJSONObject netConfig;
    std::string configError;
    if (!maddroid::parseFlatJSONFile(kNetworkConfigPath, netConfig, configError)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "FATAL: Cannot read %s: %s", kNetworkConfigPath, configError.c_str());
        return 2;
    }

    std::string wifiMacText;
    if (!netConfig.requireString("wifiMacAddress", wifiMacText, configError)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "FATAL: Missing wifiMacAddress in %s: %s", kNetworkConfigPath, configError.c_str());
        return 2;
    }

    std::array<uint8_t, 6> baseMac {};
    if (!parseUnicastMAC(wifiMacText, baseMac)) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "FATAL: Invalid unicast wifiMacAddress '%s'", wifiMacText.c_str());
        return 2;
    }

    std::array<uint8_t, 6> apMac = baseMac;
    std::string apBssidText;
    std::string ignoredApErr;
    if (netConfig.requireString("wifiApBssid", apBssidText, ignoredApErr)) {
        std::array<uint8_t, 6> parsedAp {};
        if (parseUnicastMAC(apBssidText, parsedAp)) {
            apMac = parsedAp;
        }
    }

    const int sockFd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (sockFd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "socket(NETLINK_GENERIC) failed: %s", std::strerror(errno));
        return 3;
    }

    struct sockaddr_nl localAddr {};
    localAddr.nl_family = AF_NETLINK;
    localAddr.nl_pid = static_cast<uint32_t>(getpid());
    if (bind(sockFd, reinterpret_cast<const struct sockaddr*>(&localAddr), sizeof(localAddr)) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "bind(NETLINK_GENERIC) failed: %s", std::strerror(errno));
        close(sockFd);
        return 3;
    }

    const int familyId = resolveGenlFamilyId(sockFd, kHwsimFamilyName);
    if (familyId < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Failed resolving Generic Netlink family %s", kHwsimFamilyName);
        close(sockFd);
        return 4;
    }

    deleteDefaultHwsimRadios(sockFd, static_cast<uint16_t>(familyId));

    bool allSucceeded = true;
    for (int i = 0; i < nRadios; ++i) {
        std::array<uint8_t, 6> radioMac = baseMac;
        if (i == 1) {
            radioMac = apMac;
        } else if (i > 1) {
            radioMac[5] = static_cast<uint8_t>((baseMac[5] + static_cast<uint8_t>(i)) & 0xFFu);
        }
        if (!createSingleHwsimRadio(sockFd, static_cast<uint16_t>(familyId), static_cast<uint32_t>(10 + i), radioMac)) {
            allSucceeded = false;
            break;
        }
    }

    close(sockFd);
    return allSucceeded ? 0 : 5;
}
