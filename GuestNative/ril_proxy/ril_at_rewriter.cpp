#include "ril_at_rewriter.hpp"
#include "../common/json_kv.hpp"

#include <android/log.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace maddroid::ril {
namespace {

constexpr const char* kLogTag = "RilService";
constexpr const char* kVendorTelephonyConfigCandidates[] = {
    "/vendor/etc/gs_ril_nv.bin",
    "/vendor/etc/qti_ril_nv.bin",
    "/vendor/etc/exy_ril_nv.bin",
    "/vendor/etc/mtk_ril_nv.bin",
    "/vendor/etc/arm_ril_nv.bin"
};

struct ModemFdState {
    bool isModemChannel = false;
    bool expectIMEI = false;
    bool expectBaseband = false;
    bool expectModel = false;
    bool expectManufacturer = false;
    bool expectMsisdnRecord = false;
    std::string rawIn;
    std::string pendingOut;
};

std::once_flag gConfigOnce;
TelephonySpoofConfig gConfig;

std::mutex gFdMutex;
std::unordered_map<int, ModemFdState> gFdStates;

bool loadConfigFromPath(const char* path, TelephonySpoofConfig& out, std::string& error) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        error = std::string("Cannot open ") + path;
        return false;
    }
    const std::streamsize sz = in.tellg();
    if (sz <= 0 || sz > 65536) {
        error = std::string("Invalid RIL NV size at ") + path;
        return false;
    }
    in.seekg(0, std::ios::beg);
    std::string raw(static_cast<size_t>(sz), '\0');
    if (!in.read(raw.data(), sz)) {
        error = std::string("Failed reading ") + path;
        return false;
    }
    uint32_t state = 0x7B3E91C5u;
    for (size_t i = 0; i < raw.size(); ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        raw[i] = static_cast<char>(static_cast<uint8_t>(raw[i]) ^ static_cast<uint8_t>((state >> 16) & 0xFFu));
    }

    maddroid::FlatJSONObject obj;
    if (!maddroid::parseFlatJSONString(raw, obj, error)) {
        return false;
    }
    TelephonySpoofConfig parsed;
    if (!obj.requireString("imei", parsed.imei, error) ||
        !obj.requireString("imsi", parsed.imsi, error) ||
        !obj.requireString("iccid", parsed.iccid, error) ||
        !obj.requireString("mcc", parsed.mcc, error) ||
        !obj.requireString("mnc", parsed.mnc, error) ||
        !obj.requireString("operatorNumeric", parsed.operatorNumeric, error) ||
        !obj.requireString("operatorName", parsed.operatorName, error) ||
        !obj.requireString("operatorShortName", parsed.operatorShortName, error) ||
        !obj.requireString("basebandVersion", parsed.basebandVersion, error) ||
        !obj.requireString("manufacturer", parsed.manufacturer, error) ||
        !obj.requireString("model", parsed.model, error) ||
        !obj.requireString("spnHex", parsed.spnHex, error)) {
        return false;
    }
    std::string optErr;
    if (!obj.requireString("cellInterfaceName", parsed.cellInterfaceName, optErr)) {
        parsed.cellInterfaceName = "rmnet_data0";
    }
    if (!obj.requireString("cellIpAddress", parsed.cellIpAddress, optErr)) {
        parsed.cellIpAddress = "100.64.65.20/24";
    }
    if (!obj.requireString("cellGateway", parsed.cellGateway, optErr)) {
        parsed.cellGateway = "100.64.65.1";
    }
    if (!obj.requireString("cellDns", parsed.cellDns, optErr)) {
        parsed.cellDns = "1.1.1.1 8.8.8.8";
    }
    parsed.loaded = true;
    out = std::move(parsed);
    return true;
}

bool replaceAll(std::string& target, const std::string& from, const std::string& to) {
    if (from.empty() || from == to) {
        return false;
    }
    bool changed = false;
    size_t pos = 0;
    while ((pos = target.find(from, pos)) != std::string::npos) {
        target.replace(pos, from.size(), to);
        pos += to.size();
        changed = true;
    }
    return changed;
}

bool replaceAllCaseInsensitive(std::string& target, const std::string& fromLower, const std::string& to) {
    if (fromLower.empty()) {
        return false;
    }
    std::string lower = target;
    for (char& c : lower) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    bool changed = false;
    size_t pos = 0;
    while ((pos = lower.find(fromLower, pos)) != std::string::npos) {
        target.replace(pos, fromLower.size(), to);
        lower.replace(pos, fromLower.size(), to);
        pos += to.size();
        changed = true;
    }
    return changed;
}

bool isPure15Digits(const std::string& trimmed) {
    if (trimmed.size() != 15) {
        return false;
    }
    for (char c : trimmed) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    return true;
}

bool looksLikeATCommand(const char* data, size_t len) {
    if (len < 2 || data == nullptr) {
        return false;
    }
    if (data[0] == 'A' && data[1] == 'T') {
        if (len == 2) return true;
        char c2 = data[2];
        return c2 == '+' || c2 == 'E' || c2 == '&' || c2 == 'S' || c2 == 'Q' ||
               c2 == 'V' || c2 == 'Z' || c2 == 'D' || c2 == 'H' || c2 == 'I' ||
               c2 == '\r' || c2 == '\n';
    }
    return false;
}

std::string rewriteATLine(const std::string& rawLine, ModemFdState& state, const TelephonySpoofConfig& cfg) {
    if (!cfg.loaded) {
        return rawLine;
    }

    size_t contentEnd = rawLine.size();
    while (contentEnd > 0 && (rawLine[contentEnd - 1] == '\r' || rawLine[contentEnd - 1] == '\n')) {
        --contentEnd;
    }
    std::string body = rawLine.substr(0, contentEnd);
    const std::string ending = rawLine.substr(contentEnd);

    if (body.empty()) {
        return rawLine;
    }

    if (body == "OK" || body == "ERROR" || body.rfind("+CME ERROR", 0) == 0) {
        state.expectIMEI = false;
        state.expectBaseband = false;
        state.expectModel = false;
        state.expectManufacturer = false;
        state.expectMsisdnRecord = false;
        return rawLine;
    }

    bool modified = false;

    // 1. IMEI replacement (default Cuttlefish/Goldfish IMEI + any 15-digit AT+CGSN response)
    if (replaceAll(body, "867400022047199", cfg.imei)) {
        modified = true;
        state.expectIMEI = false;
    } else if (state.expectIMEI && isPure15Digits(body)) {
        body = cfg.imei;
        modified = true;
        state.expectIMEI = false;
    } else if (state.expectIMEI && (body.rfind("+CGSN:", 0) == 0 || body.rfind("+GSN:", 0) == 0)) {
        size_t colon = body.find(':');
        if (colon != std::string::npos) {
            body = body.substr(0, colon + 1) + " " + cfg.imei;
            modified = true;
            state.expectIMEI = false;
        }
    }

    // 2. Baseband / Model / Manufacturer AT queries
    if (state.expectBaseband) {
        if (body.find("Android") != std::string::npos ||
            body.find("1.0.0.0") != std::string::npos ||
            body.find("Goldfish") != std::string::npos ||
            body.find("Cuttlefish") != std::string::npos) {
            body = cfg.basebandVersion;
            modified = true;
        }
        state.expectBaseband = false;
    } else if (state.expectModel) {
        if (body.find("Android") != std::string::npos ||
            body.find("Goldfish") != std::string::npos ||
            body.find("Cuttlefish") != std::string::npos) {
            body = cfg.model;
            modified = true;
        }
        state.expectModel = false;
    } else if (state.expectManufacturer) {
        if (body.find("Android") != std::string::npos ||
            body.find("Google") != std::string::npos) {
            body = cfg.manufacturer;
            modified = true;
        }
        state.expectManufacturer = false;
    }

    // 3. Operator long/short name & PLMN numeric (+COPS, +EONS, +CSPN)
    if (replaceAll(body, "\"Android Virtual Operator\"", "\"" + cfg.operatorName + "\"")) {
        modified = true;
    }
    if (replaceAll(body, "Android Virtual Operator", cfg.operatorName)) {
        modified = true;
    }

    if (body.rfind("+COPS:", 0) == 0 || body.rfind("+EONS:", 0) == 0) {
        if (replaceAll(body, "\"Android Virtual\"", "\"" + cfg.operatorShortName + "\"")) {
            modified = true;
        }
        if (replaceAll(body, "\"Android\"", "\"" + cfg.operatorShortName + "\"")) {
            modified = true;
        }
        if (replaceAll(body, ",Android Virtual", "," + cfg.operatorShortName)) {
            modified = true;
        }
        if (replaceAll(body, ",Android", "," + cfg.operatorShortName)) {
            modified = true;
        }
        if (replaceAll(body, "\"311740\"", "\"" + cfg.operatorNumeric + "\"")) {
            modified = true;
        }
        if (replaceAll(body, "\"310260\"", "\"" + cfg.operatorNumeric + "\"")) {
            modified = true;
        }
        if (replaceAll(body, ",311740", "," + cfg.operatorNumeric)) {
            modified = true;
        }
        if (replaceAll(body, ",310260", "," + cfg.operatorNumeric)) {
            modified = true;
        }
    }

    // 4. Cell identity & registration MCC/MNC (+CGED, +CEREG, +CGREG, +CREG, +CCELL, etc.)
    if (body.find("311,740") != std::string::npos ||
        body.find("310,260") != std::string::npos ||
        body.find("311740") != std::string::npos ||
        body.find("310260") != std::string::npos) {
        if (replaceAll(body, "311,740", cfg.mcc + "," + cfg.mnc)) {
            modified = true;
        }
        if (replaceAll(body, "310,260", cfg.mcc + "," + cfg.mnc)) {
            modified = true;
        }
        if (replaceAll(body, "311740", cfg.operatorNumeric)) {
            modified = true;
        }
        if (replaceAll(body, "310260", cfg.operatorNumeric)) {
            modified = true;
        }
    }

    // 5. Default emulator IMSI / ICCID / SIM EF_SPN hex
    if (replaceAll(body, "310260000000000", cfg.imsi)) {
        modified = true;
    }
    if (replaceAll(body, "89860318640220133897", cfg.iccid)) {
        modified = true;
    }
    if (replaceAllCaseInsensitive(body, "416e64726f6964ffffffffffffffffffffffffff", cfg.spnHex)) {
        modified = true;
    }

    // 5a. Fix 3GPP TS 31.102 EF_MSISDN (28480 / 0x6F40) Alpha Identifier zero-padding:
    //     Emulator SIM fills unused 14-byte Alpha ID with 0x00, which GSM 7-bit decodes as
    //     "@@@@@@@@@@@@@@" via getLine1AlphaTag(). Real SIM cards pad unused bytes with 0xFF.
    if (state.expectMsisdnRecord &&
        body.rfind("+CRSM: 144,0,0000000000000000000000000000", 0) == 0) {
        body.replace(13, 28, "FFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        modified = true;
        state.expectMsisdnRecord = false;
    }

    // 5b. Strip emulator-only 4th TZ override field from %CTZV NITZ lines:
    //     e.g. "%CTZV: 26/12/06:17:36:17+28:0:Asia!Ho_Chi_Minh" -> "%CTZV: 26/12/06:17:36:17+28:0"
    //     so Android's NitzStateMachineImpl follows the standard 3GPP NITZ path without logging
    //     "Emulator time zone override".
    if (body.rfind("%CTZV:", 0) == 0) {
        size_t colonCount = 0;
        size_t fifthColon = std::string::npos;
        for (size_t i = 6; i < body.size(); ++i) {
            if (body[i] == ':') {
                ++colonCount;
                if (colonCount == 5) {
                    fifthColon = i;
                    break;
                }
            }
        }
        if (fifthColon != std::string::npos && fifthColon + 1 < body.size()) {
            const std::string tail = body.substr(fifthColon + 1);
            if (tail.find('!') != std::string::npos ||
                std::isalpha(static_cast<unsigned char>(tail[0])) != 0) {
                body.erase(fifthColon);
                modified = true;
            }
        }
    }

    // 6. Upgrade extended Goldfish/Cuttlefish 22-field +CSQ signal strength from WCDMA-only
    //    to realistic live LTE (4G) metrics so SignalStrength primary is CellSignalStrengthLte
    //    matching ServiceState=14(LTE) and eliminating invalid ASU=2147483647 errors.
    if (body.rfind("+CSQ:", 0) == 0) {
        std::string payload = body.substr(5);
        size_t start = 0;
        while (start < payload.size() && payload[start] == ' ') {
            ++start;
        }
        std::vector<std::string> fields;
        std::istringstream iss(payload.substr(start));
        std::string token;
        while (std::getline(iss, token, ',')) {
            fields.push_back(token);
        }
        if (fields.size() >= 16 && fields[8] == "2147483647") {
            // Stateful AR(1) RF multipath fading model (eliminates rigid modulo sawtooth cycles)
            static int sRsrp = 89;   // -89 dBm (range 83..96)
            static int sRsrq = 8;    // -8 dB   (range 6..12)
            static int sRssnr = 154; // 15.4 dB (range 105..198)
            static int sCqi = 12;    // CQI     (range 10..15)
            static int sTa = 2;      // TA      (range 1..4)

            const uint32_t rnd = arc4random();
            const int rsrpStep = static_cast<int>(rnd % 5u) - 2; // -2..+2 dB
            sRsrp = std::clamp(sRsrp + rsrpStep, 83, 96);

            const int rsrqStep = static_cast<int>((rnd >> 4) % 3u) - 1;
            if (((rnd >> 7) & 1u) != 0u) {
                sRsrq = std::clamp(sRsrq + rsrqStep, 6, 12);
            }

            const int snrStep = static_cast<int>((rnd >> 8) % 15u) - 7;
            sRssnr = std::clamp(sRssnr + snrStep - rsrpStep * 2, 105, 198);

            const int cqiStep = static_cast<int>((rnd >> 14) % 3u) - 1;
            if (((rnd >> 16) & 3u) == 0u) {
                sCqi = std::clamp(sCqi + cqiStep, 10, 15);
            }
            if (((rnd >> 20) & 7u) == 0u) {
                sTa = 1 + static_cast<int>((rnd >> 23) % 3u);
            }

            const int lteAsu = std::clamp(31 - ((sRsrp - 75) / 2), 16, 29);
            fields[7] = std::to_string(lteAsu);
            fields[8] = std::to_string(sRsrp);
            fields[9] = std::to_string(sRsrq);
            fields[10] = std::to_string(sRssnr);
            fields[11] = std::to_string(sCqi);
            fields[12] = std::to_string(sTa);
            fields[14] = "2147483647";
            fields[15] = "2147483647";

            std::ostringstream rebuilt;
            rebuilt << "+CSQ: ";
            for (size_t i = 0; i < fields.size(); ++i) {
                if (i > 0) rebuilt << ',';
                rebuilt << fields[i];
            }
            body = rebuilt.str();
            modified = true;
        }
    }

    (void)modified;
    return body + ending;
}

}  // namespace

const TelephonySpoofConfig& getTelephonyConfig() {
    std::call_once(gConfigOnce, []() {
        std::string errVendor;
        for (const char* path : kVendorTelephonyConfigCandidates) {
            if (access(path, R_OK) == 0 && loadConfigFromPath(path, gConfig, errVendor)) {
                return;
            }
        }
        __android_log_print(
            ANDROID_LOG_ERROR,
            kLogTag,
            "Failed loading vendor RIL NV config: %s",
            errVendor.c_str()
        );
    });
    return gConfig;
}

ssize_t interceptedWrite(int fd, const void* buf, size_t count) {
    if (fd > 2 && buf != nullptr && count >= 2 && count <= 4096) {
        const char* chars = reinterpret_cast<const char*>(buf);
        if (looksLikeATCommand(chars, count)) {
            const std::string cmd(chars, count);
            std::lock_guard<std::mutex> lock(gFdMutex);
            auto& state = gFdStates[fd];
            if (!state.isModemChannel) {
                state.isModemChannel = true;
            }
            if (cmd.find("AT+CGSN") != std::string::npos || cmd.find("AT+GSN") != std::string::npos) {
                state.expectIMEI = true;
            }
            if (cmd.find("AT+CGMR") != std::string::npos) {
                state.expectBaseband = true;
            }
            if (cmd.find("AT+CGMM") != std::string::npos) {
                state.expectModel = true;
            }
            if (cmd.find("AT+CGMI") != std::string::npos) {
                state.expectManufacturer = true;
            }
            if (cmd.find("AT+CRSM=178,28480,") != std::string::npos) {
                state.expectMsisdnRecord = true;
            }
        }
    }
    return ::write(fd, buf, count);
}

ssize_t interceptedWriteChk(int fd, const void* buf, size_t count, size_t bufSize) {
    (void)bufSize;
    return interceptedWrite(fd, buf, count);
}

ssize_t interceptedRead(int fd, void* buf, size_t count) {
    bool isModem = false;
    {
        std::lock_guard<std::mutex> lock(gFdMutex);
        auto it = gFdStates.find(fd);
        if (it != gFdStates.end() && it->second.isModemChannel) {
            isModem = true;
            if (!it->second.pendingOut.empty() && buf != nullptr && count > 0) {
                const size_t n = std::min(count, it->second.pendingOut.size());
                std::memcpy(buf, it->second.pendingOut.data(), n);
                it->second.pendingOut.erase(0, n);
                return static_cast<ssize_t>(n);
            }
        }
    }

    if (!isModem || buf == nullptr || count == 0) {
        const ssize_t got = ::read(fd, buf, count);
        if (got > 12 && fd > 2 && buf != nullptr) {
            std::string chunk(reinterpret_cast<const char*>(buf), static_cast<size_t>(got));
            const size_t ctzvPos = chunk.find("%CTZV:");
            if (ctzvPos != std::string::npos) {
                {
                    std::lock_guard<std::mutex> lock(gFdMutex);
                    gFdStates[fd].isModemChannel = true;
                }
                const size_t lineEnd = chunk.find_first_of("\r\n", ctzvPos);
                const size_t scanEnd = (lineEnd == std::string::npos) ? chunk.size() : lineEnd;
                size_t colonCount = 0;
                size_t fifthColon = std::string::npos;
                for (size_t i = ctzvPos + 6; i < scanEnd; ++i) {
                    if (chunk[i] == ':') {
                        ++colonCount;
                        if (colonCount == 5) {
                            fifthColon = i;
                            break;
                        }
                    }
                }
                if (fifthColon != std::string::npos && fifthColon + 1 < scanEnd) {
                    const std::string tail = chunk.substr(fifthColon + 1, scanEnd - (fifthColon + 1));
                    if (tail.find('!') != std::string::npos ||
                        std::isalpha(static_cast<unsigned char>(tail[0])) != 0) {
                        chunk.erase(fifthColon, scanEnd - fifthColon);
                        std::memcpy(buf, chunk.data(), chunk.size());
                        return static_cast<ssize_t>(chunk.size());
                    }
                }
            }
        }
        return got;
    }

    const auto& cfg = getTelephonyConfig();

    char tmp[4096];
    const ssize_t got = ::read(fd, tmp, sizeof(tmp));
    if (got <= 0) {
        return got;
    }

    std::lock_guard<std::mutex> lock(gFdMutex);
    auto& state = gFdStates[fd];
    state.rawIn.append(tmp, static_cast<size_t>(got));

    auto drainCompleteLines = [&](ModemFdState& st) {
        while (true) {
            const size_t eol = st.rawIn.find_first_of("\r\n");
            if (eol == std::string::npos) {
                break;
            }
            size_t lineEnd = eol + 1;
            if (st.rawIn[eol] == '\r' && lineEnd < st.rawIn.size() && st.rawIn[lineEnd] == '\n') {
                ++lineEnd;
            }
            std::string line = st.rawIn.substr(0, lineEnd);
            st.rawIn.erase(0, lineEnd);
            st.pendingOut.append(rewriteATLine(line, st, cfg));
        }
    };

    drainCompleteLines(state);

    // Handle rare partial AT line split across virtio-console reads without blocking forever.
    if (state.pendingOut.empty() && !state.rawIn.empty()) {
        if (state.rawIn.find('>') == std::string::npos && state.rawIn.size() <= 512) {
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 5) > 0 && (pfd.revents & POLLIN) != 0) {
                const ssize_t more = ::read(fd, tmp, sizeof(tmp));
                if (more > 0) {
                    state.rawIn.append(tmp, static_cast<size_t>(more));
                    drainCompleteLines(state);
                }
            }
        }
        if (state.pendingOut.empty() && !state.rawIn.empty()) {
            state.pendingOut.append(rewriteATLine(state.rawIn, state, cfg));
            state.rawIn.clear();
        }
    }

    const size_t toCopy = std::min(count, state.pendingOut.size());
    std::memcpy(buf, state.pendingOut.data(), toCopy);
    state.pendingOut.erase(0, toCopy);
    return static_cast<ssize_t>(toCopy);
}

ssize_t interceptedReadChk(int fd, void* buf, size_t nbytes, size_t buflen) {
    (void)buflen;
    return interceptedRead(fd, buf, nbytes);
}

int interceptedClose(int fd) {
    {
        std::lock_guard<std::mutex> lock(gFdMutex);
        gFdStates.erase(fd);
    }
    return ::close(fd);
}

}  // namespace maddroid::ril
