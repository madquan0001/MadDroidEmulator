#include "elf_got_patcher.hpp"
#include "ril_at_rewriter.hpp"

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/system_properties.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kLogTag = "RilService";
constexpr const char* kRealVendorRILLibCandidates[] = {
    "/vendor/lib64/hw/libgs-ril-hw_impl_.so",
    "/vendor/lib64/hw/libqti-ril-hw_impl_.so",
    "/vendor/lib64/hw/libexy-ril-hw_impl_.so",
    "/vendor/lib64/hw/libmtk-ril-hw_impl_.so",
    "/vendor/lib64/hw/libarm-ril-hw_impl_.so"
};

// Stable AOSP RIL_REQUEST_* constants (hardware/ril/include/telephony/ril.h)
constexpr int kRilRequestGetIMSI = 11;
constexpr int kRilRequestSignalStrength = 19;
constexpr int kRilRequestVoiceRegistrationState = 20;
constexpr int kRilRequestDataRegistrationState = 21;
constexpr int kRilRequestOperator = 22;
constexpr int kRilRequestSetupDataCall = 27;
constexpr int kRilRequestGetIMEI = 38;
constexpr int kRilRequestBasebandVersion = 51;
constexpr int kRilRequestDataCallList = 57;
constexpr int kRilRequestDeviceIdentity = 98;
constexpr int kRilRequestGetCellInfoList = 109;
constexpr int kRilUnsolSignalStrength = 1009;
constexpr int kRilUnsolDataCallListChanged = 1010;

// Exact AOSP RIL_Data_Call_Response_v11 binary layout verified against /vendor/lib64/libril-modem-lib.so
// convertRilDataCallToHal & convertRilDataCallListToHal_1_6 (stride 0x48 = 72 bytes).
struct RIL_Data_Call_Response_v11 {
    int32_t status;              // +0x00
    int32_t suggestedRetryTime;  // +0x04
    int32_t cid;                 // +0x08
    int32_t active;              // +0x0c
    char* type;                  // +0x10
    char* ifname;                // +0x18
    char* addresses;             // +0x20
    char* dnses;                 // +0x28
    char* gateways;              // +0x30
    char* pcscf;                 // +0x38
    int32_t mtu;                 // +0x40
    int32_t pad0;                // +0x44
};
static_assert(sizeof(RIL_Data_Call_Response_v11) == 72, "RIL_Data_Call_Response_v11 must be 72 bytes (0x48)");

// Exact AOSP RIL_CellInfo_v16 binary layout verified against /vendor/lib64/libril-modem-lib.so
// convertRilCellInfoListToHal_1_6 (stride 0x88 = 136 bytes; LTE fields at +0x10..+0x3f).
struct RIL_CellIdentityLte_v16 {
    int32_t mcc;
    int32_t mnc;   // Top 4 bits encode digit count (2 -> "%02d", 3 -> "%03d") per libril-modem-lib.so
    int32_t ci;
    int32_t pci;
    int32_t tac;
    int32_t earfcn;
};

struct RIL_LTE_SignalStrength_v8 {
    int32_t signalStrength;
    int32_t rsrp;
    int32_t rsrq;
    int32_t rssnr;
    int32_t cqi;
    int32_t timingAdvance;
};

struct RIL_CellInfoLte_v16 {
    RIL_CellIdentityLte_v16 cellIdentityLte;
    RIL_LTE_SignalStrength_v8 signalStrengthLte;
};

struct alignas(8) RIL_CellInfo_v16 {
    int32_t cellInfoType;      // +0x00: 3 = RIL_CELL_INFO_TYPE_LTE
    int32_t registered;        // +0x04: 1 = registered
    int32_t connectionStatus;  // +0x08: 1 = PRIMARY_SERVING
    int32_t pad0;              // +0x0c
    RIL_CellInfoLte_v16 lte;   // +0x10..+0x3f
    uint8_t unionPad[72];      // +0x40..+0x87
};
static_assert(sizeof(RIL_CellInfo_v16) == 136, "RIL_CellInfo_v16 must be exactly 136 bytes (0x88)");

// Exact 88-byte (0x58) RIL_SignalStrength_v10 layout verified against libril-modem-lib.so
// currentSignalStrengthInd (cmp x5, #0x58) and convertRilSignalStrengthToHal_1_6.
struct RIL_SignalStrength_v10 {
    int32_t gwSignalStrength;    // +0x00 (99 = unavailable)
    int32_t gwBitErrorRate;      // +0x04 (99 = unavailable)
    int32_t cdmaDbm;             // +0x08 (-1 = unavailable)
    int32_t cdmaEcio;            // +0x0c (-1 = unavailable)
    int32_t evdoDbm;             // +0x10 (-1 = unavailable)
    int32_t evdoEcio;            // +0x14 (-1 = unavailable)
    int32_t evdoSnr;             // +0x18 (-1 = unavailable)
    int32_t lteSignalStrength;   // +0x1c (0..31; 24 = good)
    int32_t lteRsrp;             // +0x20 (positive dBm magnitude 44..140; 87 -> -87 dBm)
    int32_t lteRsrq;             // +0x24 (positive dB magnitude 3..20; 8 -> -8 dB)
    int32_t lteRssnr;            // +0x28 (-200..300 tenths dB; 152 -> 15.2 dB)
    int32_t lteCqi;              // +0x2c (0..15; 12 = strong)
    int32_t lteTimingAdvance;    // +0x30 (0..1282; 1)
    int32_t tdscdmaRscp;         // +0x34 (INT32_MAX = unavailable)
    int32_t wcdmaSignalStrength; // +0x38 (99 = unavailable)
    int32_t wcdmaBitErrorRate;   // +0x3c (99 = unavailable)
    int32_t wcdmaRscp;           // +0x40 (255 = unavailable)
    int32_t wcdmaEcno;           // +0x44 (255 = unavailable)
    int32_t nrSsRsrp;            // +0x48 (INT32_MAX = unavailable)
    int32_t nrSsRsrq;            // +0x4c (INT32_MAX = unavailable)
    int32_t nrSsSinr;            // +0x50 (INT32_MAX = unavailable)
    int32_t nrCsiRsrp;           // +0x54 (INT32_MAX = unavailable)
};
static_assert(sizeof(RIL_SignalStrength_v10) == 88, "RIL_SignalStrength_v10 must be exactly 88 bytes (0x58)");

RIL_SignalStrength_v10 buildServingLteSignalStrength() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const int32_t wave = static_cast<int32_t>((ts.tv_sec / 9) % 5) - 2;
    RIL_SignalStrength_v10 sig {};
    sig.gwSignalStrength = 99;
    sig.gwBitErrorRate = 99;
    sig.cdmaDbm = -1;
    sig.cdmaEcio = -1;
    sig.evdoDbm = -1;
    sig.evdoEcio = -1;
    sig.evdoSnr = -1;
    sig.lteSignalStrength = 24 + wave;
    sig.lteRsrp = 87 - wave;       // -85..-89 dBm (4 bars)
    sig.lteRsrq = 8 + (wave / 2);  // -7..-9 dB
    sig.lteRssnr = 152 + wave * 4; // 14.4..16.0 dB
    sig.lteCqi = 12;
    sig.lteTimingAdvance = 1;
    sig.tdscdmaRscp = INT32_MAX;
    sig.wcdmaSignalStrength = 99;
    sig.wcdmaBitErrorRate = 99;
    sig.wcdmaRscp = 255;
    sig.wcdmaEcno = 255;
    sig.nrSsRsrp = INT32_MAX;
    sig.nrSsRsrq = INT32_MAX;
    sig.nrSsSinr = INT32_MAX;
    sig.nrCsiRsrp = INT32_MAX;
    return sig;
}

int32_t encodeRilMncInt(const std::string& mncStr) {
    const uint32_t digitCount = (mncStr.size() == 3) ? 3u : 2u;
    const uint32_t numeric = static_cast<uint32_t>(std::atoi(mncStr.c_str())) & 0x0FFFFFFFu;
    return static_cast<int32_t>((digitCount << 28) | numeric);
}

using RIL_Token = void*;
using RIL_TimedCallback = void (*)(void* param);

struct RIL_Env {
    void (*OnRequestComplete)(RIL_Token t, int e, void* response, size_t responselen);
    void (*OnUnsolicitedResponse)(int unsolResponse, const void* data, size_t datalen);
    void (*RequestTimedCallback)(RIL_TimedCallback callback, void* param, const struct timeval* relativeTime);
    void (*OnRequestAck)(RIL_Token t);
};

struct RIL_RadioFunctions {
    int version;
    void (*onRequest)(int request, void* data, size_t datalen, RIL_Token t);
    int (*onStateRequest)(void);
    int (*supports)(int requestCode);
    void (*onCancel)(RIL_Token t);
    const char* (*getVersion)(void);
};

using PFN_RIL_Init = const RIL_RadioFunctions* (*)(const RIL_Env* env, int argc, char** argv);

RIL_Env gRealEnv {};
RIL_Env gWrappedEnv {};
const RIL_RadioFunctions* gRealFuncs = nullptr;
RIL_RadioFunctions gWrappedFuncs {};

std::mutex gTokenMutex;
std::unordered_map<RIL_Token, int> gTokenToRequest;
std::atomic<bool> gCellInfoBeaconStarted{false};

RIL_CellInfo_v16 buildServingLteCellInfo() {
    const auto& cfg = maddroid::ril::getTelephonyConfig();
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const int32_t wave = static_cast<int32_t>((ts.tv_sec / 7) % 5) - 2;

    RIL_CellInfo_v16 cell {};
    cell.cellInfoType = 3;      // RIL_CELL_INFO_TYPE_LTE
    cell.registered = 1;
    cell.connectionStatus = 1;  // PRIMARY_SERVING
    cell.lte.cellIdentityLte.mcc = std::atoi(cfg.mcc.c_str());
    cell.lte.cellIdentityLte.mnc = encodeRilMncInt(cfg.mnc);
    cell.lte.cellIdentityLte.ci = 47108;     // 0x0000B804
    cell.lte.cellIdentityLte.pci = 247;
    cell.lte.cellIdentityLte.tac = 8514;     // 0x2142
    cell.lte.cellIdentityLte.earfcn = 1850;  // LTE Band 3 (1800 MHz)
    cell.lte.signalStrengthLte.signalStrength = 23 + wave;
    cell.lte.signalStrengthLte.rsrp = 87 - wave;     // -85..-89 dBm
    cell.lte.signalStrengthLte.rsrq = 8 + (wave / 2);
    cell.lte.signalStrengthLte.rssnr = 152 + wave * 4;
    cell.lte.signalStrengthLte.cqi = 12;
    cell.lte.signalStrengthLte.timingAdvance = 1;
    return cell;
}

void* cellInfoBeaconThread(void*) {
    // Emit unsolicited LTE SignalStrength (88-byte RIL_SignalStrength_v10 accepted by Radio 1.6/AIDL)
    // once TelephonyRegistry & SubscriptionManagerService finish binding.
    const unsigned int delaysSec[5] = {4, 8, 12, 20, 35};
    for (unsigned int d : delaysSec) {
        sleep(d);
        if (gRealEnv.OnUnsolicitedResponse != nullptr) {
            RIL_SignalStrength_v10 sig = buildServingLteSignalStrength();
            gRealEnv.OnUnsolicitedResponse(kRilUnsolSignalStrength, &sig, sizeof(sig));
        }
    }
    return nullptr;
}

void wrappedOnRequest(int request, void* data, size_t datalen, RIL_Token t) {
    if (t != nullptr) {
        std::lock_guard<std::mutex> lock(gTokenMutex);
        gTokenToRequest[t] = request;
    }
    if (gRealFuncs != nullptr && gRealFuncs->onRequest != nullptr) {
        gRealFuncs->onRequest(request, data, datalen, t);
    }
}

void wrappedOnCancel(RIL_Token t) {
    if (t != nullptr) {
        std::lock_guard<std::mutex> lock(gTokenMutex);
        gTokenToRequest.erase(t);
    }
    if (gRealFuncs != nullptr && gRealFuncs->onCancel != nullptr) {
        gRealFuncs->onCancel(t);
    }
}

void wrappedOnRequestComplete(RIL_Token t, int err, void* response, size_t responselen) {
    int request = -1;
    if (t != nullptr) {
        std::lock_guard<std::mutex> lock(gTokenMutex);
        auto it = gTokenToRequest.find(t);
        if (it != gTokenToRequest.end()) {
            request = it->second;
            gTokenToRequest.erase(it);
        }
    }

    const auto& cfg = maddroid::ril::getTelephonyConfig();
    if (request == kRilRequestSignalStrength && cfg.loaded) {
        RIL_SignalStrength_v10 sig = buildServingLteSignalStrength();
        gRealEnv.OnRequestComplete(t, 0, &sig, sizeof(sig));
        return;
    }
    if (request == kRilRequestGetCellInfoList && cfg.loaded) {
        RIL_CellInfo_v16 cell = buildServingLteCellInfo();
        gRealEnv.OnRequestComplete(t, 0, &cell, sizeof(cell));
        return;
    }

    if ((request == kRilRequestSetupDataCall || request == kRilRequestDataCallList) && cfg.loaded) {
        if (err == 0 && response != nullptr && responselen >= sizeof(RIL_Data_Call_Response_v11) &&
            (responselen % sizeof(RIL_Data_Call_Response_v11)) == 0) {
            const size_t count = responselen / sizeof(RIL_Data_Call_Response_v11);
            const auto* src = reinterpret_cast<const RIL_Data_Call_Response_v11*>(response);
            std::vector<RIL_Data_Call_Response_v11> rewritten(src, src + count);
            for (auto& call : rewritten) {
                call.status = 0;
                call.active = 2;
                call.ifname = const_cast<char*>(cfg.cellInterfaceName.c_str());
                call.addresses = const_cast<char*>(cfg.cellIpAddress.c_str());
                call.gateways = const_cast<char*>(cfg.cellGateway.c_str());
                call.dnses = const_cast<char*>(cfg.cellDns.c_str());
                if (call.mtu <= 0) {
                    call.mtu = 1500;
                }
            }
            gRealEnv.OnRequestComplete(
                t,
                0,
                rewritten.data(),
                rewritten.size() * sizeof(RIL_Data_Call_Response_v11)
            );
            return;
        }
        // When eth0 has been isolated into wan_ns, the stock emulator RIL fails its eth0 lookup;
        // synthesize the authentic rmnet_data0 data call backed by our real rmnet_data0 <-> wan_ns veth!
        static char kProtoIP[] = "IP";
        static char kEmptyStr[] = "";
        RIL_Data_Call_Response_v11 synthetic {};
        synthetic.status = 0;
        synthetic.suggestedRetryTime = -1;
        synthetic.cid = 1;
        synthetic.active = 2;
        synthetic.type = kProtoIP;
        synthetic.ifname = const_cast<char*>(cfg.cellInterfaceName.c_str());
        synthetic.addresses = const_cast<char*>(cfg.cellIpAddress.c_str());
        synthetic.dnses = const_cast<char*>(cfg.cellDns.c_str());
        synthetic.gateways = const_cast<char*>(cfg.cellGateway.c_str());
        synthetic.pcscf = kEmptyStr;
        synthetic.mtu = 1500;
        gRealEnv.OnRequestComplete(t, 0, &synthetic, sizeof(synthetic));
        return;
    }

    if (err == 0 && cfg.loaded) {
        if ((request == kRilRequestVoiceRegistrationState || request == kRilRequestDataRegistrationState) &&
            response != nullptr && responselen >= 4 * sizeof(char*)) {
            const size_t count = responselen / sizeof(char*);
            const auto* arr = reinterpret_cast<const char* const*>(response);
            const char* regState = arr[0];
            const bool isRegistered = regState != nullptr && (std::strcmp(regState, "1") == 0 || std::strcmp(regState, "5") == 0);
            const char* tech = arr[3];
            std::vector<const char*> upgraded(arr, arr + count);
            const std::string encodedMncStr = std::to_string(encodeRilMncInt(cfg.mnc));
            bool modified = false;

            if (tech != nullptr &&
                (std::strcmp(tech, "3") == 0 ||
                 std::strcmp(tech, "9") == 0 ||
                 std::strcmp(tech, "10") == 0 ||
                 std::strcmp(tech, "11") == 0 ||
                 std::strcmp(tech, "15") == 0)) {
                upgraded[3] = "14";  // RADIO_TECH_LTE (4G E-UTRAN)
                modified = true;
            }

            if (isRegistered) {
                if (upgraded[1] == nullptr || upgraded[1][0] == '\0') {
                    upgraded[1] = "2142";
                    modified = true;
                }
                if (upgraded[2] == nullptr || upgraded[2][0] == '\0') {
                    upgraded[2] = "0000B804";
                    modified = true;
                }
                if (request == kRilRequestVoiceRegistrationState) {
                    if (upgraded.size() < 18) {
                        upgraded.resize(18, nullptr);
                    }
                    if (upgraded[13] == nullptr || upgraded[13][0] == '\0' || std::strcmp(upgraded[13], "-1") == 0) {
                        upgraded[13] = "0";    // reasonForDenial = NONE (0)
                    }
                    if (upgraded[14] == nullptr || upgraded[14][0] == '\0' ||
                        std::strcmp(upgraded[14], "-1") == 0 || std::strcmp(upgraded[14], "2147483647") == 0) {
                        upgraded[14] = "247";  // Realistic LTE physical cell ID (PCI) matching PS
                    }
                    upgraded[15] = cfg.mcc.c_str();
                    upgraded[16] = encodedMncStr.c_str();
                    upgraded[17] = cfg.operatorNumeric.c_str();
                    modified = true;
                } else {
                    if (upgraded.size() < 14) {
                        upgraded.resize(14, nullptr);
                    }
                    if (upgraded[4] == nullptr || upgraded[4][0] == '\0' || std::strcmp(upgraded[4], "-1") == 0) {
                        upgraded[4] = "0";     // reasonForDenial = NONE (0)
                    }
                    if (upgraded[5] == nullptr || upgraded[5][0] == '\0') {
                        upgraded[5] = "16";    // maxDataCalls
                    }
                    if (upgraded[6] == nullptr || upgraded[6][0] == '\0') {
                        upgraded[6] = "8514";  // TAC
                    }
                    if (upgraded[7] == nullptr || upgraded[7][0] == '\0') {
                        upgraded[7] = "247";   // PCI
                    }
                    if (upgraded[8] == nullptr || upgraded[8][0] == '\0') {
                        upgraded[8] = "47108"; // ECI (CI)
                    }
                    if (upgraded[9] == nullptr || upgraded[9][0] == '\0') {
                        upgraded[9] = "1850";  // EARFCN (LTE Band 3)
                    }
                    if (upgraded[10] == nullptr || upgraded[10][0] == '\0') {
                        upgraded[10] = "20000"; // Bandwidth (20 MHz)
                    }
                    upgraded[11] = cfg.mcc.c_str();
                    upgraded[12] = encodedMncStr.c_str();
                    upgraded[13] = cfg.operatorNumeric.c_str();
                    modified = true;
                }
            }

            if (modified) {
                gRealEnv.OnRequestComplete(
                    t,
                    err,
                    const_cast<char**>(upgraded.data()),
                    upgraded.size() * sizeof(char*)
                );
                if (isRegistered && gRealEnv.OnUnsolicitedResponse != nullptr) {
                    if (!gCellInfoBeaconStarted.exchange(true)) {
                        pthread_t tid {};
                        if (pthread_create(&tid, nullptr, &cellInfoBeaconThread, nullptr) == 0) {
                            pthread_detach(tid);
                        }
                    }
                    static time_t sLastUnsolSigSec = 0;
                    struct timespec nowTs {};
                    clock_gettime(CLOCK_MONOTONIC, &nowTs);
                    if (sLastUnsolSigSec == 0 || (nowTs.tv_sec - sLastUnsolSigSec) >= 20) {
                        sLastUnsolSigSec = nowTs.tv_sec;
                        RIL_SignalStrength_v10 sig = buildServingLteSignalStrength();
                        gRealEnv.OnUnsolicitedResponse(kRilUnsolSignalStrength, &sig, sizeof(sig));
                    }
                }
                return;
            }
        }

        if (request == kRilRequestOperator) {
            const char* spoofedOp[3] = {
                cfg.operatorName.c_str(),
                cfg.operatorShortName.c_str(),
                cfg.operatorNumeric.c_str()
            };
            gRealEnv.OnRequestComplete(t, err, const_cast<char**>(spoofedOp), sizeof(spoofedOp));
            return;
        }

        if (request == kRilRequestGetIMEI) {
            gRealEnv.OnRequestComplete(
                t,
                err,
                const_cast<char*>(cfg.imei.c_str()),
                cfg.imei.size() + 1
            );
            return;
        }

        if (request == kRilRequestDeviceIdentity) {
            const char* existingImeisv = "01";
            const char* existingEsn = "";
            const char* existingMeid = "";
            if (response != nullptr && responselen >= 4 * sizeof(char*)) {
                const auto* arr = reinterpret_cast<const char* const*>(response);
                if (arr[1] != nullptr && arr[1][0] != '\0' && std::isdigit(static_cast<unsigned char>(arr[1][0]))) {
                    existingImeisv = arr[1];
                }
                if (arr[2] != nullptr) existingEsn = arr[2];
                if (arr[3] != nullptr) existingMeid = arr[3];
            }
            const char* spoofedIdentity[4] = {
                cfg.imei.c_str(),
                existingImeisv,
                existingEsn,
                existingMeid
            };
            gRealEnv.OnRequestComplete(t, err, const_cast<char**>(spoofedIdentity), sizeof(spoofedIdentity));
            return;
        }

        if (request == kRilRequestBasebandVersion) {
            gRealEnv.OnRequestComplete(
                t,
                err,
                const_cast<char*>(cfg.basebandVersion.c_str()),
                cfg.basebandVersion.size() + 1
            );
            return;
        }

        if (request == kRilRequestGetIMSI && response != nullptr) {
            const char* imsi = reinterpret_cast<const char*>(response);
            if (std::strncmp(imsi, "310260", 6) == 0 || std::strncmp(imsi, "311740", 6) == 0) {
                gRealEnv.OnRequestComplete(
                    t,
                    err,
                    const_cast<char*>(cfg.imsi.c_str()),
                    cfg.imsi.size() + 1
                );
                return;
            }
        }
    }

    gRealEnv.OnRequestComplete(t, err, response, responselen);
}

void wrappedOnUnsolicitedResponse(int unsolResponse, const void* data, size_t datalen) {
    const auto& cfg = maddroid::ril::getTelephonyConfig();
    if (unsolResponse == kRilUnsolDataCallListChanged && cfg.loaded &&
        data != nullptr && datalen >= sizeof(RIL_Data_Call_Response_v11) &&
        (datalen % sizeof(RIL_Data_Call_Response_v11)) == 0) {
        const size_t count = datalen / sizeof(RIL_Data_Call_Response_v11);
        const auto* src = reinterpret_cast<const RIL_Data_Call_Response_v11*>(data);
        std::vector<RIL_Data_Call_Response_v11> rewritten(src, src + count);
        for (auto& call : rewritten) {
            call.ifname = const_cast<char*>(cfg.cellInterfaceName.c_str());
            call.addresses = const_cast<char*>(cfg.cellIpAddress.c_str());
            call.gateways = const_cast<char*>(cfg.cellGateway.c_str());
            call.dnses = const_cast<char*>(cfg.cellDns.c_str());
            if (call.mtu <= 0) {
                call.mtu = 1500;
            }
        }
        gRealEnv.OnUnsolicitedResponse(
            unsolResponse,
            rewritten.data(),
            rewritten.size() * sizeof(RIL_Data_Call_Response_v11)
        );
        return;
    }
    gRealEnv.OnUnsolicitedResponse(unsolResponse, data, datalen);
}

void wrappedRequestTimedCallback(RIL_TimedCallback callback, void* param, const struct timeval* relativeTime) {
    gRealEnv.RequestTimedCallback(callback, param, relativeTime);
}

void wrappedOnRequestAck(RIL_Token t) {
    if (gRealEnv.OnRequestAck != nullptr) {
        gRealEnv.OnRequestAck(t);
    }
}

constexpr const char* kStandaloneModemPath = "/dev/maddroid_modem";

std::string encodeSwappedBcdHex(const std::string& digits, size_t targetBytes) {
    std::string out;
    out.reserve(targetBytes * 2);
    for (size_t i = 0; i < targetBytes; ++i) {
        const size_t idx0 = i * 2;
        const size_t idx1 = idx0 + 1;
        char d0 = (idx0 < digits.size() && std::isdigit(static_cast<unsigned char>(digits[idx0]))) ? digits[idx0] : 'F';
        char d1 = (idx1 < digits.size() && std::isdigit(static_cast<unsigned char>(digits[idx1]))) ? digits[idx1] : 'F';
        out.push_back(d1);
        out.push_back(d0);
    }
    return out;
}

std::string encodeImsiEfHex(const std::string& imsi) {
    // 3GPP TS 31.102 EF_IMSI (9 bytes): byte 0 = length (0x08), byte 1 = (firstDigit << 4) | 0x09 (odd parity)
    std::string digits;
    for (char c : imsi) {
        if (std::isdigit(static_cast<unsigned char>(c))) digits.push_back(c);
    }
    while (digits.size() < 15) digits.push_back('0');
    std::string hex = "08";
    hex.push_back(digits[0]);
    hex.push_back('9');
    for (size_t i = 1; i < 15; i += 2) {
        hex.push_back(digits[i + 1]);
        hex.push_back(digits[i]);
    }
    return hex;
}

std::string deriveRealisticMsisdnDigits(const std::string& imsi, const std::string& mcc) {
    // Deterministic realistic non-sequential subscriber MSISDN derived from IMSI hash (zero "987654321" placeholder).
    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : imsi) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    char sub[8];
    const uint64_t tail = 1000000ULL + (h % 8999999ULL);
    std::snprintf(sub, sizeof(sub), "%07llu", static_cast<unsigned long long>(tail));
    if (mcc == "452") {
        // Vietnam Viettel / VN mobile prefix (84 + 98/97/96/86/39 + 7 digits)
        static const char* kVnPrefixes[] = {"8498", "8497", "8496", "8486", "8439"};
        return std::string(kVnPrefixes[(h >> 24) % 5]) + sub;
    }
    if (mcc == "310" || mcc == "311") {
        return std::string("1415") + sub;
    }
    if (mcc == "440" || mcc == "441") {
        return std::string("8190") + sub;
    }
    return std::string("8498") + sub;
}

std::string encodeEfMsisdnRecord32(const std::string& digits) {
    // 3GPP TS 31.102 EF_MSISDN (32-byte linear fixed record):
    // Bytes 0..17 (18B): Alpha Identifier = 0xFF padding
    // Byte 18: Length of BCD number/SSC contents = 1 (TON/NPI) + ceil(len/2)
    // Byte 19: TON/NPI = 0x91 (international ISDN/E.164)
    // Bytes 20..29 (10B): Semi-octet swapped BCD digits padded with 0xFF
    // Bytes 30..31 (2B): Capability/Config ID & Extension1 = 0xFF 0xFF
    std::string bcd;
    for (size_t i = 0; i < 20; i += 2) {
        const char d0 = (i < digits.size()) ? digits[i] : 'F';
        const char d1 = (i + 1 < digits.size()) ? digits[i + 1] : 'F';
        bcd.push_back(d1);
        bcd.push_back(d0);
    }
    const unsigned int bcdLen = 1u + static_cast<unsigned int>((digits.size() + 1) / 2);
    char hdr[8];
    std::snprintf(hdr, sizeof(hdr), "%02X91", bcdLen);
    return std::string(36, 'F') + hdr + bcd + "FFFF";
}

bool sendAtResponse(int fd, const std::string& resp) {
    size_t sent = 0;
    while (sent < resp.size()) {
        ssize_t n = write(fd, resp.data() + sent, resp.size() - sent);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

std::string handleStandaloneAtCommand(const std::string& rawCmd) {
    const auto& cfg = maddroid::ril::getTelephonyConfig();
    std::string cmd = rawCmd;
    while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' || cmd.back() == ' ')) {
        cmd.pop_back();
    }
    if (cmd.empty()) {
        return "";
    }

    const std::string opName = cfg.operatorName.empty() ? "Viettel" : cfg.operatorName;
    const std::string opShort = cfg.operatorShortName.empty() ? opName : cfg.operatorShortName;
    const std::string opNum = cfg.operatorNumeric.empty() ? "45204" : cfg.operatorNumeric;
    const std::string imei = cfg.imei.empty() ? "358472194007885" : cfg.imei;
    const std::string imsi = cfg.imsi.empty() ? "452040123456789" : cfg.imsi;
    const std::string iccid = cfg.iccid.empty() ? "89840480000123456789" : cfg.iccid;
    const std::string baseband = cfg.basebandVersion.empty() ? "g5300q-240621-240712-B-12082973" : cfg.basebandVersion;
    const std::string cellIp = cfg.cellIpAddress.empty() ? "100.64.89.38" : cfg.cellIpAddress;

    if (cmd == "AT" || cmd.rfind("ATE", 0) == 0 || cmd.rfind("ATS", 0) == 0) {
        return "\r\nOK\r\n";
    }
    if (cmd == "AT+CFUN?") {
        return "\r\n+CFUN: 1\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CPIN?") {
        return "\r\n+CPIN: READY\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGMI") {
        return "\r\n" + (cfg.manufacturer.empty() ? std::string("Google") : cfg.manufacturer) + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGMM") {
        return "\r\n" + (cfg.model.empty() ? std::string("Pixel 8 Pro") : cfg.model) + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGMR") {
        return "\r\n" + baseband + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGSN" || cmd == "AT+GSN") {
        return "\r\n" + imei + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CIMI") {
        return "\r\n" + imsi + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CICCID" || cmd == "AT+CCID") {
        // libcuttlefish-ril-2 parses AT+CICCID via at_send_command_numeric (plain digits, no prefix)
        return "\r\n" + iccid + "\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CTEC=?") {
        return "\r\n+CTEC: 0,1,2,3\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CTEC?") {
        return "\r\n+CTEC: 3,8\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CTEC=", 0) == 0) {
        return "\r\n+CTEC: DONE\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CREG?") {
        return "\r\n+CREG: 2,1,\"2142\",\"0000B804\",7\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGREG?") {
        return "\r\n+CGREG: 2,1,\"2142\",\"0000B804\",7\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CEREG?") {
        return "\r\n+CEREG: 2,1,\"2142\",\"0000B804\",7\r\n\r\nOK\r\n";
    }
    if (cmd.find("AT+COPS=3,0") != std::string::npos && cmd.find("AT+COPS=3,2") == std::string::npos && cmd.find("+COPS=3,2") != std::string::npos) {
        return "\r\n+COPS: 0,0,\"" + opName + "\",7\r\n"
               "+COPS: 0,1,\"" + opShort + "\",7\r\n"
               "+COPS: 0,2,\"" + opNum + "\",7\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+COPS?") {
        return "\r\n+COPS: 0,0,\"" + opName + "\",7\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+COPS=?") {
        return "\r\n+COPS: (2,\"" + opName + "\",\"" + opShort + "\",\"" + opNum + "\",7),,(0,1,2,3,4),(0,1,2)\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CSQ") {
        // 12-field AOSP cuttlefish-ril-2 RIL_SignalStrength_v10:
        // gw_rssi,gw_ber,cdma_dbm,cdma_ecio,evdo_dbm,evdo_ecio,evdo_snr,lte_sig,lte_rsrp,lte_rsrq,lte_rssnr,lte_cqi
        return "\r\n+CSQ: 24,99,-1,-1,-1,-1,-1,24,87,8,152,12\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CESQ") {
        return "\r\n+CESQ: 99,99,255,255,24,52\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGDCONT?") {
        return "\r\n+CGDCONT: 1,\"IP\",\"v-internet\",\"" + cellIp + "\",0,0\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CGACT?") {
        return "\r\n+CGACT: 1,1\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CGPADDR", 0) == 0) {
        return "\r\n+CGPADDR: 1,\"" + cellIp + "\"\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+WSOS?") {
        return "\r\n+WSOS: 0\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CSCA?") {
        return "\r\n+CSCA: \"+84980200030\",145\r\n\r\nOK\r\n";
    }
    const std::string msisdnDigits = deriveRealisticMsisdnDigits(imsi, cfg.mcc.empty() ? opNum.substr(0, 3) : cfg.mcc);
    if (cmd == "AT+CNUM") {
        return "\r\n+CNUM: \"\",\"+" + msisdnDigits + "\",145\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CRSM=", 0) == 0) {
        int crsmCmd = 0;
        int fileId = 0;
        int p1 = 0;
        int p2 = 0;
        int p3 = 0;
        std::sscanf(cmd.c_str() + 8, "%d,%d,%d,%d,%d", &crsmCmd, &fileId, &p1, &p2, &p3);
        if (crsmCmd == 192) {
            // Primary MNO SIMs (e.g. Viettel) do not carry MVNO EF_GID1/EF_GID2; return 6A82 (File Not Found)
            // instead of 32 bytes of 0xFF.
            if (fileId == 28478 || fileId == 28479) {
                return "\r\n+CRSM: 106,130,\r\n\r\nOK\r\n";
            }
            // ETSI TS 102 221 USIM FCP TLV (tag 0x62) required by cuttlefish-ril-2 convertUsimToSim()
            if (fileId == 28480) {
                // EF_MSISDN (6F40): linear fixed, 1 record of 32 bytes (0x0020)
                return "\r\n+CRSM: 144,0,621A8205422100200183026F408A01058B036F0601800200208800\r\n\r\nOK\r\n";
            }
            if (fileId == 28486) {
                // EF_SPN (6F46): transparent 17 bytes (0x0011)
                return "\r\n+CRSM: 144,0,62178202412183026F468A01058B036F0601800200118800\r\n\r\nOK\r\n";
            }
            if (fileId == 28589) {
                // EF_AD (6FAD): transparent 4 bytes (0x0004)
                return "\r\n+CRSM: 144,0,62178202412183026FAD8A01058B036F0601800200048800\r\n\r\nOK\r\n";
            }
            if (fileId == 12258) {
                // EF_ICCID (2FE2): transparent 10 bytes (0x000A)
                return "\r\n+CRSM: 144,0,62178202412183022FE28A01058B036F06018002000A8800\r\n\r\nOK\r\n";
            }
            if (fileId == 28423) {
                // EF_IMSI (6F07): transparent 9 bytes (0x0009)
                return "\r\n+CRSM: 144,0,62178202412183026F078A01058B036F0601800200098800\r\n\r\nOK\r\n";
            }
            // Generic transparent EF 16 bytes
            char fidBuf[64];
            std::snprintf(
                fidBuf,
                sizeof(fidBuf),
                "6217820241218302%04X8A01058B036F0601800200108800",
                static_cast<unsigned int>(fileId & 0xFFFF)
            );
            return std::string("\r\n+CRSM: 144,0,") + fidBuf + "\r\n\r\nOK\r\n";
        }
        if (crsmCmd == 176) {
            // READ BINARY
            if (fileId == 12258) {
                return "\r\n+CRSM: 144,0," + encodeSwappedBcdHex(iccid, 10) + "\r\n\r\nOK\r\n";
            }
            if (fileId == 28589) {
                const char* mncLenHex = (cfg.mnc.size() == 3) ? "00000003" : "00000002";
                return std::string("\r\n+CRSM: 144,0,") + mncLenHex + "\r\n\r\nOK\r\n";
            }
            if (fileId == 28486) {
                // 3GPP TS 31.102 EF_SPN (17 bytes = 34 hex chars):
                // Byte 0 = display condition (0x00), Bytes 1..16 = operator name ASCII padded with 0xFF.
                std::string spn = "00";
                for (size_t i = 0; i < 16; ++i) {
                    if (i < opName.size()) {
                        char hexByte[3];
                        std::snprintf(hexByte, sizeof(hexByte), "%02X", static_cast<unsigned char>(opName[i]));
                        spn += hexByte;
                    } else {
                        spn += "FF";
                    }
                }
                return "\r\n+CRSM: 144,0," + spn + "\r\n\r\nOK\r\n";
            }
            if (fileId == 28423) {
                return "\r\n+CRSM: 144,0," + encodeImsiEfHex(imsi) + "\r\n\r\nOK\r\n";
            }
            if (fileId == 28478 || fileId == 28479) {
                return "\r\n+CRSM: 106,130,\r\n\r\nOK\r\n";
            }
            return "\r\n+CRSM: 144,0,FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\r\n\r\nOK\r\n";
        }
        if (crsmCmd == 178) {
            // READ RECORD (EF_MSISDN 32 bytes: 18x FF alpha tag + profile-derived international BCD MSISDN)
            if (fileId == 28480) {
                return "\r\n+CRSM: 144,0," + encodeEfMsisdnRecord32(msisdnDigits) + "\r\n\r\nOK\r\n";
            }
            return "\r\n+CRSM: 144,0,FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\r\n\r\nOK\r\n";
        }
        return "\r\n+CRSM: 144,0,\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CSIM=", 0) == 0) {
        return "\r\n+CSIM: 4,\"9000\"\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CLCK=", 0) == 0) {
        return "\r\n+CLCK: 0\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CLIR?") {
        return "\r\n+CLIR: 0,1\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CCWA=", 0) == 0 && cmd.find(",2") != std::string::npos) {
        return "\r\n+CCWA: 0,1\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CCFC=", 0) == 0 && cmd.find(",2") != std::string::npos) {
        return "\r\n+CCFC: 0,7\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CMOD?") {
        return "\r\n+CMOD: 0\r\n\r\nOK\r\n";
    }
    if (cmd == "AT+CMUT?") {
        return "\r\n+CMUT: 0\r\n\r\nOK\r\n";
    }
    if (cmd.rfind("AT+CGLA=", 0) == 0 || cmd.rfind("AT+CCHO=", 0) == 0 || cmd.rfind("AT+CCHC=", 0) == 0) {
        return "\r\n+CME ERROR: 4\r\n";
    }
    return "\r\nOK\r\n";
}

void* standaloneModemThread(void* arg) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    std::string lineBuf;
    char tmp[512];
    while (true) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) {
            break;
        }
        for (ssize_t i = 0; i < n; ++i) {
            char c = tmp[i];
            if (c == '\r' || c == '\n') {
                if (!lineBuf.empty()) {
                    const std::string resp = handleStandaloneAtCommand(lineBuf);
                    lineBuf.clear();
                    if (!resp.empty() && !sendAtResponse(fd, resp)) {
                        close(fd);
                        return nullptr;
                    }
                }
            } else {
                lineBuf.push_back(c);
            }
        }
    }
    close(fd);
    return nullptr;
}

std::atomic<int> gStandaloneModemFd{-1};

int createStandaloneModemSocketFd() {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        return -1;
    }
    pthread_t tid {};
    if (pthread_create(&tid, nullptr, &standaloneModemThread, reinterpret_cast<void*>(static_cast<intptr_t>(sv[1]))) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    pthread_detach(tid);
    gStandaloneModemFd.store(sv[0], std::memory_order_release);
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Standalone AT modem channel active (fd=%d)", sv[0]);
    return sv[0];
}

int interceptedSocket(int domain, int type, int protocol) {
    if (domain == 40 /* AF_VSOCK */) {
        return createStandaloneModemSocketFd();
    }
    return socket(domain, type, protocol);
}

int interceptedConnect(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    if (sockfd >= 0 && (sockfd == gStandaloneModemFd.load(std::memory_order_acquire) ||
                        (addr != nullptr && addr->sa_family == 40 /* AF_VSOCK */))) {
        return 0;
    }
    return connect(sockfd, addr, addrlen);
}

int interceptedOpen2(const char* pathname, int flags) {
    if (pathname != nullptr && std::strcmp(pathname, kStandaloneModemPath) == 0) {
        return createStandaloneModemSocketFd();
    }
    return open(pathname, flags);
}

int interceptedOpen(const char* pathname, int flags, ...) {
    if (pathname != nullptr && std::strcmp(pathname, kStandaloneModemPath) == 0) {
        return createStandaloneModemSocketFd();
    }
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, int));
        va_end(ap);
        return open(pathname, flags, mode);
    }
    return open(pathname, flags);
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
const RIL_RadioFunctions* RIL_Init(const RIL_Env* env, int argc, char** argv) {
    if (env == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "RIL_Init called with null RIL_Env");
        return nullptr;
    }

    (void)maddroid::ril::getTelephonyConfig();

    const char* resolvedRilPath = nullptr;
    for (const char* candidate : kRealVendorRILLibCandidates) {
        if (access(candidate, R_OK) == 0) {
            resolvedRilPath = candidate;
            break;
        }
    }
    if (resolvedRilPath == nullptr) {
        resolvedRilPath = kRealVendorRILLibCandidates[0];
    }

    void* realHandle = dlopen(resolvedRilPath, RTLD_NOW | RTLD_LOCAL);
    if (realHandle == nullptr) {
        __android_log_print(
            ANDROID_LOG_ERROR,
            kLogTag,
            "dlopen(%s) failed: %s",
            resolvedRilPath,
            dlerror()
        );
        return nullptr;
    }

    const char* slash = std::strrchr(resolvedRilPath, '/');
    const char* resolvedRilBasename = (slash != nullptr) ? (slash + 1) : resolvedRilPath;

    const bool isStandaloneModem = (access("/dev/kgsl-3d0", F_OK) != 0);

    std::vector<maddroid::ril::GOTHookEntry> hooks = {
        {"read", reinterpret_cast<void*>(&maddroid::ril::interceptedRead)},
        {"__read_chk", reinterpret_cast<void*>(&maddroid::ril::interceptedReadChk)},
        {"write", reinterpret_cast<void*>(&maddroid::ril::interceptedWrite)},
        {"__write_chk", reinterpret_cast<void*>(&maddroid::ril::interceptedWriteChk)},
        {"close", reinterpret_cast<void*>(&maddroid::ril::interceptedClose)}
    };
    if (isStandaloneModem) {
        hooks.push_back({"socket", reinterpret_cast<void*>(&interceptedSocket)});
        hooks.push_back({"connect", reinterpret_cast<void*>(&interceptedConnect)});
        hooks.push_back({"__open_2", reinterpret_cast<void*>(&interceptedOpen2)});
        hooks.push_back({"open", reinterpret_cast<void*>(&interceptedOpen)});
    }
    const int patchedSlots = maddroid::ril::patchSharedLibraryGOT(resolvedRilBasename, hooks);
    (void)patchedSlots;

    auto realInit = reinterpret_cast<PFN_RIL_Init>(dlsym(realHandle, "RIL_Init"));
    if (realInit == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "dlsym(RIL_Init) failed: %s", dlerror());
        return nullptr;
    }

    gRealEnv = *env;
    gWrappedEnv.OnRequestComplete = &wrappedOnRequestComplete;
    gWrappedEnv.OnUnsolicitedResponse = &wrappedOnUnsolicitedResponse;
    gWrappedEnv.RequestTimedCallback = &wrappedRequestTimedCallback;
    gWrappedEnv.OnRequestAck = (env->OnRequestAck != nullptr) ? &wrappedOnRequestAck : nullptr;

    gRealFuncs = realInit(&gWrappedEnv, argc, argv);
    if (gRealFuncs == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "Underlying RIL_Init returned nullptr");
        return nullptr;
    }

    gWrappedFuncs = *gRealFuncs;
    gWrappedFuncs.onRequest = &wrappedOnRequest;
    gWrappedFuncs.onCancel = &wrappedOnCancel;
    gWrappedFuncs.getVersion = []() -> const char* {
        char baseband[PROP_VALUE_MAX] = {0};
        __system_property_get("ro.baseband", baseband);
        if (std::strncmp(baseband, "g5300", 5) == 0 || std::strncmp(baseband, "exynos", 6) == 0) {
            return "Samsung RIL v5.0";
        }
        if (std::strncmp(baseband, "mtk", 3) == 0) {
            return "MediaTek RIL 1.0";
        }
        return "Qualcomm RIL 1.0";
    };

    return &gWrappedFuncs;
}

}  // extern "C"
