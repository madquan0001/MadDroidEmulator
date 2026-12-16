#pragma once

#include <cstddef>
#include <string>
#include <sys/types.h>

namespace maddroid::ril {

struct TelephonySpoofConfig {
    bool loaded = false;
    std::string imei;
    std::string imsi;
    std::string iccid;
    std::string mcc;
    std::string mnc;
    std::string operatorNumeric;
    std::string operatorName;
    std::string operatorShortName;
    std::string basebandVersion;
    std::string manufacturer;
    std::string model;
    std::string spnHex;
    std::string cellInterfaceName;
    std::string cellIpAddress;
    std::string cellGateway;
    std::string cellDns;
};

const TelephonySpoofConfig& getTelephonyConfig();

ssize_t interceptedWrite(int fd, const void* buf, size_t count);
ssize_t interceptedWriteChk(int fd, const void* buf, size_t count, size_t bufSize);
ssize_t interceptedRead(int fd, void* buf, size_t count);
ssize_t interceptedReadChk(int fd, void* buf, size_t nbytes, size_t buflen);
int interceptedClose(int fd);

}  // namespace maddroid::ril
