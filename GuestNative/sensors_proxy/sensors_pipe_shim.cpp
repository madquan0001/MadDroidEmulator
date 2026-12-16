#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_set>

namespace {

bool writeAllFd(int fd, const void* buf, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool readExactFd(int fd, void* buf, size_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

bool sendSensorFrame(int fd, const std::string& payload) {
    char hdr[5];
    std::snprintf(hdr, sizeof(hdr), "%04x", static_cast<unsigned int>(payload.size()));
    return writeAllFd(fd, hdr, 4) && writeAllFd(fd, payload.data(), payload.size());
}

void* standaloneSensorsPipeThread(void* arg) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    std::unordered_set<std::string> enabledSensors;
    int delayMs = 50;

    while (true) {
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int waitMs = enabledSensors.empty() ? 250 : std::max(20, std::min(delayMs, 200));
        int ready = poll(&pfd, 1, waitMs);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready > 0) {
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
                break;
            }
            if ((pfd.revents & POLLIN) != 0) {
                char lenHdr[5] = {0};
                if (!readExactFd(fd, lenHdr, 4)) {
                    break;
                }
                unsigned int msgLen = 0;
                if (std::sscanf(lenHdr, "%04x", &msgLen) != 1 || msgLen > 4096) {
                    break;
                }
                std::string msg(msgLen, '\0');
                if (msgLen > 0 && !readExactFd(fd, &msg[0], msgLen)) {
                    break;
                }
                if (msg == "list-sensors") {
                    // Authentic smartphone sensor mask (0x206EF = 132847):
                    // accel, gyro, mag, orientation, prox, light, pressure, mag_uncal, gyro_uncal, accel_uncal
                    if (!sendSensorFrame(fd, "132847")) {
                        break;
                    }
                } else if (msg.rfind("set-delay:", 0) == 0) {
                    int req = std::atoi(msg.c_str() + 10);
                    if (req >= 10 && req <= 1000) {
                        delayMs = req;
                    }
                } else if (msg.rfind("set:", 0) == 0) {
                    const size_t colon = msg.rfind(':');
                    if (colon != std::string::npos && colon > 4) {
                        const std::string name = msg.substr(4, colon - 4);
                        const int on = std::atoi(msg.c_str() + colon + 1);
                        if (on != 0) {
                            enabledSensors.insert(name);
                        } else {
                            enabledSensors.erase(name);
                        }
                    }
                }
            }
        }

        if (!enabledSensors.empty()) {
            bool ok = true;
            char frameBuf[96];
            auto emitVec3 = [&](const char* kind, double x, double y, double z) -> bool {
                std::snprintf(frameBuf, sizeof(frameBuf), "%s:%.4f:%.4f:%.4f", kind, x, y, z);
                return sendSensorFrame(fd, frameBuf);
            };
            auto emitScalar = [&](const char* kind, double v) -> bool {
                std::snprintf(frameBuf, sizeof(frameBuf), "%s:%.4f", kind, v);
                return sendSensorFrame(fd, frameBuf);
            };
            if (enabledSensors.count("acceleration")) {
                ok = ok && emitVec3("acceleration", 0.1420, 0.3850, 9.7980);
            }
            if (enabledSensors.count("gyroscope")) {
                ok = ok && emitVec3("gyroscope", 0.0, 0.0, 0.0);
            }
            if (enabledSensors.count("magnetic-field")) {
                ok = ok && emitVec3("magnetic", 18.2, -24.5, -41.1);
            }
            if (enabledSensors.count("orientation")) {
                ok = ok && emitVec3("orientation", 0.0, 0.0, 0.0);
            }
            if (enabledSensors.count("proximity")) {
                ok = ok && emitScalar("proximity", 5.0);
            }
            if (enabledSensors.count("light")) {
                ok = ok && emitScalar("light", 220.0);
            }
            if (enabledSensors.count("pressure")) {
                ok = ok && emitScalar("pressure", 1013.25);
            }
            if (enabledSensors.count("magnetic-field-uncalibrated")) {
                ok = ok && emitVec3("magnetic-uncalibrated", 18.2, -24.5, -41.1);
            }
            if (enabledSensors.count("gyroscope-uncalibrated")) {
                ok = ok && emitVec3("gyroscope-uncalibrated", 0.0, 0.0, 0.0);
            }
            if (enabledSensors.count("acceleration-uncalibrated")) {
                ok = ok && emitVec3("acceleration-uncalibrated", 0.1420, 0.3850, 9.7980);
            }
            struct timespec bt {};
            clock_gettime(CLOCK_BOOTTIME, &bt);
            const long long us = static_cast<long long>(bt.tv_sec) * 1000000LL + (bt.tv_nsec / 1000LL);
            char syncBuf[64];
            std::snprintf(syncBuf, sizeof(syncBuf), "sync:%lld", us);
            ok = ok && sendSensorFrame(fd, syncBuf);
            if (!ok) {
                break;
            }
        }
    }
    close(fd);
    return nullptr;
}

int openStandaloneSensorsChannel() {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        return -1;
    }
    pthread_t tid {};
    if (pthread_create(&tid, nullptr, &standaloneSensorsPipeThread, reinterpret_cast<void*>(static_cast<intptr_t>(sv[1]))) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    pthread_detach(tid);
    return sv[0];
}

}  // namespace

extern "C" {

#ifdef MADDROID_MALI_HAL
__attribute__((visibility("default")))
int mali_chan_open_ns(const char* /*ns*/, const char* /*pipeName*/, int /*flags*/) {
    return openStandaloneSensorsChannel();
}
#else
__attribute__((visibility("default")))
int kgsl_chan_open_ns(const char* /*ns*/, const char* /*pipeName*/, int /*flags*/) {
    return openStandaloneSensorsChannel();
}
#endif

}  // extern "C"
