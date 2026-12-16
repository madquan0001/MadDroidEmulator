#include "fs_utils.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>

namespace maddroid {

bool pathExists(const std::string& path) {
    struct stat st {};
    return lstat(path.c_str(), &st) == 0;
}

bool isMountPointActive(const std::string& mountPoint) {
    std::ifstream mounts("/proc/mounts");
    if (!mounts.is_open()) {
        return false;
    }
    std::string line;
    const std::string token = " " + mountPoint + " ";
    while (std::getline(mounts, line)) {
        if (line.find(token) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool isOverlayActiveOn(const std::string& mountPoint) {
    std::ifstream mounts("/proc/mounts");
    if (!mounts.is_open()) {
        return false;
    }
    std::string line;
    const std::string prefix = "overlay " + mountPoint + " overlay ";
    while (std::getline(mounts, line)) {
        if (line.rfind(prefix, 0) == 0) {
            return true;
        }
    }
    return false;
}

void applySELinuxContext(const std::string& path, const char* context) {
    if (context == nullptr || context[0] == '\0') {
        return;
    }
    (void)lsetxattr(path.c_str(), "security.selinux", context, std::strlen(context) + 1, 0);
}

void cloneSELinuxContext(const std::string& src, const std::string& dst, const char* fallbackCtx) {
    char ctxBuf[256] = {0};
    ssize_t len = lgetxattr(src.c_str(), "security.selinux", ctxBuf, sizeof(ctxBuf) - 1);
    if (len > 0) {
        (void)lsetxattr(dst.c_str(), "security.selinux", ctxBuf, static_cast<size_t>(len), 0);
    } else if (fallbackCtx != nullptr) {
        applySELinuxContext(dst, fallbackCtx);
    }
}

void normalizeAOSPFileTimestamp(const std::string& path) {
    // Stock AOSP ext4/erofs deterministic timestamp: 2009-01-01 00:00:00 UTC (1230768000)
    struct timespec times[2];
    times[0].tv_sec = 1230768000;
    times[0].tv_nsec = 0;
    times[1].tv_sec = 1230768000;
    times[1].tv_nsec = 0;
    (void)utimensat(AT_FDCWD, path.c_str(), times, AT_SYMLINK_NOFOLLOW);
}

bool ensureDir(const std::string& path, mode_t mode, const char* selinuxCtx) {
    if (mkdir(path.c_str(), mode) != 0 && errno != EEXIST) {
        return false;
    }
    (void)chown(path.c_str(), 0, 0);
    (void)chmod(path.c_str(), mode);
    if (selinuxCtx != nullptr) {
        applySELinuxContext(path, selinuxCtx);
    }
    return true;
}

bool ensureOverlayDirMirror(const std::string& origDir, const std::string& upperDir, const char* fallbackCtx) {
    struct stat st {};
    mode_t mode = 0755;
    uid_t uid = 0;
    gid_t gid = 0;
    if (lstat(origDir.c_str(), &st) == 0) {
        mode = st.st_mode & 0777;
        uid = st.st_uid;
        gid = st.st_gid;
    }
    if (mkdir(upperDir.c_str(), mode) != 0 && errno != EEXIST) {
        return false;
    }
    (void)chown(upperDir.c_str(), uid, gid);
    (void)chmod(upperDir.c_str(), mode);
    cloneSELinuxContext(origDir, upperDir, fallbackCtx);
    normalizeAOSPFileTimestamp(upperDir);
    return true;
}

bool createOverlayWhiteout(const std::string& whiteoutPath, std::string& error) {
    (void)unlink(whiteoutPath.c_str());
    if (mknod(whiteoutPath.c_str(), S_IFCHR | 0000, makedev(0, 0)) != 0) {
        error = "mknod overlay whiteout " + whiteoutPath + " failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

bool mountOverlayFS(
    const std::string& targetMount,
    const std::string& upperDir,
    const std::string& workDir,
    std::string& error
) {
    if (isOverlayActiveOn(targetMount)) {
        return true;
    }
    if (!ensureDir(workDir, 0755, kCtxVendorFile)) {
        error = "Cannot create overlay workdir " + workDir;
        return false;
    }
    const std::string options = "lowerdir=" + targetMount + ",upperdir=" + upperDir + ",workdir=" + workDir;
    if (mount("overlay", targetMount.c_str(), "overlay", 0, options.c_str()) != 0) {
        error = "mount overlay on " + targetMount + " failed: " + std::strerror(errno);
        return false;
    }
    return true;
}

bool copySingleFile(
    const std::string& src,
    const std::string& dst,
    mode_t mode,
    const char* explicitSELinuxCtx,
    std::string& error
) {
    struct stat st {};
    if (lstat(src.c_str(), &st) != 0) {
        error = "lstat failed for " + src + ": " + std::strerror(errno);
        return false;
    }

    if (S_ISLNK(st.st_mode)) {
        char linkTarget[1024] = {0};
        ssize_t n = readlink(src.c_str(), linkTarget, sizeof(linkTarget) - 1);
        if (n < 0) {
            error = "readlink failed for " + src + ": " + std::strerror(errno);
            return false;
        }
        linkTarget[n] = '\0';
        (void)unlink(dst.c_str());
        if (symlink(linkTarget, dst.c_str()) != 0) {
            error = "symlink failed for " + dst + ": " + std::strerror(errno);
            return false;
        }
        if (explicitSELinuxCtx != nullptr) {
            applySELinuxContext(dst, explicitSELinuxCtx);
        } else {
            cloneSELinuxContext(src, dst, nullptr);
        }
        normalizeAOSPFileTimestamp(dst);
        return true;
    }

    std::ifstream in(src, std::ios::binary);
    if (!in.is_open()) {
        error = "Cannot open source file " + src;
        return false;
    }
    std::ofstream out(dst, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot open destination file " + dst + ": " + std::strerror(errno);
        return false;
    }
    out << in.rdbuf();
    out.close();
    if (!out) {
        error = "Failed writing destination file " + dst;
        return false;
    }

    // Clamp macOS host UID/GID (e.g. 502:20 from CPIO overlay) to root:root (0:0)
    const uid_t finalUID = (st.st_uid >= 500 && st.st_uid < 1000) ? 0 : st.st_uid;
    const gid_t finalGID = (st.st_uid >= 500 && st.st_uid < 1000) ? 0 : st.st_gid;
    (void)chown(dst.c_str(), finalUID, finalGID);
    mode_t finalMode = (mode != 0) ? mode : (st.st_mode & 0777);
    (void)chmod(dst.c_str(), finalMode);
    if (explicitSELinuxCtx != nullptr) {
        applySELinuxContext(dst, explicitSELinuxCtx);
    } else {
        cloneSELinuxContext(src, dst, nullptr);
    }
    normalizeAOSPFileTimestamp(dst);
    return true;
}

bool copyDirectoryTreeFiltered(
    const std::string& srcDir,
    const std::string& dstDir,
    const std::set<std::string>& excludedNames,
    const char* fallbackSELinuxCtx,
    int& excludedCount,
    std::string& error
) {
    struct stat dirStat {};
    if (lstat(srcDir.c_str(), &dirStat) != 0) {
        error = "Cannot stat source dir " + srcDir + ": " + std::strerror(errno);
        return false;
    }
    if (!ensureDir(dstDir, dirStat.st_mode & 0777, nullptr)) {
        error = "Cannot create destination dir " + dstDir;
        return false;
    }
    cloneSELinuxContext(srcDir, dstDir, fallbackSELinuxCtx);

    DIR* dir = opendir(srcDir.c_str());
    if (dir == nullptr) {
        error = "Cannot open source dir " + srcDir + ": " + std::strerror(errno);
        return false;
    }

    struct dirent* entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        std::string name(entry->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        if (excludedNames.count(name) > 0) {
            ++excludedCount;
            continue;
        }

        const std::string srcPath = srcDir + "/" + name;
        const std::string dstPath = dstDir + "/" + name;
        struct stat st {};
        if (lstat(srcPath.c_str(), &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (!copyDirectoryTreeFiltered(srcPath, dstPath, excludedNames, fallbackSELinuxCtx, excludedCount, error)) {
                closedir(dir);
                return false;
            }
        } else {
            if (!copySingleFile(srcPath, dstPath, 0, nullptr, error)) {
                closedir(dir);
                return false;
            }
        }
    }

    closedir(dir);
    return true;
}

bool isELFBinary(const std::string& filePath) {
    std::ifstream in(filePath, std::ios::binary);
    if (!in.is_open()) {
        return false;
    }
    char magic[4] = {0};
    in.read(magic, 4);
    return in.gcount() == 4 &&
           magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
}

bool fileContainsSubstring(const std::string& filePath, const std::string& needle) {
    if (needle.empty()) {
        return false;
    }
    std::ifstream in(filePath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        return false;
    }
    const std::streamsize size = in.tellg();
    if (size <= 0 || static_cast<size_t>(size) < needle.size() || size > 64 * 1024 * 1024) {
        return false;
    }
    in.seekg(0, std::ios::beg);
    std::string content(static_cast<size_t>(size), '\0');
    if (!in.read(content.data(), size)) {
        return false;
    }
    return content.find(needle) != std::string::npos;
}

bool patchNullTerminatedStringsInPlace(
    const std::string& filePath,
    const std::vector<std::pair<std::string, std::string>>& replacements,
    int& totalPatched,
    std::string& error
) {
    std::ifstream in(filePath, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        error = "Cannot open ELF binary for in-place patching: " + filePath;
        return false;
    }
    const std::streamsize size = in.tellg();
    if (size <= 0) {
        error = "Empty ELF binary: " + filePath;
        return false;
    }
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buffer(static_cast<size_t>(size));
    if (!in.read(reinterpret_cast<char*>(buffer.data()), size)) {
        error = "Failed reading ELF binary: " + filePath;
        return false;
    }
    in.close();

    struct stat st {};
    (void)lstat(filePath.c_str(), &st);
    char ctxBuf[256] = {0};
    ssize_t ctxLen = lgetxattr(filePath.c_str(), "security.selinux", ctxBuf, sizeof(ctxBuf) - 1);

    for (const auto& pair : replacements) {
        const std::string& orig = pair.first;
        const std::string& repl = pair.second;
        if (orig.empty() || repl.size() > orig.size()) {
            continue;
        }
        const size_t patternLen = orig.size() + 1;
        if (buffer.size() < patternLen) {
            continue;
        }
        for (size_t pos = 0; pos + patternLen <= buffer.size(); ++pos) {
            if (buffer[pos] == static_cast<uint8_t>(orig[0]) &&
                buffer[pos + orig.size()] == 0 &&
                std::memcmp(buffer.data() + pos, orig.data(), orig.size()) == 0) {
                std::memset(buffer.data() + pos, 0, orig.size());
                std::memcpy(buffer.data() + pos, repl.data(), repl.size());
                ++totalPatched;
                pos += orig.size();
            }
        }
    }

    std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot rewrite patched ELF binary: " + filePath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    out.close();
    if (!out) {
        error = "Failed flushing patched ELF binary: " + filePath;
        return false;
    }
    (void)chown(filePath.c_str(), st.st_uid, st.st_gid);
    (void)chmod(filePath.c_str(), st.st_mode & 0777);
    if (ctxLen > 0) {
        (void)lsetxattr(filePath.c_str(), "security.selinux", ctxBuf, static_cast<size_t>(ctxLen), 0);
    }
    normalizeAOSPFileTimestamp(filePath);
    return true;
}

}  // namespace maddroid
