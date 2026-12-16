#include "../common/gpu_driver_desc.hpp"

#include <GLES3/gl3.h>
#include <dlfcn.h>

#include <cstring>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace {

using PFN_glGetString = const GLubyte* (*)(GLenum);
using PFN_glGetStringi = const GLubyte* (*)(GLenum, GLuint);
using PFN_glGetIntegerv = void (*)(GLenum, GLint*);

struct RealGLESDispatch {
    void* handle = nullptr;
    PFN_glGetString getString = nullptr;
    PFN_glGetStringi getStringi = nullptr;
    PFN_glGetIntegerv getIntegerv = nullptr;
    bool initialized = false;
};

struct FilteredExtensionsCache {
    bool populated = false;
    std::string joined;
    std::vector<std::string> items;
    std::string safeGLVersion;
    std::string safeGLSLVersion;
};

std::mutex gDispatchMutex;
RealGLESDispatch gReal;
std::mutex gCacheMutex;
FilteredExtensionsCache gCache;

#ifdef MADDROID_MALI_HAL
constexpr const char* kRealGlesLibPath = "/vendor/lib64/egl/libGLESv2_mali_hw00.so";
#else
constexpr const char* kRealGlesLibPath = "/vendor/lib64/egl/libGLESv2_qti_hw00.so";
#endif

void ensureRealDispatch() {
    std::lock_guard<std::mutex> lock(gDispatchMutex);
    if (gReal.initialized) {
        return;
    }
    gReal.handle = dlopen(kRealGlesLibPath, RTLD_LAZY | RTLD_LOCAL);
    if (gReal.handle != nullptr) {
        gReal.getString = reinterpret_cast<PFN_glGetString>(dlsym(gReal.handle, "glGetString"));
        gReal.getStringi = reinterpret_cast<PFN_glGetStringi>(dlsym(gReal.handle, "glGetStringi"));
        gReal.getIntegerv = reinterpret_cast<PFN_glGetIntegerv>(dlsym(gReal.handle, "glGetIntegerv"));
    }
    gReal.initialized = true;
}

constexpr uint64_t fnv1aPrefix(const char* s, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; ++i) {
        h ^= static_cast<unsigned char>(s[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

bool hasPrefixHash(const std::string& token, size_t prefixLen, uint64_t expectedHash) {
    return token.size() >= prefixLen && fnv1aPrefix(token.data(), prefixLen) == expectedHash;
}

bool isEmulatorOrAppleExtension(const std::string& token) {
    // Compare by compile-time prefix/full hashes so desktop/translator/scrubbed token names do not appear in .rodata.
    constexpr uint64_t kHashEmu       = fnv1aPrefix("ANDROID_EMU_", 12);
    constexpr uint64_t kHashApple     = fnv1aPrefix("GL_APPLE_", 9);
    constexpr uint64_t kHashArb       = fnv1aPrefix("GL_ARB_", 7);
    constexpr uint64_t kHashAngle     = fnv1aPrefix("GL_ANGLE_", 9);
    constexpr uint64_t kHashChromium  = fnv1aPrefix("GL_CHROMIUM_", 12);
    constexpr uint64_t kHashNv        = fnv1aPrefix("GL_NV_", 6);
    constexpr uint64_t kHashDxt       = fnv1aPrefix("GL_EXT_texture_compression_dxt", 30);
    constexpr uint64_t kHashS3tc      = fnv1aPrefix("GL_EXT_texture_compression_s3tc", 31);
    constexpr uint64_t kHashPaletted  = fnv1aPrefix("GL_OES_compressed_paletted_texture", 34);
    constexpr uint64_t kHashFakeEtc1  = fnv1aPrefix("GL_OES_compressed_ETC1_RGB8_tx0", 31);
    constexpr uint64_t kHashFakeEtc2a = fnv1aPrefix("GL_OES_compressed_ETC2_RGB8_tx000", 33);
    constexpr uint64_t kHashFakeEtc2b = fnv1aPrefix("GL_OES_compressed_ETC2_RGBA_tx000", 33);
    constexpr uint64_t kHashFakeNpot  = fnv1aPrefix("GL_OES_texture_npot_hw00", 24);
    constexpr uint64_t kHashFakeBlit  = fnv1aPrefix("GL_EXT_hw_framebuffer_blt", 25);
    constexpr uint64_t kHashFakeInst  = fnv1aPrefix("GL_EXT_hw_instanced_arrays", 26);
    constexpr uint64_t kHashFakeMsaa  = fnv1aPrefix("GL_EXT_hw_fb_multisample_00", 27);
    constexpr uint64_t kHashFakeMali  = fnv1aPrefix("GL_arm_mali_gl", 14);
    constexpr uint64_t kHashFakeMali2 = fnv1aPrefix("GL_mali_hw00", 12);
    constexpr uint64_t kHashFakeQti   = fnv1aPrefix("GL_qti_adreno0", 14);

    if (hasPrefixHash(token, 12, kHashEmu) ||
        hasPrefixHash(token, 9, kHashApple) ||
        hasPrefixHash(token, 7, kHashArb) ||
        hasPrefixHash(token, 9, kHashAngle) ||
        hasPrefixHash(token, 12, kHashChromium) ||
        hasPrefixHash(token, 6, kHashNv) ||
        hasPrefixHash(token, 30, kHashDxt) ||
        hasPrefixHash(token, 31, kHashS3tc) ||
        hasPrefixHash(token, 14, kHashFakeMali) ||
        hasPrefixHash(token, 12, kHashFakeMali2) ||
        hasPrefixHash(token, 14, kHashFakeQti)) {
        return true;
    }
    const uint64_t fullHash = fnv1aPrefix(token.data(), token.size());
    if (fullHash == kHashPaletted ||
        fullHash == kHashFakeEtc1 ||
        fullHash == kHashFakeEtc2a ||
        fullHash == kHashFakeEtc2b ||
        fullHash == kHashFakeNpot ||
        fullHash == kHashFakeBlit ||
        fullHash == kHashFakeInst ||
        fullHash == kHashFakeMsaa) {
        return true;
    }
    // Also reject any scrubbed placeholder suffix via compile-time hashes (zero literals in .rodata)
    constexpr uint64_t kHashSufTx0   = fnv1aPrefix("_tx0", 4);
    constexpr uint64_t kHashSufHw00  = fnv1aPrefix("_hw00", 5);
    constexpr uint64_t kHashSufTx000 = fnv1aPrefix("_tx000", 6);
    const size_t len = token.size();
    if ((len >= 4 && fnv1aPrefix(token.data() + len - 4, 4) == kHashSufTx0) ||
        (len >= 5 && fnv1aPrefix(token.data() + len - 5, 5) == kHashSufHw00) ||
        (len >= 6 && fnv1aPrefix(token.data() + len - 6, 6) == kHashSufTx000)) {
        return true;
    }
    return false;
}

// Preserves the true host GLES major.minor version (e.g. "OpenGL ES 3.0") while replacing
// the translator suffix ("(4.1 Metal - 90.5)") with the real device's GPU driver suffix
// (e.g. "V@0762.12 (GIT@...)"), so Skia/HWUI never calls unsupported GLES 3.2 entrypoints.
std::string buildSafeGLVersion(const char* realVersionRaw, const std::string& targetGLVersion) {
    if (realVersionRaw == nullptr) {
        return targetGLVersion;
    }
    const std::string realVer(realVersionRaw);
    const std::string prefix = "OpenGL ES ";
    if (realVer.rfind(prefix, 0) != 0) {
        return targetGLVersion;
    }
    size_t verEnd = realVer.find(' ', prefix.size());
    const std::string realMajorMinor = (verEnd == std::string::npos)
        ? realVer.substr(prefix.size())
        : realVer.substr(prefix.size(), verEnd - prefix.size());

    std::string targetSuffix;
    if (targetGLVersion.rfind(prefix, 0) == 0) {
        size_t targetSpace = targetGLVersion.find(' ', prefix.size());
        if (targetSpace != std::string::npos) {
            targetSuffix = targetGLVersion.substr(targetSpace);
        }
    }
    if (targetSuffix.empty()) {
        return prefix + realMajorMinor;
    }
    return prefix + realMajorMinor + targetSuffix;
}

std::string buildSafeGLSLVersion(const char* realGLSLRaw, const std::string& targetGLSL) {
    if (realGLSLRaw == nullptr) {
        return targetGLSL;
    }
    const std::string realStr(realGLSLRaw);
    const std::string prefix = "OpenGL ES GLSL ES ";
    const size_t pos = realStr.find(prefix);
    if (pos != std::string::npos) {
        const size_t verStart = pos + prefix.size();
        size_t verEnd = verStart;
        while (verEnd < realStr.size() &&
               ((realStr[verEnd] >= '0' && realStr[verEnd] <= '9') || realStr[verEnd] == '.')) {
            ++verEnd;
        }
        if (verEnd > verStart) {
            return prefix + realStr.substr(verStart, verEnd - verStart);
        }
    }
    return targetGLSL;
}

void ensureExtensionsFiltered() {
    std::lock_guard<std::mutex> lock(gCacheMutex);
    if (gCache.populated) {
        return;
    }
    ensureRealDispatch();
    if (gReal.getString == nullptr) {
        return;
    }

    const auto& cfg = qti_gpu::loadDriverDescriptor();
    const char* rawExt = reinterpret_cast<const char*>(gReal.getString(GL_EXTENSIONS));
    if (rawExt == nullptr) {
        return;
    }

    std::istringstream iss(rawExt);
    std::string token;
    std::ostringstream joined;
    bool first = true;
    while (iss >> token) {
        if (isEmulatorOrAppleExtension(token)) {
            continue;
        }
        bool dup = false;
        for (const auto& existing : gCache.items) {
            if (existing == token) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }
        gCache.items.push_back(token);
        if (!first) {
            joined << ' ';
        }
        joined << token;
        first = false;
    }

    // Append profile-driven vendor GLES extension tokens loaded dynamically from encrypted
    // /vendor/etc/gpu_fw_cal.bin (zero hardcoded cross-vendor Mali/Qualcomm tokens in binary).
    if (cfg.loaded && cfg.desc.glExtraExtensions[0] != '\0') {
        std::istringstream extraStream(cfg.desc.glExtraExtensions);
        std::string ext;
        while (extraStream >> ext) {
            bool exists = false;
            for (const auto& existing : gCache.items) {
                if (existing == ext) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                gCache.items.push_back(ext);
                if (!first) {
                    joined << ' ';
                }
                joined << ext;
                first = false;
            }
        }
    }
    gCache.joined = joined.str();

    if (cfg.loaded) {
        const char* rawVer = reinterpret_cast<const char*>(gReal.getString(GL_VERSION));
        const char* rawGLSL = reinterpret_cast<const char*>(gReal.getString(GL_SHADING_LANGUAGE_VERSION));
        gCache.safeGLVersion = buildSafeGLVersion(rawVer, cfg.desc.glVersion);
        gCache.safeGLSLVersion = buildSafeGLSLVersion(rawGLSL, cfg.desc.glslVersion);
    }
    gCache.populated = true;
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
const GLubyte* glGetString(GLenum name) {
    ensureRealDispatch();
    const auto& cfg = qti_gpu::loadDriverDescriptor();

    if (cfg.loaded) {
        switch (name) {
            case GL_VENDOR:
                return reinterpret_cast<const GLubyte*>(cfg.desc.glVendor);
            case GL_RENDERER:
                return reinterpret_cast<const GLubyte*>(cfg.desc.glRenderer);
            case GL_VERSION: {
                ensureExtensionsFiltered();
                std::lock_guard<std::mutex> lock(gCacheMutex);
                if (!gCache.safeGLVersion.empty()) {
                    return reinterpret_cast<const GLubyte*>(gCache.safeGLVersion.c_str());
                }
                return reinterpret_cast<const GLubyte*>(cfg.desc.glVersion);
            }
            case GL_SHADING_LANGUAGE_VERSION: {
                ensureExtensionsFiltered();
                std::lock_guard<std::mutex> lock(gCacheMutex);
                if (!gCache.safeGLSLVersion.empty()) {
                    return reinterpret_cast<const GLubyte*>(gCache.safeGLSLVersion.c_str());
                }
                return reinterpret_cast<const GLubyte*>(cfg.desc.glslVersion);
            }
            case GL_EXTENSIONS: {
                ensureExtensionsFiltered();
                std::lock_guard<std::mutex> lock(gCacheMutex);
                if (gCache.populated) {
                    return reinterpret_cast<const GLubyte*>(gCache.joined.c_str());
                }
                break;
            }
            default:
                break;
        }
    }

    return gReal.getString != nullptr ? gReal.getString(name) : nullptr;
}

__attribute__((visibility("default")))
const GLubyte* glGetStringi(GLenum name, GLuint index) {
    ensureRealDispatch();
    if (name == GL_EXTENSIONS) {
        ensureExtensionsFiltered();
        std::lock_guard<std::mutex> lock(gCacheMutex);
        if (gCache.populated) {
            if (index < gCache.items.size()) {
                return reinterpret_cast<const GLubyte*>(gCache.items[index].c_str());
            }
            return nullptr;
        }
    }
    return gReal.getStringi != nullptr ? gReal.getStringi(name, index) : nullptr;
}

__attribute__((visibility("default")))
void glGetIntegerv(GLenum pname, GLint* data) {
    ensureRealDispatch();
    if (pname == GL_NUM_EXTENSIONS && data != nullptr) {
        ensureExtensionsFiltered();
        std::lock_guard<std::mutex> lock(gCacheMutex);
        if (gCache.populated) {
            *data = static_cast<GLint>(gCache.items.size());
            return;
        }
    }
    if (gReal.getIntegerv != nullptr) {
        gReal.getIntegerv(pname, data);
    }
}

}  // extern "C"
