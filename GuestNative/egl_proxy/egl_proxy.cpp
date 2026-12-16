#include "../common/gpu_driver_desc.hpp"

#include <EGL/egl.h>
#include <dlfcn.h>

#include <cstring>
#include <mutex>

namespace {

using PFN_eglQueryString = const char* (*)(EGLDisplay, EGLint);
using PFN_eglGetProcAddress = __eglMustCastToProperFunctionPointerType (*)(const char*);

struct RealEGLDispatch {
    void* handle = nullptr;
    PFN_eglQueryString queryString = nullptr;
    PFN_eglGetProcAddress getProcAddress = nullptr;
    bool initialized = false;
};

std::mutex gEGLMutex;
RealEGLDispatch gRealEGL;

#ifdef MADDROID_MALI_HAL
constexpr const char* kRealEglLibPath = "/vendor/lib64/egl/libEGL_mali_hw00.so";
constexpr const char* kGlesProxyLibPath = "/vendor/lib64/egl/libGLESv2_mali.so";
#else
constexpr const char* kRealEglLibPath = "/vendor/lib64/egl/libEGL_qti_hw00.so";
constexpr const char* kGlesProxyLibPath = "/vendor/lib64/egl/libGLESv2_adreno.so";
#endif

void ensureRealEGLDispatch() {
    std::lock_guard<std::mutex> lock(gEGLMutex);
    if (gRealEGL.initialized) {
        return;
    }
    gRealEGL.handle = dlopen(kRealEglLibPath, RTLD_LAZY | RTLD_LOCAL);
    if (gRealEGL.handle != nullptr) {
        gRealEGL.queryString = reinterpret_cast<PFN_eglQueryString>(dlsym(gRealEGL.handle, "eglQueryString"));
        gRealEGL.getProcAddress = reinterpret_cast<PFN_eglGetProcAddress>(dlsym(gRealEGL.handle, "eglGetProcAddress"));
    }
    gRealEGL.initialized = true;
}

__eglMustCastToProperFunctionPointerType resolveSpoofedGLESProc(const char* procname) {
    void* glesProxy = dlopen(kGlesProxyLibPath, RTLD_LAZY | RTLD_NOLOAD);
    if (glesProxy == nullptr) {
        glesProxy = dlopen(kGlesProxyLibPath, RTLD_LAZY | RTLD_LOCAL);
    }
    if (glesProxy == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<__eglMustCastToProperFunctionPointerType>(dlsym(glesProxy, procname));
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
const char* eglQueryString(EGLDisplay dpy, EGLint name) {
    ensureRealEGLDispatch();
    const auto& cfg = qti_gpu::loadDriverDescriptor();
    if (cfg.loaded && name == EGL_VENDOR) {
        return cfg.desc.eglVendor;
    }
    return gRealEGL.queryString != nullptr ? gRealEGL.queryString(dpy, name) : nullptr;
}

__attribute__((visibility("default")))
__eglMustCastToProperFunctionPointerType eglGetProcAddress(const char* procname) {
    ensureRealEGLDispatch();
    if (procname != nullptr) {
        if (std::strcmp(procname, "glGetString") == 0 ||
            std::strcmp(procname, "glGetStringi") == 0 ||
            std::strcmp(procname, "glGetIntegerv") == 0) {
            auto spoofed = resolveSpoofedGLESProc(procname);
            if (spoofed != nullptr) {
                return spoofed;
            }
        }
    }
    return gRealEGL.getProcAddress != nullptr ? gRealEGL.getProcAddress(procname) : nullptr;
}

}  // extern "C"
