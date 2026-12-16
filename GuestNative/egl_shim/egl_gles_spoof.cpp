#include "../common/json_kv.hpp"

#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <dlfcn.h>

#include <cstdlib>
#include <mutex>
#include <string>

namespace {

struct GLESSpoofStrings {
    bool loaded = false;
    std::string glVendor;
    std::string glRenderer;
    std::string glVersion;
    std::string glslVersion;
    std::string eglVendor;
};

std::mutex gMutex;
GLESSpoofStrings gStrings;

void ensureLoaded() {
    std::lock_guard<std::mutex> lock(gMutex);
    if (gStrings.loaded) return;

    const char* envPath = std::getenv("MADDROID_GPU_CONFIG");
    const std::string path = (envPath != nullptr && envPath[0] != '\0')
        ? std::string(envPath)
        : std::string("/data/local/tmp/maddroid/gpu_spoof.json");

    maddroid::FlatJSONObject obj;
    std::string error;
    if (!maddroid::parseFlatJSONFile(path, obj, error)) {
        return;
    }

    if (!obj.requireString("glVendor", gStrings.glVendor, error) ||
        !obj.requireString("glRenderer", gStrings.glRenderer, error) ||
        !obj.requireString("glVersion", gStrings.glVersion, error) ||
        !obj.requireString("glShadingLanguageVersion", gStrings.glslVersion, error) ||
        !obj.requireString("eglVendor", gStrings.eglVendor, error)) {
        return;
    }
    gStrings.loaded = true;
}

}  // namespace

extern "C" {

__attribute__((visibility("default")))
const GLubyte* glGetString(GLenum name) {
    ensureLoaded();
    if (gStrings.loaded) {
        switch (name) {
            case GL_VENDOR:
                return reinterpret_cast<const GLubyte*>(gStrings.glVendor.c_str());
            case GL_RENDERER:
                return reinterpret_cast<const GLubyte*>(gStrings.glRenderer.c_str());
            case GL_VERSION:
                return reinterpret_cast<const GLubyte*>(gStrings.glVersion.c_str());
            case GL_SHADING_LANGUAGE_VERSION:
                return reinterpret_cast<const GLubyte*>(gStrings.glslVersion.c_str());
            default:
                break;
        }
    }

    using RealFn = const GLubyte* (*)(GLenum);
    auto realFn = reinterpret_cast<RealFn>(dlsym(RTLD_NEXT, "glGetString"));
    return realFn != nullptr ? realFn(name) : nullptr;
}

__attribute__((visibility("default")))
const char* eglQueryString(EGLDisplay dpy, EGLint name) {
    ensureLoaded();
    if (gStrings.loaded && name == EGL_VENDOR) {
        return gStrings.eglVendor.c_str();
    }

    using RealFn = const char* (*)(EGLDisplay, EGLint);
    auto realFn = reinterpret_cast<RealFn>(dlsym(RTLD_NEXT, "eglQueryString"));
    return realFn != nullptr ? realFn(dpy, name) : nullptr;
}

}  // extern "C"
