#include <cstdint>

extern "C" {

// API 35+ NDK additions referenced by android-36.1 composer3-V4-ndk & libOpenglSystemCommon
// when running on Android 14 (API 34). Neither is called in GuestFrameComposer/Minigbm mode,
// and returning ADATASPACE_UNKNOWN (0) / no-op debug map registration is strictly safe.
__attribute__((visibility("default")))
int32_t AHardwareBuffer_getDataSpace(const void* /*buffer*/) {
    return 0;
}

__attribute__((visibility("default")))
void AIBinder_Class_setTransactionCodeToFunctionNameMap(
    void* /*clazz*/,
    const char* (* /*func*/)(uint32_t)
) {}

}  // extern "C"
