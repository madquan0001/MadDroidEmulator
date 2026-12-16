#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
NDK_CONTAINER="$SDK_ROOT/ndk"

if [[ ! -d "$NDK_CONTAINER" ]]; then
  echo "FATAL: Android NDK directory not found at $NDK_CONTAINER" >&2
  exit 1
fi

NDK_VERSION="$(ls -1 "$NDK_CONTAINER" | sort -V | tail -n 1)"
if [[ -z "$NDK_VERSION" ]]; then
  echo "FATAL: No Android NDK version installed in $NDK_CONTAINER" >&2
  exit 1
fi

NDK_ROOT="$NDK_CONTAINER/$NDK_VERSION"
TOOLCHAIN_BIN="$NDK_ROOT/toolchains/llvm/prebuilt/darwin-x86_64/bin"
CLANGXX="$TOOLCHAIN_BIN/aarch64-linux-android31-clang++"
CLANG="$TOOLCHAIN_BIN/aarch64-linux-android31-clang"
BARE_CLANG="$TOOLCHAIN_BIN/clang"
LD_LLD="$TOOLCHAIN_BIN/ld.lld"
LLVM_OBJCOPY="$TOOLCHAIN_BIN/llvm-objcopy"
LLVM_OBJDUMP="$TOOLCHAIN_BIN/llvm-objdump"
LLVM_STRIP="$TOOLCHAIN_BIN/llvm-strip"

for req in "$CLANGXX" "$CLANG" "$BARE_CLANG" "$LD_LLD" "$LLVM_OBJCOPY" "$LLVM_OBJDUMP" "$LLVM_STRIP"; do
  if [[ ! -x "$req" ]]; then
    echo "FATAL: Missing NDK toolchain executable at $req" >&2
    exit 1
  fi
done

OUT_DIR="$SCRIPT_DIR/build/arm64-v8a"
STUB_DIR="$(mktemp -d)"
trap 'rm -rf "$STUB_DIR"' EXIT
mkdir -p "$OUT_DIR"

COMMON_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -fno-ident -fno-exceptions -fno-rtti -fPIE -Wl,--build-id=md5 -Wl,-z,max-page-size=65536 -static-libstdc++)
SHARED_FLAGS=(-std=c++20 -O2 -Wall -Wextra -Werror -fno-ident -fno-exceptions -fno-rtti -fPIC -shared -fvisibility=hidden -fvisibility-inlines-hidden -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--build-id=md5 -Wl,-z,max-page-size=65536 -static-libstdc++)

echo "[GuestNative] Generating neutral-named SONAME linker DT_NEEDED stubs for real vendor EGL/GLESv2 (Adreno + Mali)..."
printf 'void __maddroid_real_gles_anchor(void) {}\n' > "$STUB_DIR/gles_stub.c"
printf 'void __maddroid_real_egl_anchor(void) {}\n' > "$STUB_DIR/egl_stub.c"
"$CLANG" -shared -fPIC -Wl,-soname,libGLESv2_qti_hw00.so "$STUB_DIR/gles_stub.c" -o "$STUB_DIR/libGLESv2_qti_hw00.so"
"$CLANG" -shared -fPIC -Wl,-soname,libEGL_qti_hw00.so "$STUB_DIR/egl_stub.c" -o "$STUB_DIR/libEGL_qti_hw00.so"
"$CLANG" -shared -fPIC -Wl,-soname,libGLESv2_mali_hw00.so "$STUB_DIR/gles_stub.c" -o "$STUB_DIR/libGLESv2_mali_hw00.so"
"$CLANG" -shared -fPIC -Wl,-soname,libEGL_mali_hw00.so "$STUB_DIR/egl_stub.c" -o "$STUB_DIR/libEGL_mali_hw00.so"

echo "[GuestNative] Building maddroid-stealthd (arm64-v8a)..."
"$CLANGXX" "${COMMON_FLAGS[@]}" -pie \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/stealthd/fs_utils.cpp" \
  "$SCRIPT_DIR/stealthd/build_prop_synchronizer.cpp" \
  "$SCRIPT_DIR/stealthd/device_pipe_cloaker.cpp" \
  "$SCRIPT_DIR/stealthd/hal_binary_hardener.cpp" \
  "$SCRIPT_DIR/stealthd/kernel_module_patcher.cpp" \
  "$SCRIPT_DIR/stealthd/sysfs_hardware_spoofer.cpp" \
  "$SCRIPT_DIR/stealthd/network_mac_spoofer.cpp" \
  "$SCRIPT_DIR/stealthd/fs_overlay_installer.cpp" \
  "$SCRIPT_DIR/stealthd/main.cpp" \
  -o "$OUT_DIR/maddroid-stealthd"

echo "[GuestNative] Building maddroid-audit (arm64-v8a)..."
"$CLANGXX" "${COMMON_FLAGS[@]}" -pie \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/audit/maddroid_audit.cpp" \
  -ldl \
  -o "$OUT_DIR/maddroid-audit"

echo "[GuestNative] Building maddroid-wifi-radios (arm64-v8a, kernel HWSIM permanent MAC)..."
"$CLANGXX" "${COMMON_FLAGS[@]}" -pie \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/wifi_radios/maddroid_wifi_radios.cpp" \
  -llog \
  -o "$OUT_DIR/maddroid-wifi-radios"

echo "[GuestNative] Building maddroid-wifi-router (arm64-v8a, isolated-netns 5GHz AP + NAT + DHCP/DNS)..."
"$CLANGXX" "${COMMON_FLAGS[@]}" -pie \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/wifi_router/maddroid_wifi_router.cpp" \
  -llog \
  -o "$OUT_DIR/maddroid-wifi-router"

echo "[GuestNative] Building maddroid-bt-vhci (arm64-v8a, profile OEM Bluetooth BD_ADDR)..."
"$CLANGXX" "${COMMON_FLAGS[@]}" -pie \
  "$SCRIPT_DIR/bt_vhci/maddroid_bt_vhci.cpp" \
  -llog \
  -o "$OUT_DIR/maddroid-bt-vhci"

echo "[GuestNative] Building libmaddroid_ril_proxy.so (arm64-v8a, SONAME libqti-ril-service2.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/ril_proxy/ril_at_rewriter.cpp" \
  "$SCRIPT_DIR/ril_proxy/elf_got_patcher.cpp" \
  "$SCRIPT_DIR/ril_proxy/ril_proxy_main.cpp" \
  -Wl,-soname,libqti-ril-service2.so \
  -ldl -llog \
  -o "$OUT_DIR/libmaddroid_ril_proxy.so"

echo "[GuestNative] Building libmaddroid_sensors_proxy.so (arm64-v8a, SONAME android.hardware.sensors@2.1-impl.qti.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/sensors_proxy/sensors_proxy.cpp" \
  -Wl,-soname,android.hardware.sensors@2.1-impl.qti.so \
  -ldl -llog \
  -o "$OUT_DIR/libmaddroid_sensors_proxy.so"

echo "[GuestNative] Building libGLESv2_maddroid_proxy.so (arm64-v8a, SONAME libGLESv2_adreno.so -> libGLESv2_qti_hw00.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/gles_proxy/glesv2_proxy.cpp" \
  -Wl,-soname,libGLESv2_adreno.so \
  -Wl,--no-as-needed -L"$STUB_DIR" -lGLESv2_qti_hw00 \
  -ldl \
  -o "$OUT_DIR/libGLESv2_maddroid_proxy.so"

echo "[GuestNative] Building libEGL_maddroid_proxy.so (arm64-v8a, SONAME libEGL_adreno.so -> libEGL_qti_hw00.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/egl_proxy/egl_proxy.cpp" \
  -Wl,-soname,libEGL_adreno.so \
  -Wl,--no-as-needed -L"$STUB_DIR" -lEGL_qti_hw00 \
  -ldl \
  -o "$OUT_DIR/libEGL_maddroid_proxy.so"

echo "[GuestNative] Building libvulkan_maddroid_hal.so (arm64-v8a, SONAME vulkan.adreno.so -> vulkan.qti_hw.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/vulkan_hal/vulkan_hal_proxy.cpp" \
  -Wl,-soname,vulkan.adreno.so \
  -ldl \
  -o "$OUT_DIR/libvulkan_maddroid_hal.so"

echo "[GuestNative] Building Mali GPU proxies (arm64-v8a, libGLESv2_mali / libEGL_mali / vulkan.mali)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" -DMADDROID_MALI_HAL \
  "$SCRIPT_DIR/gles_proxy/glesv2_proxy.cpp" \
  -Wl,-soname,libGLESv2_mali.so \
  -Wl,--no-as-needed -L"$STUB_DIR" -lGLESv2_mali_hw00 \
  -ldl \
  -o "$OUT_DIR/libGLESv2_maddroid_mali_proxy.so"
"$CLANGXX" "${SHARED_FLAGS[@]}" -DMADDROID_MALI_HAL \
  "$SCRIPT_DIR/egl_proxy/egl_proxy.cpp" \
  -Wl,-soname,libEGL_mali.so \
  -Wl,--no-as-needed -L"$STUB_DIR" -lEGL_mali_hw00 \
  -ldl \
  -o "$OUT_DIR/libEGL_maddroid_mali_proxy.so"
"$CLANGXX" "${SHARED_FLAGS[@]}" -DMADDROID_MALI_HAL \
  "$SCRIPT_DIR/vulkan_hal/vulkan_hal_proxy.cpp" \
  -Wl,-soname,vulkan.mali.so \
  -ldl \
  -o "$OUT_DIR/libvulkan_maddroid_mali_hal.so"

echo "[GuestNative] Building libVkLayer_maddroid_spoof.so (arm64-v8a)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/vk_layer/vk_layer_maddroid_spoof.cpp" \
  -o "$OUT_DIR/libVkLayer_maddroid_spoof.so"

echo "[GuestNative] Building libgralloc_minigbm_bridge.so (arm64-v8a, SONAME gralloc.default.so)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/gralloc_minigbm_bridge/gralloc_default_minigbm.cpp" \
  -Wl,-soname,gralloc.default.so \
  -llog -ldl \
  -o "$OUT_DIR/libgralloc_minigbm_bridge.so"

echo "[GuestNative] Building libhw_compat.so (arm64-v8a, vendor ABI compat shim for Gralloc5/Composer3)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/gralloc_minigbm_bridge/api36_compat.cpp" \
  -Wl,-soname,libhw_compat.so \
  -Wl,--no-as-needed -lnativewindow -lbinder_ndk \
  -o "$OUT_DIR/libhw_compat.so"
rm -f "$OUT_DIR/libapi36_cmp.so"

echo "[GuestNative] Building libsp_mali.so & libsp_qti.so (arm64-v8a, vendor-clean standalone sensors transport shims)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" -DMADDROID_MALI_HAL \
  "$SCRIPT_DIR/sensors_proxy/sensors_pipe_shim.cpp" \
  -Wl,-soname,libsp.so \
  -Wl,--no-as-needed -ldl -llog \
  -o "$OUT_DIR/libsp_mali.so"
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/sensors_proxy/sensors_pipe_shim.cpp" \
  -Wl,-soname,libsp.so \
  -Wl,--no-as-needed -ldl -llog \
  -o "$OUT_DIR/libsp_qti.so"
cp "$OUT_DIR/libsp_qti.so" "$OUT_DIR/libsp.so"

echo "[GuestNative] Building libEGL_maddroid_shim.so (arm64-v8a)..."
"$CLANGXX" "${SHARED_FLAGS[@]}" \
  "$SCRIPT_DIR/common/json_kv.cpp" \
  "$SCRIPT_DIR/egl_shim/egl_gles_spoof.cpp" \
  -ldl \
  -o "$OUT_DIR/libEGL_maddroid_shim.so"

"$LLVM_STRIP" --strip-unneeded --remove-section=.comment \
  "$OUT_DIR/maddroid-stealthd" \
  "$OUT_DIR/maddroid-audit" \
  "$OUT_DIR/maddroid-wifi-radios" \
  "$OUT_DIR/maddroid-wifi-router" \
  "$OUT_DIR/maddroid-bt-vhci" \
  "$OUT_DIR/libmaddroid_ril_proxy.so" \
  "$OUT_DIR/libmaddroid_sensors_proxy.so" \
  "$OUT_DIR/libGLESv2_maddroid_proxy.so" \
  "$OUT_DIR/libEGL_maddroid_proxy.so" \
  "$OUT_DIR/libvulkan_maddroid_hal.so" \
  "$OUT_DIR/libGLESv2_maddroid_mali_proxy.so" \
  "$OUT_DIR/libEGL_maddroid_mali_proxy.so" \
  "$OUT_DIR/libvulkan_maddroid_mali_hal.so" \
  "$OUT_DIR/libVkLayer_maddroid_spoof.so" \
  "$OUT_DIR/libgralloc_minigbm_bridge.so" \
  "$OUT_DIR/libhw_compat.so" \
  "$OUT_DIR/libsp.so" \
  "$OUT_DIR/libsp_mali.so" \
  "$OUT_DIR/libsp_qti.so" \
  "$OUT_DIR/libEGL_maddroid_shim.so"

cp "$SCRIPT_DIR/vk_layer/VkLayer_maddroid_spoof.json" "$OUT_DIR/VkLayer_maddroid_spoof.json"
if [[ -f "$SCRIPT_DIR/prebuilt/arm64-v8a/magiskinit" && -f "$SCRIPT_DIR/prebuilt/arm64-v8a/magisk64.xz" ]]; then
  cp "$SCRIPT_DIR/prebuilt/arm64-v8a/magiskinit" "$OUT_DIR/magiskinit"
  cp "$SCRIPT_DIR/prebuilt/arm64-v8a/magisk64.xz" "$OUT_DIR/magisk64.xz"
  chmod 755 "$OUT_DIR/magiskinit"
  chmod 644 "$OUT_DIR/magisk64.xz"
fi
if [[ -f "$SCRIPT_DIR/prebuilt/arm64-v8a/magiskpolicy" ]]; then
  cp "$SCRIPT_DIR/prebuilt/arm64-v8a/magiskpolicy" "$OUT_DIR/magiskpolicy"
  chmod 755 "$OUT_DIR/magiskpolicy"
fi
if [[ -f "$SCRIPT_DIR/prebuilt/arm64-v8a/maddroid-wifi-ap" ]]; then
  cp "$SCRIPT_DIR/prebuilt/arm64-v8a/maddroid-wifi-ap" "$OUT_DIR/maddroid-wifi-ap"
  chmod 755 "$OUT_DIR/maddroid-wifi-ap"
fi
chmod +x "$SCRIPT_DIR/rro_overlay/build_rro_overlay.sh"
"$SCRIPT_DIR/rro_overlay/build_rro_overlay.sh" "$OUT_DIR/MadDroidRealPhoneOverlay.apk"
chmod +x "$SCRIPT_DIR/wifi_rro_overlay/build_wifi_rro_overlay.sh"
"$SCRIPT_DIR/wifi_rro_overlay/build_wifi_rro_overlay.sh" "$OUT_DIR/WifiResOverlay.apk"

echo "[GuestNative] Building kernel_profile_stub.bin (ARM64 freestanding GKI 6.1 hardware-profile cave payload)..."
"$BARE_CLANG" -target aarch64-none-elf -march=armv8.5-a \
  -ffreestanding -fno-builtin -fno-pic -fno-pie -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -mgeneral-regs-only -ffixed-x18 -O2 -Wall -Wextra -Werror \
  -c "$SCRIPT_DIR/kernel_profile/profile_handlers.c" \
  -o "$STUB_DIR/profile_handlers.o"
"$BARE_CLANG" -target aarch64-none-elf -march=armv8.5-a \
  -c "$SCRIPT_DIR/kernel_profile/profile_trampolines.S" \
  -o "$STUB_DIR/profile_trampolines.o"
"$LD_LLD" -static -nostdlib --gc-sections -z max-page-size=4096 \
  -T "$SCRIPT_DIR/kernel_profile/profile.ld" \
  "$STUB_DIR/profile_trampolines.o" \
  "$STUB_DIR/profile_handlers.o" \
  -o "$STUB_DIR/kernel_profile_stub.elf"
"$LLVM_OBJCOPY" -O binary "$STUB_DIR/kernel_profile_stub.elf" "$OUT_DIR/kernel_profile_stub.bin"

# Verify strict kernel-mode ABI safety: ZERO FP/SIMD instructions, ZERO x18 usage inside C code, ZERO dynamic relocations
FORBIDDEN_OPS="$("$LLVM_OBJDUMP" -d "$STUB_DIR/profile_handlers.o" | awk -F'\t' 'NF >= 3 {print $3}' | grep -E '\b([vqdsh][0-9]+|x18|w18)\b' || true)"
if [[ -n "$FORBIDDEN_OPS" ]]; then
  echo "FATAL: kernel_profile_stub C handler emitted forbidden FP/SIMD or x18 register usage!" >&2
  echo "$FORBIDDEN_OPS" >&2
  exit 1
fi
if "$LLVM_OBJDUMP" -h "$STUB_DIR/kernel_profile_stub.elf" | grep -E '\.(got|plt|rela|dynamic)' >/dev/null; then
  echo "FATAL: kernel_profile_stub ELF contains forbidden relocation/GOT/PLT sections!" >&2
  exit 1
fi

echo "[GuestNative] Build succeeded:"
ls -lh "$OUT_DIR"
