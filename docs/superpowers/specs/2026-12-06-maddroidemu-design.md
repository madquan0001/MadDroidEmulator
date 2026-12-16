# MadDroidEmu — Tài Liệu Thiết Kế Kiến Trúc (Deep Device Fidelity Android Emulator cho macOS Apple Silicon)

- **Ngày tạo**: 2026-12-06
- **Nền tảng mục tiêu**: macOS Apple Silicon (`arm64`, macOS 15+, Swift 6.3, Metal 3, Hypervisor.framework)
- **Tham chiếu phân tích REA**: MuMuPlayer Pro v1.10.4 (`/Applications/MuMuPlayer Pro.app`)
- **Mục tiêu cốt lõi**: Giả lập thiết bị Android thực thụ (Samsung Galaxy S24 Ultra, Xiaomi 14 Pro, Sony Xperia 1 V, Google Pixel 8 Pro...) với tính nhất quán tuyệt đối xuyên suốt 7 tầng từ phần cứng/kernel/procfs/GPU đến properties/telephony/sensors/anti-emulator stealth.

---

## 1. Nguyên Tắc Kỹ Thuật Bắt Buộc (Non-Negotiable Rules)

1. **SOLID & Clean Modular Architecture**:
   - Tách thành các module SwiftPM độc lập (`MadDroidDomain`, `MadDroidLocalization`, `MadDroidProfile`, `MadDroidInput`, `MadDroidStealth`, `MadDroidInfrastructure`, `MadDroidRenderer`, `MadDroidUI`, `MadDroidCLI`, `MadDroidApp`) và khối native Android ARM64 (`GuestNative`).
   - Mỗi file đảm nhiệm duy nhất một trách nhiệm rõ ràng (SRP). Không nhồi nhét nhiều thành phần khác trách nhiệm vào cùng một file.
   - Mọi tầng cao phụ thuộc vào protocol (`Ports`) trong `MadDroidDomain` (DIP).
2. **Enum-First, Zero Hardcode**:
   - Mọi hằng số phân loại (hãng, SoC, GPU, trạng thái VM, ngôn ngữ, mức stealth, loại cảm biến, lệnh CLI, mã lỗi, khóa i18n) sử dụng strongly-typed `enum`.
   - Toàn bộ thông số thiết bị, bản dịch ngôn ngữ và keymap nằm ở file JSON độc lập dưới `Resources/`.
3. **Strict i18n (Multi-language, Zero Hardtext)**:
   - Mỗi ngôn ngữ một file JSON riêng (`Resources/Localizations/vi.json`, `en.json`, `ja.json`).
   - Mọi chuỗi hiển thị đi qua `LocalizationKey` enum + `LocalizationProviding`.
   - Unit test bắt buộc xác minh 100% tập khóa của `LocalizationKey` tồn tại đầy đủ ở mọi ngôn ngữ.
4. **Fail-Fast, Zero Fallback, Zero Mock-Masking**:
   - Tuyệt đối không dùng fallback `??` / `||` để che giấu lỗi thiếu cấu hình, thiếu key i18n, thiếu binary SDK/NDK hay dữ liệu JSON sai định dạng.
   - Mọi sai lệch đều ném `MadDroidError` có mã lỗi và ngữ cảnh chính xác ngay lập tức.

---

## 2. Kiến Trúc Tổng Thể

```text
MadDroidApp / MadDroidCLI
    ├── MadDroidUI (SwiftUI + AppKit, @Observable MVVM)
    │       └── MadDroidRenderer (Metal MTKView + CAMetalLayer + Triple-Buffered Ring)
    ├── MadDroidInput (CoordinateMapper, TouchSlotAllocator, Dpad, MouseAim, Macro)
    ├── MadDroidStealth (PayloadGenerator, GuestDeployer, DeviceFidelityAuditor)
    │       └── GuestNative (NDK arm64 C++20: maddroid-stealthd, VkLayer, EGLShim, maddroid-audit)
    ├── MadDroidProfile (Atomic 7-layer Profile Repository, Validator, TAC Luhn IMEI, OUI MAC, Serial)
    ├── MadDroidLocalization (Strict per-language JSON catalogs: vi, en, ja)
    └── MadDroidInfrastructure (BundleStore, QCow2DiskManager, AOSPHeadlessHypervisorEngine,
                                ADBGuestBridge, EmulatorConsoleClient, LiveSensorBatterySimulator,
                                LocalHTTPControlServer)
                └── MadDroidDomain (Entities, Enums, Errors, Ports)
```

---

## 3. Thiết Kế Deep Device Fidelity 7 Tầng (Chuẩn Samsung Galaxy S24 Ultra `SM-S928B`)

| Tầng | Phạm vi kiểm soát | Cơ chế triển khai trong MadDroidEmu |
| :--- | :--- | :--- |
| **1. Kernel / Procfs / Sysfs** | `/proc/cpuinfo`, `/proc/version`, `/proc/cmdline`, `/sys/class/power_supply/battery`, input device names | `maddroid-stealthd` sinh & bind-mount/apply profile Snapdragon 8 Gen 3 (1x Cortex-X4 + 3x A720 + 2x A720 + 2x A520, Qualcomm implementer/part, `Hardware: Qualcomm Technologies, Inc. Pineapple`), ẩn `goldfish`/`ranchu`/`qemu`. Sẵn đường nâng cấp Custom GKI Kernel ở Chặng 2. |
| **2. Multi-Partition Build Props** | `system`, `vendor`, `product`, `odm`, `system_ext`, `bootimage` + OEM (`ro.csc.*`, `ro.build.PDA`, `ro.miui.*`, `ro.semc.*`) | `StealthPayloadGenerator` xuất bộ prop đồng bộ chéo, `DeviceProfileValidator` chặn mọi profile lệch giữa brand/model/fingerprint/SoC/GPU ngay khi load. |
| **3. Graphics (GLES + Vulkan)** | `GL_VENDOR`, `GL_RENDERER`, `GL_VERSION` + `VkPhysicalDeviceProperties` (`vendorID`, `deviceID`, `deviceName`, `driverVersion`) | `libVkLayer_maddroid_spoof.so` (Vulkan Layer chuẩn Khronos) + `libEGL_maddroid_shim.so` đọc chung `gpu_spoof.json` để GLES và Vulkan báo cùng 1 GPU thật (`Qualcomm` `0x5143` / `Adreno (TM) 750`). |
| **4. Identity & Telephony** | IMEI, MAC Wi-Fi/BT, Serial, IMSI, ICCID, Carrier, Android ID, SSAID, GSF | `LuhnIMEIGenerator` dùng đúng 8-digit TAC thật của model (`35481296` cho SM-S928B...), `OUIMACAddressGenerator` dùng IEEE OUI thật của hãng, `OEMSerialNumberGenerator` sinh đúng quy tắc serial từng OEM, lưu bền vững per-VM trong `identity.json`. |
| **5. Hardware Sống (Sensors & Battery)** | Accelerometer, Gyroscope, Magnetometer, Light, Proximity, Barometer, Battery | `LiveSensorBatterySimulator` phát dữ liệu cảm biến có Gaussian micro-jitter theo đúng sigma từng cảm biến thật (`lsm6dso`, `ak09918`...) và trạng thái pin/nhiệt độ thực tế qua `EmulatorConsoleClient`. |
| **6. System Features & Anti-Detection** | `android.hardware.*`, S-Pen/NFC/UWB, ẩn `adb_enabled`/`debuggable`/`su` | Khai báo permission XML theo profile, tắt/ẩn dấu hiệu debug khi bật `StealthLevel.deepHardware` / `.paranoidKernel`. |
| **7. Audit & Attestation Boundary** | Tự động chấm điểm mọi vector chống giả lập | `maddroid-audit` (C++20 arm64) quét trực tiếp trong guest xuất báo cáo JSON có phân loại `pass`/`warning`/`criticalFail`. Ghi rõ giới hạn phần cứng: `MEETS_STRONG_INTEGRITY` và Widevine L1 yêu cầu Keybox phần cứng OEM nạp ngoài. |

---

## 4. Định Dạng Bundle `.maddroid` & IPC

- Mỗi máy ảo là thư mục `<storageRoot>/<vm-id>.maddroid/`:
  - `config.json`: `VirtualMachineConfig` (profile ID, CPU, RAM, DPI, StealthLevel, GraphicsMode, ports).
  - `identity.json`: `DeviceIdentity` (IMEI, MAC, Serial, IMSI, ICCID, Android ID cố định per-VM).
  - `avd/`: cấu hình AVD & đĩa thin/CoW (`userdata-qemu.img.qcow2`, `config.ini`).
  - `stealth/`: payload sinh sẵn (`props.env`, `cpuinfo.fake`, `version.fake`, `cmdline.fake`, `gpu_spoof.json`, `features.xml`).
  - `shared/`: thư mục chia sẻ host ↔ guest.
  - `logs/`: log khởi chạy, kernel/console và báo cáo audit.
- **Local HTTP Control API (`127.0.0.1:<port>`)**:
  - `GET /api/v1/health`
  - `GET /api/v1/profiles`
  - `GET /api/v1/vms`
  - `POST /api/v1/vms`
  - `POST /api/v1/vms/{id}/start`
  - `POST /api/v1/vms/{id}/stop`
  - `POST /api/v1/vms/{id}/audit`
