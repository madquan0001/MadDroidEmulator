# MadDroidEmu — Thiết Kế Chặng 2: Kernel-Space Stealth, DTB, Early-Init Ramdisk & Custom QEMU HVF

- **Ngày tạo**: 2026-12-06
- **Tiếp nối**: [2026-12-06-maddroidemu-design.md](file:///Users/fradsa/Project/MadCodeLabProject/Common/MadDroidEmulator/docs/superpowers/specs/2026-12-06-maddroidemu-design.md)
- **Mục tiêu Chặng 2**: Đưa độ chân thực thiết bị từ tầng userspace xuống **tầng Bootloader / Device Tree / Linux Kernel / Early-Init Ramdisk / Hypervisor QMP**, để các kiểm tra bằng direct syscall không cần root cũng thu được phần cứng khớp tuyệt đối với máy thật (Samsung Galaxy S24 Ultra, Xiaomi 14 Pro, Sony Xperia 1 V, Google Pixel 8 Pro).

---

## 1. Bốn Trụ Cột Kỹ Thuật Của Chặng 2

1. **Device Tree Blob (`.dts` → `.dtb`)**:
   - Sinh cấu trúc FDT ARM64 mang các thuộc tính `/chosen/maddroid,*` (`soc-hardware`, `kernel-release`, `kernel-version`, `clean-cmdline`, `touch-name`, `serial`, `verifiedbootstate=green`, `vbmeta-device-state=locked`).
   - Biên dịch bằng `/opt/homebrew/bin/dtc` thật và xác thực FDT header magic `0xD00DFEED`.
2. **GKI ARM64 Kernel Stealth (2 tầng)**:
   - **Tầng Per-VM Binary-Safe GKI Patch (`GKIKernelBinaryPatcher`)**: Giải nén `kernel-ranchu` (GKI `Image.gz`), xác thực ARM64 header magic `0x644D5241` tại offset `0x38`, vá in-place chuỗi banner/release trong giới hạn slot nghiêm ngặt (giữ nguyên 100% KMI/ABI cho toàn bộ `.ko` modules), nén lại `Image.gz` + xuất manifest SHA-256.
   - **Tầng Full Source GKI Kernel Patchset (`KernelBuild/`)**: Bộ 5 patch nguồn Linux GKI (`cpuinfo.c`, `version.c`/`cmdline.c`/`sys.c`, `virtio_input.c`/`evdev.c`, `pci/proc.c`/`proc/mounts`, `power_supply_sysfs.c`) kèm `Dockerfile.gki-builder` và `build_stealth_kernel.sh`.
3. **Early-Init Stealth Ramdisk (`StealthRamdiskBuilder`)**:
   - Đóng gói `/overlay.d/init.maddroid.rc`, 4 binary ELF arm64 (`maddroid-stealthd`, `maddroid-audit`, `libVkLayer_maddroid_spoof.so`, `libEGL_maddroid_shim.so`) và toàn bộ 7 file payload vào một cpio `newc` nén `lz4 -l -9` (LZ4 legacy frame `0x184C2102`) nối tiếp sau `ramdisk.img` gốc.
   - Chạy ngay tại sự kiện `on early-init` và `on post-fs-data` **trước khi `zygote` khởi chạy**.
4. **Custom QEMU HVF Backend + QMP Control + Keybox XML Validator**:
   - `CustomQemuHVFEngine`: Thực thi trực tiếp `qemu-system-aarch64` Apple Silicon HVF với `-dtb`, `-kernel`, `-initrd`, `virtio-scsi-pci` (`discard=unmap`), `virtio-9p`, `virtio-balloon-pci` và `QMPControlClient` qua Unix domain socket.
   - `KeyboxXMLValidator`: Kiểm định nghiêm ngặt schema `<AndroidAttestation><Keybox>` cho người dùng có keybox phần cứng OEM nạp ngoài.
   - `HypervisorEngineRouter`: Định tuyến rõ ràng theo `HypervisorBackendKind` enum, không fallback im lặng.
