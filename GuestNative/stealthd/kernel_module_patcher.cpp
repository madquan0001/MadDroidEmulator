#include "kernel_module_patcher.hpp"
#include "fs_utils.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace maddroid {
namespace {

constexpr const char* kVirtioInputKOPath = "/vendor/lib/modules/virtio_input.ko";
constexpr const char* kGoldfishBatteryKOPath = "/vendor/lib/modules/goldfish_battery.ko";

constexpr uint32_t kRelocAArch64Jump26 = 282;  // R_AARCH64_JUMP26
constexpr uint32_t kRelocAArch64Call26 = 283;  // R_AARCH64_CALL26

// Verified BTI-safe ARM64 stub for virtio_input.ko (hooks bl input_register_device):
// - Rejects "qwerty2" (-ENODEV) so no fake internal QWERTY ALPHAKEY keyboard exists
//   (real platform gpio-keys/input0 already handles Power/Volume keys cleanly!).
// - Rejects "virtio_input_multi_touch_2..11" & "virtio_input_rotary" (-ENODEV).
// - Rewrites "virtio_input_multi_touch_1" -> profile touchDeviceName (words 13..20)
//   and idev->id = { I2C(0x0018), profile touchVendorID (word 23), 0x1001, 0x0100 }.
// - Word 27 (index 27) is `b 0` relocated via R_AARCH64_JUMP26 -> input_register_device.
constexpr std::array<uint32_t, 30> kVirtioInputStubTemplate = {
    0xd503245fu, 0xf9400009u, 0xb4000329u, 0x3940012au, 0x7101c55fu, 0x540002e0u,
    0x7101d95fu, 0x54000281u, 0x3940652bu, 0x7100c57fu, 0x54000241u, 0x3940692cu,
    0x3500020cu, 0xd28cae6bu, 0xf2abec6bu, 0xf2cdee8bu, 0xf2ec6eabu, 0xd28e6d0cu,
    0xf2ae4c6cu, 0xf2ccacacu, 0xf2e00dccu, 0xa900312bu, 0xd280030bu, 0xf2a09d0bu,
    0xf2c2002bu, 0xf2e0200bu, 0xf9000c0bu, 0x14000000u, 0x12800240u, 0xd65f03c0u,
};

// Verified BTI-safe ARM64 leaf stub for goldfish_battery.ko (hooks `mov w9, w0` after `bl readl`
// inside goldfish_battery_get_property). Reads callee-saved `w20` (enum power_supply_property psp)
// and live `cntvct_el0`:
// - w20 == 12 (0x0c, VOLTAGE_NOW): live varying uV around profile nominal voltage
// - w20 == 52 (0x34, TEMP): live varying tenths C
// - w20 == 28 (0x1c, CHARGE_COUNTER): live draining uAh from 82% of profile capacity
// - w20 == 17/18 (0x11/0x12, CURRENT_NOW/AVG): live varying -312..-343 mA
// - w20 == 24 (0x18, CHARGE_FULL): profile capacityMah * 1000 uAh
constexpr std::array<uint32_t, 41> kGoldfishBatteryStubTemplate = {
    0xd503245fu, 0x2a0003e9u, 0xd53be04bu, 0x7100329fu, 0x54000180u, 0x7100d29fu,
    0x54000200u, 0x7100729fu, 0x54000220u, 0x7100469fu, 0x540002a0u, 0x71004a9fu,
    0x54000260u, 0x7100629fu, 0x54000300u, 0xd65f03c0u, 0x5319716cu, 0x52807d0du,
    0x52969509u, 0x72a007e9u, 0x1b0d2589u, 0xd65f03c0u, 0x531b716cu, 0x1104a189u,
    0xd65f03c0u, 0x53187d6cu, 0x52800f0du, 0x5291f209u, 0x72a007c9u, 0x1b0da589u,
    0xd65f03c0u, 0x5318716cu, 0x52807d0du, 0x52985809u, 0x72a00089u, 0x1b0d2589u,
    0x4b0903e9u, 0xd65f03c0u, 0x52896809u, 0x72a00989u, 0xd65f03c0u,
};

uint32_t encodeMovz64(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0xd2800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 31u);
}

uint32_t encodeMovk64(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0xf2800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 31u);
}

uint32_t encodeMovz32(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0x52800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 31u);
}

uint32_t encodeMovk32(uint32_t rd, uint16_t imm16, uint32_t hw) {
    return 0x72800000u | (hw << 21) | (static_cast<uint32_t>(imm16) << 5) | (rd & 31u);
}

std::array<uint32_t, 30> buildProfileVirtioInputStub(const KernelModulePatchConfig& cfg) {
    auto stub = kVirtioInputStubTemplate;

    char nameBytes[16] = {0};
    const size_t copyLen = std::min<size_t>(cfg.touchDeviceName.size(), 15);
    if (copyLen > 0) {
        std::memcpy(nameBytes, cfg.touchDeviceName.data(), copyLen);
    } else {
        std::memcpy(nameBytes, "sec_touchscreen", 15);
    }

    uint64_t lo = 0;
    uint64_t hi = 0;
    std::memcpy(&lo, nameBytes, 8);
    std::memcpy(&hi, nameBytes + 8, 8);

    // Words 13..16: x11 = lo; Words 17..20: x12 = hi
    stub[13] = encodeMovz64(11, static_cast<uint16_t>(lo & 0xFFFFu), 0);
    stub[14] = encodeMovk64(11, static_cast<uint16_t>((lo >> 16) & 0xFFFFu), 1);
    stub[15] = encodeMovk64(11, static_cast<uint16_t>((lo >> 32) & 0xFFFFu), 2);
    stub[16] = encodeMovk64(11, static_cast<uint16_t>((lo >> 48) & 0xFFFFu), 3);
    stub[17] = encodeMovz64(12, static_cast<uint16_t>(hi & 0xFFFFu), 0);
    stub[18] = encodeMovk64(12, static_cast<uint16_t>((hi >> 16) & 0xFFFFu), 1);
    stub[19] = encodeMovk64(12, static_cast<uint16_t>((hi >> 32) & 0xFFFFu), 2);
    stub[20] = encodeMovk64(12, static_cast<uint16_t>((hi >> 48) & 0xFFFFu), 3);

    // Word 23: idev->id.vendor (lsl #16 in x11)
    stub[23] = encodeMovk64(11, cfg.touchVendorID, 1);
    return stub;
}

std::array<uint32_t, 41> buildProfileGoldfishBatteryStub(const KernelModulePatchConfig& cfg) {
    auto stub = kGoldfishBatteryStubTemplate;

    const uint32_t capMah = (cfg.batteryCapacityMah >= 2000 && cfg.batteryCapacityMah <= 10000)
        ? cfg.batteryCapacityMah
        : 5000u;
    const uint32_t chargeFullUah = capMah * 1000u;
    const uint32_t chargeCounterBaseUah = (chargeFullUah * 82u) / 100u;
    const uint32_t baseVoltageUv = (cfg.batteryNominalMv >= 3600 && cfg.batteryNominalMv <= 4450)
        ? (cfg.batteryNominalMv - 10u) * 1000u
        : 4175000u;

    // Words 18..19: w9 = baseVoltageUv
    stub[18] = encodeMovz32(9, static_cast<uint16_t>(baseVoltageUv & 0xFFFFu), 0);
    stub[19] = encodeMovk32(9, static_cast<uint16_t>((baseVoltageUv >> 16) & 0xFFFFu), 1);

    // Words 27..28: w9 = chargeCounterBaseUah
    stub[27] = encodeMovz32(9, static_cast<uint16_t>(chargeCounterBaseUah & 0xFFFFu), 0);
    stub[28] = encodeMovk32(9, static_cast<uint16_t>((chargeCounterBaseUah >> 16) & 0xFFFFu), 1);

    // Words 38..39: w9 = chargeFullUah
    stub[38] = encodeMovz32(9, static_cast<uint16_t>(chargeFullUah & 0xFFFFu), 0);
    stub[39] = encodeMovk32(9, static_cast<uint16_t>((chargeFullUah >> 16) & 0xFFFFu), 1);

    return stub;
}

bool readBinaryFile(const std::string& path, std::vector<uint8_t>& out, std::string& error) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        error = "Cannot open kernel module " + path;
        return false;
    }
    const std::streamsize sz = in.tellg();
    if (sz < static_cast<std::streamsize>(sizeof(Elf64_Ehdr))) {
        error = "Kernel module too small: " + path;
        return false;
    }
    in.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(sz));
    if (!in.read(reinterpret_cast<char*>(out.data()), sz)) {
        error = "Failed reading kernel module " + path;
        return false;
    }
    return true;
}

struct RelocatableELFView {
    Elf64_Ehdr* ehdr = nullptr;
    Elf64_Shdr* shdrs = nullptr;
    const char* shstrtab = nullptr;
    size_t shstrSize = 0;
    int textIdx = -1;
    int relaTextIdx = -1;
    int symtabIdx = -1;
    int strtabIdx = -1;
};

bool parseRelocatableELF(std::vector<uint8_t>& buf, RelocatableELFView& view, std::string& error) {
    if (buf.size() < sizeof(Elf64_Ehdr)) {
        error = "ELF buffer smaller than Elf64_Ehdr";
        return false;
    }
    auto* ehdr = reinterpret_cast<Elf64_Ehdr*>(buf.data());
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 || ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr->e_ident[EI_MAG2] != ELFMAG2 || ehdr->e_ident[EI_MAG3] != ELFMAG3 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS64 || ehdr->e_type != ET_REL ||
        ehdr->e_machine != EM_AARCH64) {
        error = "Unsupported ELF header (expected 64-bit AArch64 ET_REL)";
        return false;
    }
    const size_t shTableEnd = static_cast<size_t>(ehdr->e_shoff) +
                              static_cast<size_t>(ehdr->e_shnum) * sizeof(Elf64_Shdr);
    if (ehdr->e_shoff == 0 || shTableEnd > buf.size() || ehdr->e_shstrndx >= ehdr->e_shnum) {
        error = "Invalid ELF section header table bounds";
        return false;
    }
    auto* shdrs = reinterpret_cast<Elf64_Shdr*>(buf.data() + ehdr->e_shoff);
    const Elf64_Shdr& shstr = shdrs[ehdr->e_shstrndx];
    if (shstr.sh_offset + shstr.sh_size > buf.size()) {
        error = "Invalid .shstrtab bounds";
        return false;
    }
    view.ehdr = ehdr;
    view.shdrs = shdrs;
    view.shstrtab = reinterpret_cast<const char*>(buf.data() + shstr.sh_offset);
    view.shstrSize = static_cast<size_t>(shstr.sh_size);

    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        if (shdrs[i].sh_name >= view.shstrSize) continue;
        const char* name = view.shstrtab + shdrs[i].sh_name;
        if (std::strcmp(name, ".text") == 0) {
            view.textIdx = static_cast<int>(i);
        } else if (std::strcmp(name, ".rela.text") == 0) {
            view.relaTextIdx = static_cast<int>(i);
        } else if (shdrs[i].sh_type == SHT_SYMTAB) {
            view.symtabIdx = static_cast<int>(i);
            view.strtabIdx = static_cast<int>(shdrs[i].sh_link);
        }
    }
    if (view.textIdx < 0 || view.symtabIdx < 0 || view.strtabIdx < 0) {
        error = "Missing required .text / .symtab / .strtab section";
        return false;
    }
    return true;
}

bool appendCodeToTextSection(
    std::vector<uint8_t>& buf,
    const uint32_t* words,
    size_t wordCount,
    uint64_t& outStubOffsetInText,
    std::string& error
) {
    RelocatableELFView view {};
    if (!parseRelocatableELF(buf, view, error)) {
        return false;
    }

    const Elf64_Shdr origText = view.shdrs[view.textIdx];
    if (origText.sh_offset + origText.sh_size > buf.size()) {
        error = ".text section exceeds ELF file bounds";
        return false;
    }

    const uint64_t stubAlign = (origText.sh_size + 3u) & ~uint64_t(3u);
    const size_t stubBytes = wordCount * sizeof(uint32_t);
    const size_t newTextSize = static_cast<size_t>(stubAlign) + stubBytes;

    std::vector<uint8_t> textCopy(
        buf.begin() + static_cast<std::ptrdiff_t>(origText.sh_offset),
        buf.begin() + static_cast<std::ptrdiff_t>(origText.sh_offset + origText.sh_size)
    );

    const size_t alignedEnd = (buf.size() + 15u) & ~size_t(15u);
    buf.resize(alignedEnd + newTextSize, 0);

    std::memcpy(buf.data() + alignedEnd, textCopy.data(), textCopy.size());
    std::memcpy(buf.data() + alignedEnd + stubAlign, words, stubBytes);

    auto* ehdr = reinterpret_cast<Elf64_Ehdr*>(buf.data());
    auto* shdrs = reinterpret_cast<Elf64_Shdr*>(buf.data() + ehdr->e_shoff);
    shdrs[view.textIdx].sh_offset = static_cast<Elf64_Off>(alignedEnd);
    shdrs[view.textIdx].sh_size = static_cast<Elf64_Xword>(newTextSize);

    outStubOffsetInText = stubAlign;
    return true;
}

uint32_t encodeAArch64BL(uint64_t fromOffset, uint64_t targetOffset) {
    const int64_t deltaBytes = static_cast<int64_t>(targetOffset) - static_cast<int64_t>(fromOffset);
    const uint32_t imm26 = static_cast<uint32_t>((deltaBytes >> 2) & 0x03FFFFFF);
    return 0x94000000u | imm26;
}

bool reloadKernelModuleFromBuffer(
    const std::string& moduleName,
    const std::vector<uint8_t>& elfBuf,
    std::string& error
) {
    const std::string tmpPath = std::string(kRuntimeDir) + "/." + moduleName + ".ko";
    std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = "Cannot write temporary patched KO " + tmpPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(elfBuf.data()), static_cast<std::streamsize>(elfBuf.size()));
    out.close();
    if (!out) {
        (void)unlink(tmpPath.c_str());
        error = "Failed flushing temporary patched KO " + tmpPath;
        return false;
    }
    (void)chmod(tmpPath.c_str(), 0600);

    if (syscall(__NR_delete_module, moduleName.c_str(), O_NONBLOCK) != 0 && errno != ENOENT) {
        const int savedErr = errno;
        (void)unlink(tmpPath.c_str());
        error = "delete_module(" + moduleName + ") failed: " + std::strerror(savedErr);
        return false;
    }

    const int fd = open(tmpPath.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        const int savedErr = errno;
        (void)unlink(tmpPath.c_str());
        error = "open(" + tmpPath + ") failed: " + std::strerror(savedErr);
        return false;
    }

    const long rc = syscall(__NR_finit_module, fd, "", 0);
    const int savedErr = errno;
    close(fd);
    (void)unlink(tmpPath.c_str());

    if (rc != 0) {
        error = "finit_module(" + moduleName + ") failed: " + std::strerror(savedErr);
        return false;
    }
    return true;
}

bool patchAndReloadVirtioInput(
    const KernelModulePatchConfig& cfg,
    bool& reloaded,
    std::string& error
) {
    if (!pathExists(kVirtioInputKOPath)) {
        return true;
    }

    std::vector<uint8_t> buf;
    if (!readBinaryFile(kVirtioInputKOPath, buf, error)) {
        return false;
    }

    const auto stub = buildProfileVirtioInputStub(cfg);
    uint64_t stubOffset = 0;
    if (!appendCodeToTextSection(buf, stub.data(), stub.size(), stubOffset, error)) {
        return false;
    }

    RelocatableELFView view {};
    if (!parseRelocatableELF(buf, view, error)) {
        return false;
    }
    if (view.relaTextIdx < 0) {
        error = "virtio_input.ko missing .rela.text section";
        return false;
    }

    const Elf64_Shdr& textSh = view.shdrs[view.textIdx];
    const Elf64_Shdr& relaSh = view.shdrs[view.relaTextIdx];
    const Elf64_Shdr& symSh = view.shdrs[view.symtabIdx];
    const Elf64_Shdr& strSh = view.shdrs[view.strtabIdx];

    auto* relas = reinterpret_cast<Elf64_Rela*>(buf.data() + relaSh.sh_offset);
    const size_t relaCount = static_cast<size_t>(relaSh.sh_size) / sizeof(Elf64_Rela);
    const auto* syms = reinterpret_cast<const Elf64_Sym*>(buf.data() + symSh.sh_offset);
    const size_t symCount = static_cast<size_t>(symSh.sh_size) / sizeof(Elf64_Sym);
    const char* strtab = reinterpret_cast<const char*>(buf.data() + strSh.sh_offset);

    bool hooked = false;
    for (size_t i = 0; i < relaCount; ++i) {
        const uint32_t rType = static_cast<uint32_t>(ELF64_R_TYPE(relas[i].r_info));
        const uint32_t rSym = static_cast<uint32_t>(ELF64_R_SYM(relas[i].r_info));
        if (rType != kRelocAArch64Call26 || rSym >= symCount) {
            continue;
        }
        const char* symName = strtab + syms[rSym].st_name;
        if (std::strcmp(symName, "input_register_device") != 0) {
            continue;
        }

        const uint64_t callSiteOffset = relas[i].r_offset;
        if (callSiteOffset + 4 > textSh.sh_size) {
            error = "virtio_input.ko call site out of .text range";
            return false;
        }

        const uint32_t blToStub = encodeAArch64BL(callSiteOffset, stubOffset);
        std::memcpy(buf.data() + textSh.sh_offset + callSiteOffset, &blToStub, sizeof(blToStub));

        // Relocate index 27 (`b 0`) via R_AARCH64_JUMP26 -> input_register_device
        relas[i].r_offset = stubOffset + 27u * sizeof(uint32_t);
        relas[i].r_info = ELF64_R_INFO(rSym, kRelocAArch64Jump26);
        hooked = true;
        break;
    }

    if (!hooked) {
        error = "virtio_input.ko relocation for input_register_device not found";
        return false;
    }

    const char* oldPhys = "virtio%d/input0";
    const char* newPhys = "i2c-%d/input0  ";
    const size_t physLen = std::strlen(oldPhys);
    for (size_t pos = 0; pos + physLen + 1 <= buf.size(); ++pos) {
        if (buf[pos] == static_cast<uint8_t>('v') &&
            buf[pos + physLen] == 0 &&
            std::memcmp(buf.data() + pos, oldPhys, physLen) == 0) {
            std::memcpy(buf.data() + pos, newPhys, physLen);
        }
    }

    if (!reloadKernelModuleFromBuffer("virtio_input", buf, error)) {
        return false;
    }
    reloaded = true;
    return true;
}

bool patchAndReloadGoldfishBattery(
    const KernelModulePatchConfig& cfg,
    bool& reloaded,
    std::string& error
) {
    if (!pathExists(kGoldfishBatteryKOPath)) {
        return true;
    }

    std::vector<uint8_t> buf;
    if (!readBinaryFile(kGoldfishBatteryKOPath, buf, error)) {
        return false;
    }

    const auto stub = buildProfileGoldfishBatteryStub(cfg);
    uint64_t stubOffset = 0;
    if (!appendCodeToTextSection(buf, stub.data(), stub.size(), stubOffset, error)) {
        return false;
    }

    RelocatableELFView view {};
    if (!parseRelocatableELF(buf, view, error)) {
        return false;
    }

    const Elf64_Shdr& textSh = view.shdrs[view.textIdx];
    const Elf64_Shdr& symSh = view.shdrs[view.symtabIdx];
    const Elf64_Shdr& strSh = view.shdrs[view.strtabIdx];

    const auto* syms = reinterpret_cast<const Elf64_Sym*>(buf.data() + symSh.sh_offset);
    const size_t symCount = static_cast<size_t>(symSh.sh_size) / sizeof(Elf64_Sym);
    const char* strtab = reinterpret_cast<const char*>(buf.data() + strSh.sh_offset);

    uint64_t fnStart = 0;
    uint64_t fnSize = 0;
    bool foundFn = false;
    for (size_t i = 0; i < symCount; ++i) {
        const char* symName = strtab + syms[i].st_name;
        if (std::strcmp(symName, "goldfish_battery_get_property") == 0 &&
            syms[i].st_shndx == static_cast<Elf64_Section>(view.textIdx)) {
            fnStart = syms[i].st_value;
            fnSize = syms[i].st_size;
            foundFn = true;
            break;
        }
    }
    if (!foundFn || fnSize < 16 || fnStart + fnSize > textSh.sh_size) {
        error = "goldfish_battery.ko symbol goldfish_battery_get_property not found";
        return false;
    }

    bool patchedSite = false;
    for (uint64_t off = fnStart; off + 4 <= fnStart + fnSize; off += 4) {
        uint32_t insn = 0;
        std::memcpy(&insn, buf.data() + textSh.sh_offset + off, sizeof(insn));
        if (insn == 0x2a0003e9u) {
            const uint32_t blToStub = encodeAArch64BL(off, stubOffset);
            std::memcpy(buf.data() + textSh.sh_offset + off, &blToStub, sizeof(blToStub));
            patchedSite = true;
            break;
        }
    }
    if (!patchedSite) {
        error = "goldfish_battery.ko mov w9, w0 hook site not found";
        return false;
    }

    if (!reloadKernelModuleFromBuffer("goldfish_battery", buf, error)) {
        return false;
    }
    reloaded = true;
    return true;
}

void reloadMac80211HwsimZeroRadios() {
    constexpr const char* kHwsimKOPath = "/vendor/lib/modules/mac80211_hwsim.ko";
    if (!pathExists(kHwsimKOPath)) {
        return;
    }
    // When native kernel /proc/cmdline omits mac80211_hwsim.radios=0, dlkm_loader loads
    // mac80211_hwsim with default radios=2 (stray wlan0/wlan1 02:00:00:00:00:00/01:00).
    // Reload with radios=0 here (phase=fs, BEFORE ranchu-net) so ONLY our OEM-OUI wlan0 exists.
    if (!pathExists("/sys/class/net/wlan1")) {
        return;
    }
    if (syscall(__NR_delete_module, "mac80211_hwsim", O_NONBLOCK) != 0 && errno != ENOENT) {
        return;
    }
    const int fd = open(kHwsimKOPath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    (void)syscall(__NR_finit_module, fd, "radios=0", 0);
    close(fd);
}

bool isKernelModuleLoaded(const char* moduleName) {
    std::ifstream in("/proc/modules");
    if (!in.is_open()) {
        return false;
    }
    const std::string target = std::string(moduleName) + " ";
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind(target, 0) == 0) {
            return true;
        }
    }
    return false;
}

}  // namespace

bool patchAndReloadKernelModules(
    const KernelModulePatchConfig& config,
    KernelModulePatchResult& result,
    std::string& error
) {
    if (isKernelModuleLoaded("virtio_input")) {
        if (!patchAndReloadVirtioInput(config, result.virtioInputReloaded, error)) {
            return false;
        }
    }
    if (isKernelModuleLoaded("goldfish_battery")) {
        if (!patchAndReloadGoldfishBattery(config, result.goldfishBatteryReloaded, error)) {
            return false;
        }
    }
    if (isKernelModuleLoaded("mac80211_hwsim")) {
        reloadMac80211HwsimZeroRadios();
    }
    return true;
}

}  // namespace maddroid
