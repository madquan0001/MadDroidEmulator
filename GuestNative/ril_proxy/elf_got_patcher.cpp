#include "elf_got_patcher.hpp"

#include <android/log.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

namespace maddroid::ril {
namespace {

constexpr const char* kLogTag = "QtiRil";

struct PatchContext {
    const char* librarySubstring;
    const std::vector<GOTHookEntry>* hooks;
    int patchedCount;
};

uintptr_t resolveDynamicPointer(uintptr_t baseAddr, Elf64_Addr value) {
    if (value == 0) {
        return 0;
    }
    return (value < baseAddr) ? (baseAddr + value) : static_cast<uintptr_t>(value);
}

bool patchSingleSlot(void** slotAddr, void* replacement, size_t pageSize) {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(slotAddr);
    const uintptr_t pageStart = addr & ~(pageSize - 1);

    if (mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
    *slotAddr = replacement;
    (void)mprotect(reinterpret_cast<void*>(pageStart), pageSize, PROT_READ);
    return true;
}

void patchRelaTable(
    uintptr_t baseAddr,
    const Elf64_Rela* relas,
    size_t relaBytes,
    const Elf64_Sym* symtab,
    const char* strtab,
    const std::vector<GOTHookEntry>& hooks,
    size_t pageSize,
    int& patchedCount
) {
    if (relas == nullptr || symtab == nullptr || strtab == nullptr || relaBytes == 0) {
        return;
    }
    const size_t count = relaBytes / sizeof(Elf64_Rela);
    for (size_t i = 0; i < count; ++i) {
        const uint32_t relType = static_cast<uint32_t>(ELF64_R_TYPE(relas[i].r_info));
        if (relType != R_AARCH64_JUMP_SLOT && relType != R_AARCH64_GLOB_DAT) {
            continue;
        }
        const uint32_t symIdx = static_cast<uint32_t>(ELF64_R_SYM(relas[i].r_info));
        if (symIdx == 0) {
            continue;
        }
        const char* symName = strtab + symtab[symIdx].st_name;
        if (symName == nullptr || symName[0] == '\0') {
            continue;
        }
        for (const auto& hook : hooks) {
            if (std::strcmp(symName, hook.symbolName) == 0) {
                void** slot = reinterpret_cast<void**>(baseAddr + relas[i].r_offset);
                if (patchSingleSlot(slot, hook.replacement, pageSize)) {
                    ++patchedCount;
                } else {
                    __android_log_print(
                        ANDROID_LOG_ERROR,
                        kLogTag,
                        "Failed mprotect on GOT slot for %s @ %p",
                        symName,
                        reinterpret_cast<void*>(slot)
                    );
                }
                break;
            }
        }
    }
}

int iteratePhdrCallback(struct dl_phdr_info* info, size_t size, void* data) {
    (void)size;
    auto* ctx = reinterpret_cast<PatchContext*>(data);
    if (info == nullptr || info->dlpi_name == nullptr || ctx == nullptr) {
        return 0;
    }
    if (std::strstr(info->dlpi_name, ctx->librarySubstring) == nullptr) {
        return 0;
    }

    const uintptr_t baseAddr = static_cast<uintptr_t>(info->dlpi_addr);
    const Elf64_Dyn* dynamic = nullptr;
    for (Elf64_Half i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynamic = reinterpret_cast<const Elf64_Dyn*>(baseAddr + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (dynamic == nullptr) {
        return 0;
    }

    const Elf64_Sym* symtab = nullptr;
    const char* strtab = nullptr;
    const Elf64_Rela* jmprel = nullptr;
    size_t pltrelsz = 0;
    const Elf64_Rela* rela = nullptr;
    size_t relasz = 0;

    for (const Elf64_Dyn* d = dynamic; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB:
                symtab = reinterpret_cast<const Elf64_Sym*>(resolveDynamicPointer(baseAddr, d->d_un.d_ptr));
                break;
            case DT_STRTAB:
                strtab = reinterpret_cast<const char*>(resolveDynamicPointer(baseAddr, d->d_un.d_ptr));
                break;
            case DT_JMPREL:
                jmprel = reinterpret_cast<const Elf64_Rela*>(resolveDynamicPointer(baseAddr, d->d_un.d_ptr));
                break;
            case DT_PLTRELSZ:
                pltrelsz = static_cast<size_t>(d->d_un.d_val);
                break;
            case DT_RELA:
                rela = reinterpret_cast<const Elf64_Rela*>(resolveDynamicPointer(baseAddr, d->d_un.d_ptr));
                break;
            case DT_RELASZ:
                relasz = static_cast<size_t>(d->d_un.d_val);
                break;
            default:
                break;
        }
    }

    const long rawPageSize = sysconf(_SC_PAGESIZE);
    const size_t pageSize = (rawPageSize > 0) ? static_cast<size_t>(rawPageSize) : 4096;

    patchRelaTable(baseAddr, jmprel, pltrelsz, symtab, strtab, *ctx->hooks, pageSize, ctx->patchedCount);
    patchRelaTable(baseAddr, rela, relasz, symtab, strtab, *ctx->hooks, pageSize, ctx->patchedCount);
    return 1;
}

}  // namespace

int patchSharedLibraryGOT(const char* libraryNameSubstring, const std::vector<GOTHookEntry>& hooks) {
    PatchContext ctx {libraryNameSubstring, &hooks, 0};
    dl_iterate_phdr(iteratePhdrCallback, &ctx);
    return ctx.patchedCount;
}

}  // namespace maddroid::ril
