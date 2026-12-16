#ifndef MADDROID_KERNEL_PROFILE_HEADER_H
#define MADDROID_KERNEL_PROFILE_HEADER_H

#include <stdint.h>

#define KP_STUB_MAGIC 0x504B444DU /* "MDKP" little-endian */
#define KP_STUB_VERSION 4U
#define KP_HEADER_SIZE 136U
#define KP_MAX_CORES 16U
#define KP_MAX_OPPS 16U

/* Must match byte offsets inside struct KernelProfileData for assembly access */
#define KP_DATA_OFF_FLAGS 0
#define KP_DATA_OFF_HWCAP2_KEEP_MASK 8
#define KP_DATA_OFF_DEV_BUS_OFFSET 32

#ifdef __cplusplus
extern "C" {
#endif

struct KernelProfileCaveHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t header_size;
    uint32_t data_offset;
    uint32_t data_size;
    uint32_t total_stub_size;

    /* Hook entry offsets (relative to cave start) */
    uint32_t off_hook_setup_elf_hwcaps_tail;
    uint32_t off_hook_cpu_get_elf_hwcap2;
    uint32_t off_hook_c_show;
    uint32_t off_hook_version_proc_show;
    uint32_t off_hook_cmdline_proc_show;
    uint32_t off_hook_midr_el1_show;
    uint32_t off_hook_cluster_id_show;
    uint32_t off_hook_cpu_capacity_show;
    uint32_t off_hook_cpuinfo_min_freq;
    uint32_t off_hook_cpuinfo_max_freq;
    uint32_t off_hook_scaling_min_freq;
    uint32_t off_hook_scaling_max_freq;
    uint32_t off_hook_scaling_cur_freq;
    uint32_t off_hook_scaling_driver;
    uint32_t off_hook_scaling_avail_freqs;
    uint32_t off_hook_related_cpus;
    uint32_t off_hook_time_in_state;
    uint32_t off_hook_total_trans;
    uint32_t off_hook_trans_table;
    uint32_t off_hook_proc_time_in_state;
    uint32_t off_hook_uevent_show;
    uint32_t off_hook_cluster_cpus_read;
    uint32_t off_hook_cluster_cpus_list_read;

    /* Kernel symbol bridge patch slots (relative to cave start) */
    uint32_t off_slot_get_elf_hwcap_adrp;  /* 2 insns: adrp x0, elf_hwcap; add x0, x0, lo12 */
    uint32_t off_slot_call_seq_puts_b;     /* 1 insn:  b seq_puts */
    uint32_t off_slot_get_cpu_subsys_adrp; /* 2 insns: adrp x3, cpu_subsys; add x3, x3, lo12 */
    uint32_t off_slot_uevent_show_orig_b;  /* 1 insn:  b (uevent_show + 8) */
    uint32_t off_slot_get_jiffies64_adrp;  /* 2 insns: adrp x0, jiffies_64; add x0, x0, lo12 */
};

struct KernelProfileCoreEntry {
    uint64_t midr_el1;
    uint32_t capacity;
    uint32_t cluster_id;
    uint32_t min_freq_khz;
    uint32_t max_freq_khz;
    uint32_t opp_count;
    uint32_t architecture;
    uint32_t revision;
    uint32_t reserved0;
    uint32_t opp_freqs_khz[KP_MAX_OPPS];
    char bogo_mips[16];
    char implementer_hex[8];
    char variant_hex[8];
    char part_hex[12];
    char related_cpus[36];
    char of_compatible[24];
    char cluster_cpus_hex[16];
    char cluster_cpus_list[16];
};

struct KernelProfileData {
    uint64_t flags;
    uint64_t hwcap2_keep_mask;
    uint32_t core_count;
    uint32_t dev_id_offset;
    uint32_t policy_cpu_offset;
    uint32_t kobj_parent_offset;
    uint32_t dev_bus_offset;
    uint32_t kernel_hz;
    uint64_t initial_jiffies;
    char cpu_hardware_line[96];
    char serial_number[48];
    char cpufreq_driver[32];
    char version_str[512];
    char cmdline_str[1536];
    struct KernelProfileCoreEntry cores[KP_MAX_CORES];
};

_Static_assert(sizeof(struct KernelProfileCaveHeader) == KP_HEADER_SIZE, "Header must be exactly 136 bytes");
_Static_assert(sizeof(struct KernelProfileCoreEntry) == 240, "CoreEntry must be exactly 240 bytes");
_Static_assert(sizeof(struct KernelProfileData) == 6112, "KernelProfileData must be exactly 6112 bytes");

#ifdef __cplusplus
}
#endif

#endif
