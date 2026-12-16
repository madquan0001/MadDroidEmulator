/* ARM64 GKI 6.1 Hardware-Profile Cave Header + SCS/PAC-safe Trampolines (ABI v4) */
#define KP_STUB_MAGIC 0x504B444D
#define KP_STUB_VERSION 4
#define KP_HEADER_SIZE 136
#define KP_DATA_SIZE 6112
#define KP_DATA_OFF_HWCAP2_KEEP_MASK 8
#define KP_DATA_OFF_DEV_BUS_OFFSET 32

.section .kp_header, "a", %progbits
.balign 8
.globl kp_cave_start
kp_cave_start:
    .word KP_STUB_MAGIC
    .word KP_STUB_VERSION
    .word KP_HEADER_SIZE
    .word kp_profile_data - kp_cave_start
    .word KP_DATA_SIZE
    .word kp_cave_end - kp_cave_start

    /* Hook entry offsets (relative to kp_cave_start) */
    .word kp_hook_setup_elf_hwcaps_tail - kp_cave_start
    .word kp_hook_cpu_get_elf_hwcap2 - kp_cave_start
    .word kp_hook_c_show - kp_cave_start
    .word kp_hook_version_proc_show - kp_cave_start
    .word kp_hook_cmdline_proc_show - kp_cave_start
    .word kp_hook_midr_el1_show - kp_cave_start
    .word kp_hook_cluster_id_show - kp_cave_start
    .word kp_hook_cpu_capacity_show - kp_cave_start
    .word kp_hook_cpuinfo_min_freq - kp_cave_start
    .word kp_hook_cpuinfo_max_freq - kp_cave_start
    .word kp_hook_scaling_min_freq - kp_cave_start
    .word kp_hook_scaling_max_freq - kp_cave_start
    .word kp_hook_scaling_cur_freq - kp_cave_start
    .word kp_hook_scaling_driver - kp_cave_start
    .word kp_hook_scaling_avail_freqs - kp_cave_start
    .word kp_hook_related_cpus - kp_cave_start
    .word kp_hook_time_in_state - kp_cave_start
    .word kp_hook_total_trans - kp_cave_start
    .word kp_hook_trans_table - kp_cave_start
    .word kp_hook_proc_time_in_state - kp_cave_start
    .word kp_hook_uevent_show - kp_cave_start
    .word kp_hook_cluster_cpus_read - kp_cave_start
    .word kp_hook_cluster_cpus_list_read - kp_cave_start

    /* Kernel symbol bridge patch slots (relative to kp_cave_start) */
    .word kp_slot_get_elf_hwcap_adrp - kp_cave_start
    .word kp_slot_call_seq_puts_b - kp_cave_start
    .word kp_slot_get_cpu_subsys_adrp - kp_cave_start
    .word kp_slot_uevent_show_orig_b - kp_cave_start
    .word kp_slot_get_jiffies64_adrp - kp_cave_start

.section .text.kp_trampolines, "ax", %progbits
.balign 4

/* Bridge helper #1: returns uint64_t *elf_hwcap in x0 */
.globl kp_get_elf_hwcap_ptr
.globl kp_slot_get_elf_hwcap_adrp
kp_get_elf_hwcap_ptr:
kp_slot_get_elf_hwcap_adrp:
    nop                             /* Patched -> adrp x0, elf_hwcap */
    nop                             /* Patched -> add  x0, x0, #:lo12:elf_hwcap */
    ret

/* Bridge helper #2: tail-calls kernel seq_puts(m, str) */
.globl kp_call_seq_puts
.globl kp_slot_call_seq_puts_b
kp_call_seq_puts:
kp_slot_call_seq_puts_b:
    b kp_slot_call_seq_puts_b       /* Patched -> b seq_puts */

/* Bridge helper #3: returns &cpu_subsys in x3 (preserves x0, x1, x2 for uevent_show fast-path!) */
.globl kp_get_cpu_subsys_ptr
.globl kp_slot_get_cpu_subsys_adrp
kp_get_cpu_subsys_ptr:
kp_slot_get_cpu_subsys_adrp:
    nop                             /* Patched -> adrp x3, cpu_subsys */
    nop                             /* Patched -> add  x3, x3, #:lo12:cpu_subsys */
    ret

/* Bridge helper #4: returns &jiffies_64 in x0 (exact guest boot uptime synced with /proc/uptime!) */
.globl kp_get_jiffies64_ptr
.globl kp_slot_get_jiffies64_adrp
kp_get_jiffies64_ptr:
kp_slot_get_jiffies64_adrp:
    nop                             /* Patched -> adrp x0, jiffies_64 */
    nop                             /* Patched -> add  x0, x0, #:lo12:jiffies_64 */
    ret

/* Tail hook at setup_elf_hwcaps's `ret`: masks elf_hwcap[1] in-place. */
.globl kp_hook_setup_elf_hwcaps_tail
kp_hook_setup_elf_hwcaps_tail:
    mov x9, x30
    bl  kp_get_elf_hwcap_ptr
    adr x1, kp_profile_data
    ldr x2, [x1, #KP_DATA_OFF_HWCAP2_KEEP_MASK]
    ldr x3, [x0, #8]
    and x3, x3, x2
    str x3, [x0, #8]
    mov x30, x9
    ret

/* Hook at cpu_get_elf_hwcap2+0x8: returns masked elf_hwcap[1]. */
.globl kp_hook_cpu_get_elf_hwcap2
kp_hook_cpu_get_elf_hwcap2:
    mov x9, x30
    bl  kp_get_elf_hwcap_ptr
    ldr x0, [x0, #8]
    adr x1, kp_profile_data
    ldr x2, [x1, #KP_DATA_OFF_HWCAP2_KEEP_MASK]
    and x0, x0, x2
    mov x30, x9
    autiasp
    ret

/* Filtered hook at uevent_show+0x4: intercepts ONLY dev->bus == &cpu_subsys;
 * all other devices execute original `str x30, [x18], #8` and jump to uevent_show+0x8 untouched! */
.globl kp_hook_uevent_show
.globl kp_slot_uevent_show_orig_b
kp_hook_uevent_show:
    cbz x0, .Lkp_uevent_fallback
    mov x9, x30
    bl  kp_get_cpu_subsys_ptr       /* x3 = &cpu_subsys; x0, x1, x2 untouched */
    adr x4, kp_profile_data
    ldr w5, [x4, #KP_DATA_OFF_DEV_BUS_OFFSET]
    ldr x6, [x0, x5]                /* x6 = dev->bus (ldr w5 already zero-extended x5) */
    cmp x6, x3
    mov x30, x9
    b.eq .Lkp_cpu_uevent_hit
.Lkp_uevent_fallback:
    str x30, [x18], #8
kp_slot_uevent_show_orig_b:
    b   kp_slot_uevent_show_orig_b  /* Patched -> b (uevent_show + 8) */
.Lkp_cpu_uevent_hit:
    str x30, [x18], #8
    paciasp
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl  kp_handle_cpu_uevent_show
    ldp x29, x30, [sp], #16
    autiasp
    ldr x30, [x18, #-8]!
    ret

/* Standard GKI 6.1 kCFI+BTI+SCS+PAC hooked functions (+0 bti c untouched, +4 replaced by b <hook>) */
.macro KP_SCS_PAC_HOOK hook_name, c_target
.globl \hook_name
\hook_name:
    str x30, [x18], #8
    paciasp
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl  \c_target
    ldp x29, x30, [sp], #16
    autiasp
    ldr x30, [x18, #-8]!
    ret
.endm

KP_SCS_PAC_HOOK kp_hook_c_show, kp_handle_c_show
KP_SCS_PAC_HOOK kp_hook_version_proc_show, kp_handle_version_proc_show
KP_SCS_PAC_HOOK kp_hook_cmdline_proc_show, kp_handle_cmdline_proc_show
KP_SCS_PAC_HOOK kp_hook_midr_el1_show, kp_handle_midr_el1_show
KP_SCS_PAC_HOOK kp_hook_cluster_id_show, kp_handle_cluster_id_show
KP_SCS_PAC_HOOK kp_hook_cpu_capacity_show, kp_handle_cpu_capacity_show
KP_SCS_PAC_HOOK kp_hook_cpuinfo_min_freq, kp_handle_cpuinfo_min_freq
KP_SCS_PAC_HOOK kp_hook_cpuinfo_max_freq, kp_handle_cpuinfo_max_freq
KP_SCS_PAC_HOOK kp_hook_scaling_min_freq, kp_handle_scaling_min_freq
KP_SCS_PAC_HOOK kp_hook_scaling_max_freq, kp_handle_scaling_max_freq
KP_SCS_PAC_HOOK kp_hook_scaling_cur_freq, kp_handle_scaling_cur_freq
KP_SCS_PAC_HOOK kp_hook_scaling_driver, kp_handle_scaling_driver
KP_SCS_PAC_HOOK kp_hook_scaling_avail_freqs, kp_handle_scaling_avail_freqs
KP_SCS_PAC_HOOK kp_hook_related_cpus, kp_handle_related_cpus
KP_SCS_PAC_HOOK kp_hook_time_in_state, kp_handle_time_in_state
KP_SCS_PAC_HOOK kp_hook_total_trans, kp_handle_total_trans
KP_SCS_PAC_HOOK kp_hook_trans_table, kp_handle_trans_table
KP_SCS_PAC_HOOK kp_hook_proc_time_in_state, kp_handle_proc_time_in_state
KP_SCS_PAC_HOOK kp_hook_cluster_cpus_read, kp_handle_cluster_cpus_read
KP_SCS_PAC_HOOK kp_hook_cluster_cpus_list_read, kp_handle_cluster_cpus_list_read

.section .kp_data, "a", %progbits
.balign 8
.globl kp_profile_data
kp_profile_data:
    .space KP_DATA_SIZE, 0
.globl kp_cave_end
kp_cave_end:
