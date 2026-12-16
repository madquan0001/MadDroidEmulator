#include "profile_header.h"

#include <stddef.h>
#include <stdint.h>

extern uint64_t *kp_get_elf_hwcap_ptr(void);
extern const volatile uint64_t *kp_get_jiffies64_ptr(void);
extern void kp_call_seq_puts(void *seq_file, const char *str);
extern const struct KernelProfileData kp_profile_data;

/* Zero-pointer fixed-stride tables so the stub is 100% position-independent and KASLR-invariant. */
static const char kHwcapNames[32][10] = {
    "fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32",
    "atomics", "fphp", "asimdhp", "cpuid", "asimdrdm", "jscvt", "fcma", "lrcpc",
    "dcpop", "sha3", "sm3", "sm4", "asimddp", "sha512", "sve", "asimdfhm",
    "dit", "uscat", "ilrcpc", "flagm", "ssbs", "sb", "paca", "pacg"
};

static const char kHwcap2Names[32][12] = {
    "dcpodp", "sve2", "sveaes", "svepmull", "svebitperm", "svesha3", "svesm4", "flagm2",
    "frint", "svei8mm", "svef32mm", "svef64mm", "svebf16", "i8mm", "bf16", "dgh",
    "rng", "bti", "mte", "ecv", "afp", "rpres", "mte3", "sme",
    "sme_i16i64", "sme_f64f64", "sme_i8i32", "sme_f16f32", "sme_b16f32", "sme_f32f32", "sme_fa64", "wfxt"
};

/* Non-periodic stateless Markov DVFS engine (50-minute unique horizon = 300,000 cs, bounded <20 us).
 * Guarantees:
 *   1. ZERO short-period repetition in trans_table (unique per-VM + per-cluster Markov trajectory)
 *   2. Rich multi-edge schedutil transitions from every OPP + realistic idle dwell stretches
 *   3. Strictly monotonic non-decreasing time_in_state (only active OPP ticks up)
 *   4. Exact conservation: sum(time_in_state) == uptime_cs, sum(trans_table) == total_trans,
 *      flow balance |in_deg(i) - out_deg(i)| <= 1, and scaling_cur_freq == active OPP. */
#define KP_DVFS_EPOCH_CS 300000ULL
#define KP_DVFS_MAX_STEPS 2400U

static size_t kp_append_cstr(char *dst, size_t pos, size_t cap, const char *src) {
    if (src == NULL || pos >= cap) {
        return pos;
    }
    while (*src != '\0' && (pos + 1U) < cap) {
        dst[pos++] = *src++;
    }
    dst[pos] = '\0';
    return pos;
}

static size_t kp_append_char(char *dst, size_t pos, size_t cap, char c) {
    if ((pos + 1U) < cap) {
        dst[pos++] = c;
        dst[pos] = '\0';
    }
    return pos;
}

static size_t kp_append_u64(char *dst, size_t pos, size_t cap, uint64_t value) {
    char tmp[24];
    size_t len = 0;
    if (value == 0ULL) {
        tmp[len++] = '0';
    } else {
        while (value > 0ULL && len < sizeof(tmp)) {
            tmp[len++] = (char)('0' + (value % 10ULL));
            value /= 10ULL;
        }
    }
    while (len > 0U && (pos + 1U) < cap) {
        dst[pos++] = tmp[--len];
    }
    dst[pos] = '\0';
    return pos;
}

static size_t kp_append_u32(char *dst, size_t pos, size_t cap, uint32_t value) {
    return kp_append_u64(dst, pos, cap, (uint64_t)value);
}

static size_t kp_append_hex64(char *dst, size_t pos, size_t cap, uint64_t value) {
    static const char kHex[17] = "0123456789abcdef";
    pos = kp_append_cstr(dst, pos, cap, "0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint32_t nibble = (uint32_t)((value >> shift) & 0xFULL);
        pos = kp_append_char(dst, pos, cap, kHex[nibble]);
    }
    return pos;
}

static const struct KernelProfileCoreEntry *kp_core_for_cpu(uint32_t cpu_id) {
    uint32_t count = kp_profile_data.core_count;
    if (count == 0U) {
        return &kp_profile_data.cores[0];
    }
    if (count > KP_MAX_CORES) {
        count = KP_MAX_CORES;
    }
    if (cpu_id >= count) {
        cpu_id = count - 1U;
    }
    return &kp_profile_data.cores[cpu_id];
}

static uint32_t kp_read_u32_at(const void *base, uint32_t offset) {
    if (base == NULL) {
        return 0U;
    }
    const uint8_t *bytes = (const uint8_t *)base;
    const uint32_t *ptr = (const uint32_t *)(bytes + offset);
    return *ptr;
}

static const void *kp_read_ptr_at(const void *base, uint32_t offset) {
    if (base == NULL) {
        return NULL;
    }
    const uint8_t *bytes = (const uint8_t *)base;
    const void *const *ptr = (const void *const *)(bytes + offset);
    return *ptr;
}

static uint32_t kp_cpu_from_policy(const void *policy) {
    return kp_read_u32_at(policy, kp_profile_data.policy_cpu_offset);
}

static uint32_t kp_cpu_from_device(const void *dev) {
    return kp_read_u32_at(dev, kp_profile_data.dev_id_offset);
}

static uint64_t kp_uptime_centiseconds(void) {
    uint32_t hz = kp_profile_data.kernel_hz;
    if (hz != 0U) {
        const volatile uint64_t *jptr = kp_get_jiffies64_ptr();
        uint64_t cur_jiffies = *jptr;
        uint64_t elapsed = cur_jiffies - kp_profile_data.initial_jiffies;
        if (elapsed < (uint64_t)hz * 86400ULL * 365ULL) {
            uint64_t cs = (elapsed * 100ULL) / (uint64_t)hz;
            return cs > 0ULL ? cs : 1ULL;
        }
    }
    return 100ULL;
}

static uint32_t kp_dvfs_seed(uint32_t cluster_id) {
    uint32_t h = 2166136261U;
    for (uint32_t i = 0; i < sizeof(kp_profile_data.serial_number); ++i) {
        uint8_t ch = (uint8_t)kp_profile_data.serial_number[i];
        if (ch == 0U) {
            break;
        }
        h ^= (uint32_t)ch;
        h *= 16777619U;
    }
    h ^= (cluster_id + 1U) * 0x9E3779B9U;
    h ^= (h >> 16);
    h *= 0x85EBCA6BU;
    h ^= (h >> 13);
    return (h != 0U) ? h : (0x2468ACE1U ^ (cluster_id + 1U));
}

static uint32_t kp_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= (x << 13);
    x ^= (x >> 17);
    x ^= (x << 5);
    *state = x;
    return x;
}

static void kp_dvfs_step_params(
    uint32_t *rng,
    uint32_t cluster_id,
    uint32_t opp_count,
    uint32_t cur_opp,
    uint64_t *out_dwell_cs,
    uint32_t *out_next_opp
) {
    uint32_t r1 = kp_xorshift32(rng);
    uint32_t r2 = kp_xorshift32(rng);
    uint32_t cls = cluster_id & 3U;

    /* Realistic mobile schedutil dwell times: long quiet idle stretches on OPP 0,
     * crisp shorter bursts on mid/high OPPs, varied per cluster class. */
    uint64_t dwell;
    if (cur_opp == 0U) {
        if (cls == 3U) {
            dwell = 160ULL + (uint64_t)(r1 % 540ULL); /* Prime: 1.6s .. 7.0s idle */
        } else if (cls == 0U) {
            dwell = 120ULL + (uint64_t)(r1 % 390ULL); /* LITTLE: 1.2s .. 5.1s idle */
        } else {
            dwell = 135ULL + (uint64_t)(r1 % 420ULL); /* Mid/Big: 1.35s .. 5.55s idle */
        }
    } else if (cur_opp + 2U >= opp_count) {
        dwell = 14ULL + (uint64_t)(r1 % 68ULL);       /* Peak OPPs: 0.14s .. 0.82s burst */
    } else {
        dwell = 24ULL + (uint64_t)(r1 % 145ULL);      /* Active mid OPPs: 0.24s .. 1.69s */
    }
    *out_dwell_cs = dwell;

    if (opp_count <= 1U) {
        *out_next_opp = 0U;
        return;
    }

    uint32_t p = r2 % 100U;
    uint32_t mix = (r2 >> 8);
    uint32_t next = 0U;

    if (cur_opp == 0U) {
        /* Leaving idle: smooth step-ups plus occasional foreground boost bursts */
        if (cls == 3U) {
            if (p < 28U) {
                next = 1U;
            } else if (p < 50U) {
                next = (opp_count > 2U) ? 2U : 1U;
            } else if (p < 76U) {
                next = (opp_count > 3U) ? (2U + (mix % (opp_count - 2U))) : (opp_count - 1U);
            } else {
                next = opp_count - 1U;
            }
        } else if (cls == 2U) {
            if (p < 34U) {
                next = 1U;
            } else if (p < 62U) {
                next = (opp_count > 2U) ? 2U : 1U;
            } else if (p < 86U) {
                next = (opp_count > 3U) ? (1U + (mix % (opp_count - 1U))) : (opp_count - 1U);
            } else {
                next = opp_count - 1U;
            }
        } else {
            if (p < 46U) {
                next = 1U;
            } else if (p < 74U) {
                next = (opp_count > 2U) ? 2U : 1U;
            } else if (p < 92U) {
                next = (opp_count > 3U) ? (1U + (mix % (opp_count - 2U))) : (opp_count - 1U);
            } else {
                next = opp_count - 1U;
            }
        }
    } else {
        /* Active OPP: rich multi-edge transitions (adjacent up/down, 2-step, direct idle drop, burst) */
        if (p < 34U) {
            next = 0U;
        } else if (p < 56U) {
            next = cur_opp - 1U;
        } else if (p < 70U) {
            next = (cur_opp >= 2U) ? (cur_opp - 2U) : 0U;
        } else if (p < 85U) {
            next = (cur_opp + 1U < opp_count) ? (cur_opp + 1U) : 0U;
        } else if (p < 94U) {
            next = (cur_opp + 2U < opp_count) ? (cur_opp + 2U) : (cur_opp - 1U);
        } else {
            next = mix % opp_count;
            if (next == cur_opp) {
                next = (cur_opp > 0U) ? 0U : 1U;
            }
        }
    }

    if (next == cur_opp) {
        next = (cur_opp == 0U) ? 1U : 0U;
    }
    *out_next_opp = next;
}

static uint32_t kp_dvfs_simulate_window(
    uint32_t cluster_id,
    uint32_t opp_count,
    uint64_t window_cs,
    uint64_t scale,
    uint64_t *shares_out,
    uint64_t *total_trans_out,
    int32_t row_filter,
    uint64_t *row_out
) {
    uint32_t rng = kp_dvfs_seed(cluster_id);
    uint32_t cur_opp = 0U;
    uint64_t remaining = window_cs;

    for (uint32_t step = 0; step < KP_DVFS_MAX_STEPS && remaining > 0ULL; ++step) {
        uint64_t dwell = 0ULL;
        uint32_t next_opp = 0U;
        kp_dvfs_step_params(&rng, cluster_id, opp_count, cur_opp, &dwell, &next_opp);

        if (remaining < dwell) {
            if (shares_out != NULL) {
                shares_out[cur_opp] += remaining * scale;
            }
            return cur_opp;
        }

        if (shares_out != NULL) {
            shares_out[cur_opp] += dwell * scale;
        }
        remaining -= dwell;

        if (opp_count > 1U && next_opp != cur_opp) {
            if (total_trans_out != NULL) {
                *total_trans_out += scale;
            }
            if (row_out != NULL && (int32_t)cur_opp == row_filter) {
                row_out[next_opp] += scale;
            }
            cur_opp = next_opp;
        }
    }

    if (remaining > 0ULL && shares_out != NULL) {
        shares_out[cur_opp] += remaining * scale;
    }
    return cur_opp;
}

static size_t kp_format_features_line(char *out, size_t cap) {
    uint64_t *hwcap_arr = kp_get_elf_hwcap_ptr();
    uint64_t hwcap0 = hwcap_arr[0];
    uint64_t hwcap1 = hwcap_arr[1] & kp_profile_data.hwcap2_keep_mask;

    size_t pos = kp_append_cstr(out, 0, cap, "Features\t:");
    for (uint32_t bit = 0; bit < 32U; ++bit) {
        if ((hwcap0 & (1ULL << bit)) != 0ULL) {
            pos = kp_append_char(out, pos, cap, ' ');
            pos = kp_append_cstr(out, pos, cap, kHwcapNames[bit]);
        }
    }
    for (uint32_t bit = 0; bit < 32U; ++bit) {
        if ((hwcap1 & (1ULL << bit)) != 0ULL) {
            pos = kp_append_char(out, pos, cap, ' ');
            pos = kp_append_cstr(out, pos, cap, kHwcap2Names[bit]);
        }
    }
    pos = kp_append_char(out, pos, cap, '\n');
    return pos;
}

static long kp_copy_bin_attr_line(const char *src, char *buf, long long off, size_t count) {
    if (src == NULL || buf == NULL || off < 0 || count == 0U) {
        return 0;
    }
    char line[32];
    size_t len = kp_append_cstr(line, 0, sizeof(line), src);
    len = kp_append_char(line, len, sizeof(line), '\n');
    if ((uint64_t)off >= (uint64_t)len) {
        return 0;
    }
    size_t start = (size_t)off;
    size_t avail = len - start;
    size_t to_copy = (avail < count) ? avail : count;
    for (size_t i = 0; i < to_copy; ++i) {
        buf[i] = line[start + i];
    }
    return (long)to_copy;
}

int kp_handle_c_show(void *seq_file, void *unused_v) {
    (void)unused_v;
    char features_line[512];
    char line[192];

    kp_format_features_line(features_line, sizeof(features_line));

    uint32_t count = kp_profile_data.core_count;
    if (count == 0U) {
        count = 1U;
    } else if (count > KP_MAX_CORES) {
        count = KP_MAX_CORES;
    }

    for (uint32_t i = 0; i < count; ++i) {
        const struct KernelProfileCoreEntry *core = &kp_profile_data.cores[i];
        size_t pos = 0;

        pos = kp_append_cstr(line, 0, sizeof(line), "processor\t: ");
        pos = kp_append_u32(line, pos, sizeof(line), i);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        pos = kp_append_cstr(line, 0, sizeof(line), "BogoMIPS\t: ");
        pos = kp_append_cstr(line, pos, sizeof(line), core->bogo_mips);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        kp_call_seq_puts(seq_file, features_line);

        pos = kp_append_cstr(line, 0, sizeof(line), "CPU implementer\t: ");
        pos = kp_append_cstr(line, pos, sizeof(line), core->implementer_hex);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        pos = kp_append_cstr(line, 0, sizeof(line), "CPU architecture: ");
        pos = kp_append_u32(line, pos, sizeof(line), core->architecture);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        pos = kp_append_cstr(line, 0, sizeof(line), "CPU variant\t: ");
        pos = kp_append_cstr(line, pos, sizeof(line), core->variant_hex);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        pos = kp_append_cstr(line, 0, sizeof(line), "CPU part\t: ");
        pos = kp_append_cstr(line, pos, sizeof(line), core->part_hex);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        pos = kp_append_cstr(line, 0, sizeof(line), "CPU revision\t: ");
        pos = kp_append_u32(line, pos, sizeof(line), core->revision);
        pos = kp_append_cstr(line, pos, sizeof(line), "\n\n");
        kp_call_seq_puts(seq_file, line);
    }

    size_t pos = kp_append_cstr(line, 0, sizeof(line), "Hardware\t: ");
    pos = kp_append_cstr(line, pos, sizeof(line), kp_profile_data.cpu_hardware_line);
    pos = kp_append_char(line, pos, sizeof(line), '\n');
    kp_call_seq_puts(seq_file, line);

    return 0;
}

int kp_handle_version_proc_show(void *seq_file, void *unused_v) {
    (void)unused_v;
    kp_call_seq_puts(seq_file, kp_profile_data.version_str);
    return 0;
}

int kp_handle_cmdline_proc_show(void *seq_file, void *unused_v) {
    (void)unused_v;
    kp_call_seq_puts(seq_file, kp_profile_data.cmdline_str);
    return 0;
}

long kp_handle_midr_el1_show(const void *kobj, const void *unused_attr, char *buf) {
    (void)unused_attr;
    const void *parent_dev = kp_read_ptr_at(kobj, kp_profile_data.kobj_parent_offset);
    uint32_t cpu_id = kp_cpu_from_device(parent_dev);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    size_t pos = kp_append_hex64(buf, 0, 64, core->midr_el1);
    pos = kp_append_char(buf, pos, 64, '\n');
    return (long)pos;
}

long kp_handle_cluster_id_show(const void *dev, const void *unused_attr, char *buf) {
    (void)unused_attr;
    uint32_t cpu_id = kp_cpu_from_device(dev);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    size_t pos = kp_append_u32(buf, 0, 32, core->cluster_id);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_cluster_cpus_read(
    void *unused_file,
    const void *kobj,
    const void *unused_attr,
    char *buf,
    long long off,
    size_t count
) {
    (void)unused_file;
    (void)unused_attr;
    uint32_t cpu_id = kp_cpu_from_device(kobj);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    return kp_copy_bin_attr_line(core->cluster_cpus_hex, buf, off, count);
}

long kp_handle_cluster_cpus_list_read(
    void *unused_file,
    const void *kobj,
    const void *unused_attr,
    char *buf,
    long long off,
    size_t count
) {
    (void)unused_file;
    (void)unused_attr;
    uint32_t cpu_id = kp_cpu_from_device(kobj);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    return kp_copy_bin_attr_line(core->cluster_cpus_list, buf, off, count);
}

long kp_handle_cpu_capacity_show(const void *dev, const void *unused_attr, char *buf) {
    (void)unused_attr;
    uint32_t cpu_id = kp_cpu_from_device(dev);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    size_t pos = kp_append_u32(buf, 0, 32, core->capacity);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_cpu_uevent_show(const void *dev, const void *unused_attr, char *buf) {
    (void)unused_attr;
    uint32_t cpu_id = kp_cpu_from_device(dev);
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(cpu_id);
    size_t pos = 0;
    pos = kp_append_cstr(buf, pos, 256, "OF_NAME=cpu\nOF_FULLNAME=/cpus/cpu@");
    pos = kp_append_u32(buf, pos, 256, cpu_id);
    pos = kp_append_cstr(buf, pos, 256, "\nOF_TYPE=cpu\nOF_COMPATIBLE_0=");
    pos = kp_append_cstr(buf, pos, 256, core->of_compatible);
    pos = kp_append_cstr(buf, pos, 256, "\nOF_COMPATIBLE_N=1\n");
    return (long)pos;
}

long kp_handle_cpuinfo_min_freq(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    size_t pos = kp_append_u32(buf, 0, 32, core->min_freq_khz);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_cpuinfo_max_freq(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    size_t pos = kp_append_u32(buf, 0, 32, core->max_freq_khz);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_scaling_min_freq(const void *policy, char *buf) {
    return kp_handle_cpuinfo_min_freq(policy, buf);
}

long kp_handle_scaling_max_freq(const void *policy, char *buf) {
    return kp_handle_cpuinfo_max_freq(policy, buf);
}

long kp_handle_scaling_cur_freq(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    uint32_t freq = core->max_freq_khz;
    uint32_t n = core->opp_count;
    if (n > KP_MAX_OPPS) {
        n = KP_MAX_OPPS;
    }
    if (n > 0U) {
        uint64_t rem_cs = kp_uptime_centiseconds() % KP_DVFS_EPOCH_CS;
        uint32_t active_opp = kp_dvfs_simulate_window(
            core->cluster_id, n, rem_cs, 1ULL, NULL, NULL, -1, NULL
        );
        freq = core->opp_freqs_khz[active_opp];
    }
    size_t pos = kp_append_u32(buf, 0, 32, freq);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_scaling_driver(const void *policy, char *buf) {
    (void)policy;
    size_t pos = kp_append_cstr(buf, 0, 64, kp_profile_data.cpufreq_driver);
    pos = kp_append_char(buf, pos, 64, '\n');
    return (long)pos;
}

long kp_handle_scaling_avail_freqs(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    uint32_t n = core->opp_count;
    if (n > KP_MAX_OPPS) {
        n = KP_MAX_OPPS;
    }
    size_t pos = 0;
    for (uint32_t i = 0; i < n; ++i) {
        pos = kp_append_u32(buf, pos, 256, core->opp_freqs_khz[i]);
        pos = kp_append_char(buf, pos, 256, ' ');
    }
    pos = kp_append_char(buf, pos, 256, '\n');
    return (long)pos;
}

long kp_handle_related_cpus(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    size_t pos = kp_append_cstr(buf, 0, 64, core->related_cpus);
    pos = kp_append_char(buf, pos, 64, '\n');
    return (long)pos;
}

long kp_handle_time_in_state(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    uint32_t n = core->opp_count;
    if (n > KP_MAX_OPPS) {
        n = KP_MAX_OPPS;
    }
    uint64_t total_cs = kp_uptime_centiseconds();
    if (n == 0U) {
        size_t pos = kp_append_u32(buf, 0, 64, core->max_freq_khz);
        pos = kp_append_char(buf, pos, 64, ' ');
        pos = kp_append_u64(buf, pos, 64, total_cs);
        pos = kp_append_char(buf, pos, 64, '\n');
        return (long)pos;
    }

    uint64_t shares[KP_MAX_OPPS];
    for (uint32_t i = 0; i < n; ++i) {
        shares[i] = 0ULL;
    }

    uint64_t full_epochs = total_cs / KP_DVFS_EPOCH_CS;
    uint64_t rem_cs = total_cs % KP_DVFS_EPOCH_CS;
    if (full_epochs > 0ULL) {
        (void)kp_dvfs_simulate_window(
            core->cluster_id, n, KP_DVFS_EPOCH_CS, full_epochs, shares, NULL, -1, NULL
        );
    }
    (void)kp_dvfs_simulate_window(
        core->cluster_id, n, rem_cs, 1ULL, shares, NULL, -1, NULL
    );

    size_t pos = 0;
    for (uint32_t i = 0; i < n; ++i) {
        pos = kp_append_u32(buf, pos, 1024, core->opp_freqs_khz[i]);
        pos = kp_append_char(buf, pos, 1024, ' ');
        pos = kp_append_u64(buf, pos, 1024, shares[i]);
        pos = kp_append_char(buf, pos, 1024, '\n');
    }
    return (long)pos;
}

long kp_handle_total_trans(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    uint32_t n = core->opp_count;
    if (n > KP_MAX_OPPS) {
        n = KP_MAX_OPPS;
    }
    uint64_t total_cs = kp_uptime_centiseconds();
    uint64_t full_epochs = total_cs / KP_DVFS_EPOCH_CS;
    uint64_t rem_cs = total_cs % KP_DVFS_EPOCH_CS;

    uint64_t transitions = 0ULL;
    if (full_epochs > 0ULL) {
        uint32_t end_opp = kp_dvfs_simulate_window(
            core->cluster_id, n, KP_DVFS_EPOCH_CS, full_epochs, NULL, &transitions, -1, NULL
        );
        if (n > 1U && end_opp != 0U) {
            transitions += full_epochs;
        }
    }
    (void)kp_dvfs_simulate_window(
        core->cluster_id, n, rem_cs, 1ULL, NULL, &transitions, -1, NULL
    );

    size_t pos = kp_append_u64(buf, 0, 32, transitions);
    pos = kp_append_char(buf, pos, 32, '\n');
    return (long)pos;
}

long kp_handle_trans_table(const void *policy, char *buf) {
    const struct KernelProfileCoreEntry *core = kp_core_for_cpu(kp_cpu_from_policy(policy));
    uint32_t n = core->opp_count;
    if (n > KP_MAX_OPPS) {
        n = KP_MAX_OPPS;
    }

    uint64_t total_cs = kp_uptime_centiseconds();
    uint64_t full_epochs = total_cs / KP_DVFS_EPOCH_CS;
    uint64_t rem_cs = total_cs % KP_DVFS_EPOCH_CS;

    size_t pos = kp_append_cstr(buf, 0, 3072, "   From  :    To\n         :");
    for (uint32_t j = 0; j < n; ++j) {
        pos = kp_append_char(buf, pos, 3072, ' ');
        pos = kp_append_u32(buf, pos, 3072, core->opp_freqs_khz[j]);
    }
    pos = kp_append_char(buf, pos, 3072, '\n');

    for (uint32_t i = 0; i < n; ++i) {
        uint64_t row[KP_MAX_OPPS];
        for (uint32_t j = 0; j < n; ++j) {
            row[j] = 0ULL;
        }
        if (full_epochs > 0ULL) {
            uint32_t end_opp = kp_dvfs_simulate_window(
                core->cluster_id, n, KP_DVFS_EPOCH_CS, full_epochs, NULL, NULL, (int32_t)i, row
            );
            if (n > 1U && end_opp == i && end_opp != 0U) {
                row[0] += full_epochs;
            }
        }
        (void)kp_dvfs_simulate_window(
            core->cluster_id, n, rem_cs, 1ULL, NULL, NULL, (int32_t)i, row
        );

        pos = kp_append_u32(buf, pos, 3072, core->opp_freqs_khz[i]);
        pos = kp_append_cstr(buf, pos, 3072, ":");
        for (uint32_t j = 0; j < n; ++j) {
            pos = kp_append_char(buf, pos, 3072, ' ');
            pos = kp_append_u64(buf, pos, 3072, row[j]);
        }
        pos = kp_append_char(buf, pos, 3072, '\n');
    }
    return (long)pos;
}

int kp_handle_proc_time_in_state(void *seq_file, void *unused_ns, void *unused_pid, void *task_ptr) {
    (void)unused_ns;
    (void)unused_pid;
    uint32_t count = kp_profile_data.core_count;
    if (count == 0U) {
        count = 1U;
    } else if (count > KP_MAX_CORES) {
        count = KP_MAX_CORES;
    }

    uint64_t task_mix = ((uint64_t)(uintptr_t)task_ptr >> 6) & 0xFFULL;
    char line[64];
    for (uint32_t cpu = 0; cpu < count; ++cpu) {
        const struct KernelProfileCoreEntry *core = &kp_profile_data.cores[cpu];
        size_t pos = kp_append_cstr(line, 0, sizeof(line), "cpu");
        pos = kp_append_u32(line, pos, sizeof(line), cpu);
        pos = kp_append_char(line, pos, sizeof(line), '\n');
        kp_call_seq_puts(seq_file, line);

        uint32_t n = core->opp_count;
        if (n > KP_MAX_OPPS) {
            n = KP_MAX_OPPS;
        }
        for (uint32_t i = 0; i < n; ++i) {
            uint64_t ticks = (i == 0U && ((cpu + task_mix) % 3U == 0U)) ? 1ULL : 0ULL;
            pos = kp_append_u32(line, 0, sizeof(line), core->opp_freqs_khz[i]);
            pos = kp_append_char(line, pos, sizeof(line), ' ');
            pos = kp_append_u64(line, pos, sizeof(line), ticks);
            pos = kp_append_char(line, pos, sizeof(line), '\n');
            kp_call_seq_puts(seq_file, line);
        }
    }
    return 0;
}
