/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _MADDROID_PROFILE_H
#define _MADDROID_PROFILE_H

#include <linux/types.h>

#define MADDROID_PROFILE_V5_SIG     "MADDROID_PROF_V5"
#define MADDROID_PROFILE_V5_MAGIC   0x3550444DU
#define MADDROID_PROFILE_V5_VERSION 5U
#define MADDROID_MAX_CPUS           12U
#define MADDROID_MAX_CLUSTERS       4U
#define MADDROID_MAX_OPPS           16U
#define MADDROID_MAX_THERMAL_ZONES  8U

struct maddroid_cluster_v5 {
	u32 cpu_mask;
	u32 opp_count;
	u32 min_freq_khz;
	u32 max_freq_khz;
	u32 initial_freq_khz;
	u32 reserved;
	u32 opps_khz[MADDROID_MAX_OPPS];
} __packed;

struct maddroid_thermal_zone_v5 {
	char name[24];
	s32 base_temp_mc;
	u32 variance_mc;
} __packed;

struct maddroid_profile_v5 {
	char magic_sig[16];
	u32 magic;
	u32 version;
	u32 enabled;
	u32 struct_size;

	u32 cpu_count;
	u32 cluster_count;
	u32 thermal_zone_count;
	u32 bogomips_x100;

	u64 hwcap2_clear_mask;
	u64 rng_seed;

	char uts_release[65];
	char uts_version[65];
	u8 pad0[6];
	char proc_version[256];
	char proc_cmdline[1024];
	char soc_hardware_line[96];
	char cpufreq_driver_name[32];
	char batt_platform_name[48];
	char touch_device_name[48];
	u16 touch_vendor_id;
	u16 touch_product_id;
	u32 gpu_max_clk_mhz;

	u32 midr_el1[MADDROID_MAX_CPUS];
	u32 cpu_capacity[MADDROID_MAX_CPUS];
	u8 cpu_cluster_id[MADDROID_MAX_CPUS];

	struct maddroid_cluster_v5 clusters[MADDROID_MAX_CLUSTERS];

	u32 battery_capacity_mah;
	u32 battery_nominal_mv;
	s32 battery_temp_deci_c;
	u32 battery_initial_pct;
	u32 battery_cycle_count;
	u32 gpu_min_clk_mhz;

	struct maddroid_thermal_zone_v5 thermal_zones[MADDROID_MAX_THERMAL_ZONES];
} __packed;

extern struct maddroid_profile_v5 maddroid_active_profile;

static inline bool maddroid_profile_enabled(void)
{
	return maddroid_active_profile.magic == MADDROID_PROFILE_V5_MAGIC &&
	       maddroid_active_profile.version == MADDROID_PROFILE_V5_VERSION &&
	       maddroid_active_profile.enabled != 0;
}

const struct maddroid_profile_v5 *maddroid_get_profile(void);
u32 maddroid_prng_next(void);
s32 maddroid_thermal_get_gpu_temp_mc(void);
u32 maddroid_cpufreq_get_cluster_khz(unsigned int cluster);
u32 maddroid_cpufreq_get_cluster_max_khz(unsigned int cluster);
u32 maddroid_cpu_get_cluster_busy_pct(unsigned int cluster);
u32 maddroid_cpu_get_total_busy_pct(void);

#endif /* _MADDROID_PROFILE_H */
