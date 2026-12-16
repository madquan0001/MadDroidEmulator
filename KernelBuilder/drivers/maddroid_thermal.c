// SPDX-License-Identifier: GPL-2.0
/*
 * Multi-zone hardware thermal sensor & cooling device driver
 * (16 enabled SoC/skin/GPU/PMIC thermal zones + 5 CPU/GPU cooling devices).
 * Uses an unconditionally stable implicit-Euler RC thermal inertia model
 * driven by live kcpustat_cpu per-cluster busy% and OPP frequency, with
 * distinct per-zone thermal resistance & time constants (zero zone lockstep).
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/thermal.h>
#include <linux/maddroid_profile.h>

enum maddroid_tz_kind {
	MADDROID_TZ_CPU = 0,
	MADDROID_TZ_SOC_DIE = 1,
	MADDROID_TZ_SKIN = 2,
};

struct maddroid_tz_ctx {
	spinlock_t lock;
	s32 base_temp_mc;
	s32 cur_temp_mc;
	u32 load_gain_mc_per_pct;
	u64 update_interval_ns;
	s64 tau_ms;
	u64 last_update_ns;
	u32 step_counter;
	enum maddroid_tz_kind kind;
	int cpu_cluster_idx;
	s32 trip_temps[3];
	s32 trip_hyst;
};

static struct maddroid_tz_ctx *maddroid_gpuss0_ctx;

struct maddroid_cdev_ctx {
	unsigned long max_state;
	unsigned long cur_state;
};

static const struct maddroid_thermal_zone_v5 default_zones[MADDROID_MAX_THERMAL_ZONES] = {
	{ "skin-therm",  30800, 450 },
	{ "cpu-0-0",     34600, 1200 },
	{ "cpu-0-1",     34900, 1200 },
	{ "cpu-1-0",     36800, 1600 },
	{ "cpu-1-1",     37400, 1800 },
	{ "gpuss-0",     33200, 900 },
	{ "pm8550-tz",   31400, 350 },
	{ "quiet-therm", 30100, 300 },
};

static const struct maddroid_thermal_zone_v5 extra_soc_zones[] = {
	{ "cpu-1-2",     37100, 1500 },
	{ "cpu-1-3",     38200, 1800 },
	{ "gpuss-1",     33500, 950 },
	{ "nspss-0",     32900, 700 },
	{ "ddr-0",       31800, 600 },
	{ "pm8550b-tz",  31100, 400 },
	{ "xo-therm",    30400, 300 },
	{ "usb-therm",   29600, 300 },
};

static const struct maddroid_thermal_zone_v5 extra_tensor_zones[] = {
	{ "TPU",           33400, 900 },
	{ "AUR",           32600, 700 },
	{ "isp_therm",     32100, 600 },
	{ "gnss_tcxo_therm", 30600, 350 },
	{ "neutral_therm", 30200, 300 },
	{ "usb_pwr_therm", 29500, 300 },
	{ "qi_therm",      29800, 300 },
	{ "rf1_therm",     30900, 400 },
};

static const struct maddroid_thermal_zone_v5 extra_exynos_zones[] = {
	{ "NPU",           33100, 800 },
	{ "ISP",           32400, 700 },
	{ "DRAM",          31900, 600 },
	{ "s2mps26-tz",    31200, 400 },
	{ "chg-therm",     30300, 350 },
	{ "ap-therm",      30800, 400 },
	{ "pa-therm",      30100, 300 },
	{ "usb-therm",     29500, 300 },
};

static const struct maddroid_thermal_zone_v5 extra_mtk_zones[] = {
	{ "soc_max",       35400, 1100 },
	{ "mdla",          33000, 800 },
	{ "dram",          31800, 600 },
	{ "mt6363-tz",     31200, 400 },
	{ "board_therm",   30500, 350 },
	{ "chg_therm",     30200, 350 },
	{ "pa_therm",      30100, 300 },
	{ "usb_therm",     29600, 300 },
};

static s32 compute_zone_target_mc(const struct maddroid_tz_ctx *ctx)
{
	u32 total_busy = maddroid_cpu_get_total_busy_pct();
	s32 target = ctx->base_temp_mc;

	if (ctx->kind == MADDROID_TZ_CPU && ctx->cpu_cluster_idx >= 0) {
		unsigned int c = (unsigned int)ctx->cpu_cluster_idx;
		u32 self_busy = maddroid_cpu_get_cluster_busy_pct(c);
		u32 cur_khz = maddroid_cpufreq_get_cluster_khz(c);
		u32 max_khz = maddroid_cpufreq_get_cluster_max_khz(c);
		u32 freq_scale = 50U;
		u32 eff_power;

		if (max_khz > 0 && cur_khz > 0) {
			u32 ratio = (u32)(((u64)cur_khz * 100ULL) / (u64)max_khz);

			if (ratio > 100U)
				ratio = 100U;
			freq_scale = 35U + (ratio * 65U) / 100U;
		}
		eff_power = (self_busy * freq_scale) / 100U;
		target += (s32)(eff_power * ctx->load_gain_mc_per_pct) + (s32)(total_busy * 58U);
	} else {
		/* Distinct per-zone thermal coupling: PMIC warms strongly with VRM current while idle GPU stays cooler */
		target += (s32)(total_busy * ctx->load_gain_mc_per_pct);
	}

	if (target > ctx->trip_temps[1] - 2000)
		target = ctx->trip_temps[1] - 2000;
	return target;
}

static int maddroid_tz_get_temp(struct thermal_zone_device *tz, int *temp)
{
	struct maddroid_tz_ctx *ctx = tz->devdata;
	u64 now_ns = ktime_get_boottime_ns();
	s32 target = compute_zone_target_mc(ctx);
	unsigned long flags;
	s32 result;

	spin_lock_irqsave(&ctx->lock, flags);
	if (now_ns > ctx->last_update_ns &&
	    (now_ns - ctx->last_update_ns) >= ctx->update_interval_ns) {
		s64 dt_ms = (s64)((now_ns - ctx->last_update_ns) / 1000000ULL);
		s32 diff = target - ctx->cur_temp_mc;
		s32 delta;
		u32 r = maddroid_prng_next();

		if (dt_ms > 3500LL)
			dt_ms = 3500LL;

		delta = (s32)(((s64)diff * dt_ms) / (ctx->tau_ms + dt_ms));
		ctx->step_counter++;

		if (diff >= 300 || diff <= -300) {
			s32 micro = 0;

			if (delta == 0)
				delta = (diff > 0) ? 100 : -100;
			/* Small independent ADC LSB variation aligned with ramp direction (prevents cross-zone lockstep) */
			if ((ctx->step_counter & 1U) == 0U && (delta >= 200 || delta <= -200))
				micro = ((r & 1U) != 0U) ? 100 : -100;
			ctx->cur_temp_mc += delta + micro;
		} else {
			s32 jitter = ((r % 3U) == 0U) ? 100 : (((r % 3U) == 1U) ? -100 : 0);

			ctx->cur_temp_mc += delta + jitter;
			if (ctx->cur_temp_mc < target - 200)
				ctx->cur_temp_mc = target - 200;
			if (ctx->cur_temp_mc > target + 200)
				ctx->cur_temp_mc = target + 200;
		}

		if (ctx->cur_temp_mc < ctx->base_temp_mc - 400)
			ctx->cur_temp_mc = ctx->base_temp_mc - 400;
		if (ctx->cur_temp_mc > ctx->trip_temps[1])
			ctx->cur_temp_mc = ctx->trip_temps[1];

		ctx->last_update_ns = now_ns;
	}
	result = ((ctx->cur_temp_mc + 50) / 100) * 100;
	spin_unlock_irqrestore(&ctx->lock, flags);

	*temp = result;
	return 0;
}

static int maddroid_tz_get_trip_type(struct thermal_zone_device *tz, int trip,
				     enum thermal_trip_type *type)
{
	switch (trip) {
	case 0:
		*type = THERMAL_TRIP_PASSIVE;
		return 0;
	case 1:
		*type = THERMAL_TRIP_HOT;
		return 0;
	case 2:
		*type = THERMAL_TRIP_CRITICAL;
		return 0;
	default:
		return -EINVAL;
	}
}

static int maddroid_tz_get_trip_temp(struct thermal_zone_device *tz, int trip,
				     int *temp)
{
	struct maddroid_tz_ctx *ctx = tz->devdata;

	if (trip < 0 || trip >= 3)
		return -EINVAL;
	*temp = ctx->trip_temps[trip];
	return 0;
}

static int maddroid_tz_get_trip_hyst(struct thermal_zone_device *tz, int trip,
				     int *hyst)
{
	struct maddroid_tz_ctx *ctx = tz->devdata;

	if (trip < 0 || trip >= 3)
		return -EINVAL;
	*hyst = ctx->trip_hyst;
	return 0;
}

static struct thermal_zone_device_ops maddroid_tz_ops = {
	.get_temp = maddroid_tz_get_temp,
	.get_trip_type = maddroid_tz_get_trip_type,
	.get_trip_temp = maddroid_tz_get_trip_temp,
	.get_trip_hyst = maddroid_tz_get_trip_hyst,
};

s32 maddroid_thermal_get_gpu_temp_mc(void)
{
	struct maddroid_tz_ctx *ctx = maddroid_gpuss0_ctx;
	unsigned long flags;
	s32 result;

	if (!ctx)
		return 33400;

	spin_lock_irqsave(&ctx->lock, flags);
	result = ((ctx->cur_temp_mc + 50) / 100) * 100;
	spin_unlock_irqrestore(&ctx->lock, flags);
	return result;
}

static int maddroid_cdev_get_max_state(struct thermal_cooling_device *cdev,
				       unsigned long *state)
{
	struct maddroid_cdev_ctx *ctx = cdev->devdata;

	*state = ctx->max_state;
	return 0;
}

static int maddroid_cdev_get_cur_state(struct thermal_cooling_device *cdev,
				       unsigned long *state)
{
	struct maddroid_cdev_ctx *ctx = cdev->devdata;

	*state = ctx->cur_state;
	return 0;
}

static int maddroid_cdev_set_cur_state(struct thermal_cooling_device *cdev,
				       unsigned long state)
{
	struct maddroid_cdev_ctx *ctx = cdev->devdata;

	if (state > ctx->max_state)
		return -EINVAL;
	ctx->cur_state = state;
	return 0;
}

static const struct thermal_cooling_device_ops maddroid_cdev_ops = {
	.get_max_state = maddroid_cdev_get_max_state,
	.get_cur_state = maddroid_cdev_get_cur_state,
	.set_cur_state = maddroid_cdev_set_cur_state,
};

static void register_enabled_zone(const struct maddroid_thermal_zone_v5 *src)
{
	struct maddroid_tz_ctx *ctx;
	struct thermal_zone_device *tz;
	enum maddroid_tz_kind kind;

	if (strncmp(src->name, "cpu-", 4) == 0 ||
	    strcmp(src->name, "BIG") == 0 ||
	    strcmp(src->name, "MID") == 0 ||
	    strcmp(src->name, "LITTLE") == 0)
		kind = MADDROID_TZ_CPU;
	else if (strncmp(src->name, "gpuss-", 6) == 0 ||
		 strcmp(src->name, "G3D") == 0 ||
		 strcmp(src->name, "TPU") == 0 ||
		 strcmp(src->name, "AUR") == 0 ||
		 strncmp(src->name, "nspss-", 6) == 0 ||
		 strncmp(src->name, "ddr-", 4) == 0 ||
		 strncmp(src->name, "pm8550", 6) == 0 ||
		 strncmp(src->name, "s2mpg", 5) == 0 ||
		 strncmp(src->name, "s2mps", 5) == 0 ||
		 strncmp(src->name, "mt636", 5) == 0)
		kind = MADDROID_TZ_SOC_DIE;
	else
		kind = MADDROID_TZ_SKIN;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;
	spin_lock_init(&ctx->lock);
	ctx->base_temp_mc = ((src->base_temp_mc + 50) / 100) * 100;
	ctx->cur_temp_mc = ctx->base_temp_mc;
	ctx->kind = kind;

	if (strncmp(src->name, "cpu-0-", 6) == 0 || strcmp(src->name, "LITTLE") == 0) {
		ctx->cpu_cluster_idx = 0;
		ctx->load_gain_mc_per_pct = 215U;
		ctx->tau_ms = (src->name[0] == 'c' && src->name[6] == '1') ? 4700LL : 4300LL;
	} else if (strncmp(src->name, "cpu-1-3", 7) == 0 || strcmp(src->name, "BIG") == 0) {
		ctx->cpu_cluster_idx = (strcmp(src->name, "BIG") == 0) ? 2 : 3;
		ctx->load_gain_mc_per_pct = 255U;
		ctx->tau_ms = 4100LL;
	} else if (strncmp(src->name, "cpu-1-2", 7) == 0) {
		ctx->cpu_cluster_idx = 2;
		ctx->load_gain_mc_per_pct = 240U;
		ctx->tau_ms = 4450LL;
	} else if (strncmp(src->name, "cpu-1-", 6) == 0 || strcmp(src->name, "MID") == 0) {
		ctx->cpu_cluster_idx = 1;
		ctx->load_gain_mc_per_pct = 230U;
		ctx->tau_ms = (src->name[0] == 'c' && src->name[6] == '1') ? 4650LL : 4350LL;
	} else {
		ctx->cpu_cluster_idx = -1;
		if (strncmp(src->name, "pm8550b", 7) == 0) {
			ctx->load_gain_mc_per_pct = 92U;
			ctx->tau_ms = 8600LL;
		} else if (strncmp(src->name, "pm8550", 6) == 0) {
			/* Primary SoC PMIC VRM warms strongly under all-core CPU draw */
			ctx->load_gain_mc_per_pct = 118U;
			ctx->tau_ms = 7100LL;
		} else if (strncmp(src->name, "gpuss-1", 7) == 0) {
			/* Idle GPU receives only weak lateral SoC conduction during CPU-only load */
			ctx->load_gain_mc_per_pct = 34U;
			ctx->tau_ms = 13600LL;
		} else if (strncmp(src->name, "gpuss-0", 7) == 0) {
			ctx->load_gain_mc_per_pct = 29U;
			ctx->tau_ms = 12200LL;
		} else if (strncmp(src->name, "ddr-", 4) == 0) {
			ctx->load_gain_mc_per_pct = 66U;
			ctx->tau_ms = 9700LL;
		} else if (strncmp(src->name, "nspss-", 6) == 0) {
			ctx->load_gain_mc_per_pct = 38U;
			ctx->tau_ms = 12900LL;
		} else if (strncmp(src->name, "quiet-", 6) == 0) {
			ctx->load_gain_mc_per_pct = 32U;
			ctx->tau_ms = 26000LL;
		} else if (strncmp(src->name, "xo-", 3) == 0) {
			ctx->load_gain_mc_per_pct = 41U;
			ctx->tau_ms = 19500LL;
		} else if (strncmp(src->name, "usb-", 4) == 0) {
			ctx->load_gain_mc_per_pct = 24U;
			ctx->tau_ms = 28000LL;
		} else {
			ctx->load_gain_mc_per_pct = 46U;
			ctx->tau_ms = 22000LL;
		}
	}

	if (kind == MADDROID_TZ_CPU) {
		ctx->update_interval_ns = 200000000ULL;
		ctx->trip_temps[0] = 85000;
		ctx->trip_temps[1] = 95000;
		ctx->trip_temps[2] = 110000;
		ctx->trip_hyst = 2000;
	} else if (kind == MADDROID_TZ_SOC_DIE) {
		ctx->update_interval_ns = 300000000ULL;
		ctx->trip_temps[0] = 80000;
		ctx->trip_temps[1] = 90000;
		ctx->trip_temps[2] = 105000;
		ctx->trip_hyst = 2000;
	} else {
		ctx->update_interval_ns = 500000000ULL;
		ctx->trip_temps[0] = 45000;
		ctx->trip_temps[1] = 52000;
		ctx->trip_temps[2] = 60000;
		ctx->trip_hyst = 1000;
	}
	ctx->last_update_ns = ktime_get_boottime_ns();

	tz = thermal_zone_device_register(src->name, 3, 0, ctx,
					  &maddroid_tz_ops, NULL, 0, 0);
	if (IS_ERR(tz)) {
		kfree(ctx);
		return;
	}
	if (!maddroid_gpuss0_ctx &&
	    (strncmp(src->name, "gpuss-0", 7) == 0 || strcmp(src->name, "G3D") == 0))
		maddroid_gpuss0_ctx = ctx;
	thermal_zone_device_enable(tz);
}

static void register_cooling_dev(const char *type, unsigned long max_state)
{
	struct maddroid_cdev_ctx *ctx;
	struct thermal_cooling_device *cdev;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return;
	ctx->max_state = max_state;
	ctx->cur_state = 0;

	cdev = thermal_cooling_device_register(type, ctx, &maddroid_cdev_ops);
	if (IS_ERR(cdev))
		kfree(ctx);
}

static int __init maddroid_thermal_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	unsigned int count = MADDROID_MAX_THERMAL_ZONES;
	unsigned int i;

	if (maddroid_profile_enabled() && p->thermal_zone_count > 0 &&
	    p->thermal_zone_count <= MADDROID_MAX_THERMAL_ZONES)
		count = p->thermal_zone_count;

	for (i = 0; i < count; i++) {
		const struct maddroid_thermal_zone_v5 *src;

		if (maddroid_profile_enabled() && i < p->thermal_zone_count &&
		    p->thermal_zones[i].name[0] != '\0')
			src = &p->thermal_zones[i];
		else
			src = &default_zones[i];
		register_enabled_zone(src);
	}

	if (maddroid_profile_enabled() && strncmp(p->cpufreq_driver_name, "gs-", 3) == 0) {
		for (i = 0; i < ARRAY_SIZE(extra_tensor_zones); i++)
			register_enabled_zone(&extra_tensor_zones[i]);
	} else if (maddroid_profile_enabled() && strncmp(p->cpufreq_driver_name, "exynos", 6) == 0) {
		for (i = 0; i < ARRAY_SIZE(extra_exynos_zones); i++)
			register_enabled_zone(&extra_exynos_zones[i]);
	} else if (maddroid_profile_enabled() && strncmp(p->cpufreq_driver_name, "mtk", 3) == 0) {
		for (i = 0; i < ARRAY_SIZE(extra_mtk_zones); i++)
			register_enabled_zone(&extra_mtk_zones[i]);
	} else {
		for (i = 0; i < ARRAY_SIZE(extra_soc_zones); i++)
			register_enabled_zone(&extra_soc_zones[i]);
	}

	/* Register authentic mobile SoC passive CPU/GPU thermal cooling devices (zero fans) */
	register_cooling_dev("thermal-cpufreq-0", 11);
	register_cooling_dev("thermal-cpufreq-1", 12);
	register_cooling_dev("thermal-cpufreq-2", 14);
	register_cooling_dev("thermal-cpufreq-3", 13);
	register_cooling_dev("gpu", 7);

	return 0;
}
late_initcall(maddroid_thermal_init);
