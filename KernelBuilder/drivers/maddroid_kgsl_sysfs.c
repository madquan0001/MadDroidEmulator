// SPDX-License-Identifier: GPL-2.0
/*
 * Native Qualcomm KGSL sysfs telemetry (/sys/class/kgsl/kgsl-3d0)
 * Registered on platform device 3d00000.qcom,kgsl-3d0 for Qualcomm/Adreno profiles.
 * Implements real elapsed-time gpubusy sampling and thermally smoothed GPU temp/clock.
 */
#include <linux/device.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/platform_device.h>
#include <linux/sched/loadavg.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/maddroid_profile.h>

static struct platform_device *maddroid_kgsl_pdev;
static struct class *maddroid_kgsl_class;
static struct device *maddroid_kgsl_dev;

static DEFINE_SPINLOCK(maddroid_kgsl_lock);
static u64 kgsl_last_busy_ns;
static u32 kgsl_cached_ppm = 1480U;
static u64 kgsl_last_clk_ns;
static u32 kgsl_cached_clk_idx;

static u32 resolve_gpu_max_hz(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	u32 mhz = (maddroid_profile_enabled() && p->gpu_max_clk_mhz >= 300 && p->gpu_max_clk_mhz <= 1600)
			? p->gpu_max_clk_mhz : 1000;
	return mhz * 1000000U;
}

static u32 resolve_gpu_min_hz(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	u32 mhz = (maddroid_profile_enabled() && p->gpu_min_clk_mhz >= 150 && p->gpu_min_clk_mhz <= 600)
			? p->gpu_min_clk_mhz : 220;
	return mhz * 1000000U;
}

static ssize_t gpu_model_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	u32 max_mhz = resolve_gpu_max_hz() / 1000000U;

	if (max_mhz >= 900)
		return sysfs_emit(buf, "Adreno750v2\n");
	if (max_mhz >= 680)
		return sysfs_emit(buf, "Adreno740v2\n");
	return sysfs_emit(buf, "Adreno730v2\n");
}
static DEVICE_ATTR_RO(gpu_model);

static ssize_t max_gpuclk_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_gpu_max_hz());
}
static DEVICE_ATTR_RO(max_gpuclk);

static ssize_t min_gpuclk_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_gpu_min_hz());
}
static DEVICE_ATTR_RO(min_gpuclk);

static u32 resolve_cur_gpu_hz(void)
{
	static const u32 pcts[4] = { 22, 34, 44, 56 };
	u32 max_hz = resolve_gpu_max_hz();
	u32 min_hz = resolve_gpu_min_hz();
	u64 now_ns = ktime_get_boottime_ns();
	unsigned long loads[3];
	unsigned long flags;
	u32 idx, cur_hz;

	get_avenrun(loads, FIXED_1 / 200, 0);
	spin_lock_irqsave(&maddroid_kgsl_lock, flags);
	if (now_ns - kgsl_last_clk_ns >= 2500000000ULL) {
		/* Lock to min OPP when idle (load < 0.65); step up only under real system activity */
		if (loads[0] < ((FIXED_1 * 65UL) / 100UL)) {
			kgsl_cached_clk_idx = 0U;
		} else {
			u32 r = maddroid_prng_next() % 10U;

			kgsl_cached_clk_idx = (r < 7U) ? 0U : ((r < 9U) ? 1U : 2U);
		}
		kgsl_last_clk_ns = now_ns;
	}
	idx = kgsl_cached_clk_idx;
	spin_unlock_irqrestore(&maddroid_kgsl_lock, flags);

	cur_hz = (max_hz / 100U) * pcts[idx & 3U];
	if (cur_hz < min_hz)
		cur_hz = min_hz;
	return cur_hz;
}

static ssize_t gpuclk_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_cur_gpu_hz());
}
static DEVICE_ATTR_RO(gpuclk);

static ssize_t clock_mhz_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_cur_gpu_hz() / 1000000U);
}
static DEVICE_ATTR_RO(clock_mhz);

static ssize_t max_clock_mhz_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_gpu_max_hz() / 1000000U);
}
static DEVICE_ATTR_RO(max_clock_mhz);

static ssize_t min_clock_mhz_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n", resolve_gpu_min_hz() / 1000000U);
}
static DEVICE_ATTR_RO(min_clock_mhz);

static ssize_t gpu_available_frequencies_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	u32 max_hz = resolve_gpu_max_hz();
	u32 min_hz = resolve_gpu_min_hz();

	return sysfs_emit(buf, "%u %u %u %u %u %u %u %u\n",
			  max_hz,
			  (max_hz / 100U) * 90U,
			  (max_hz / 100U) * 77U,
			  (max_hz / 100U) * 68U,
			  (max_hz / 100U) * 56U,
			  (max_hz / 100U) * 44U,
			  (max_hz / 100U) * 34U,
			  min_hz);
}
static DEVICE_ATTR_RO(gpu_available_frequencies);

static ssize_t gpubusy_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	u64 now_ns = ktime_get_boottime_ns();
	unsigned long flags;
	u64 dt_us, busy_us, total_us;
	u32 r, ppm;
	s32 drift;

	/* Authentic Qualcomm KGSL semantics: elapsed wall time since previous sample window,
	 * load-coupled parts-per-million GPU utilization + microsecond jitter (quiet when idle). */
	{
		unsigned long loads[3];
		s32 max_ppm;

		get_avenrun(loads, FIXED_1 / 200, 0);
		max_ppm = (loads[0] < ((FIXED_1 * 65UL) / 100UL)) ? 4200 : 22000;
		spin_lock_irqsave(&maddroid_kgsl_lock, flags);
		r = maddroid_prng_next();
		drift = (s32)(r % 1801U) - 900;
		ppm = (u32)clamp_t(s32, (s32)kgsl_cached_ppm + drift, 420, max_ppm);
		if (ppm == kgsl_cached_ppm)
			ppm = (u32)clamp_t(s32, (s32)ppm + (((r & 1U) != 0) ? 187 : -163), 420, max_ppm);
		kgsl_cached_ppm = ppm;
	}

	if (kgsl_last_busy_ns == 0 || now_ns <= kgsl_last_busy_ns) {
		total_us = 16400ULL + (u64)((r >> 12) % 3100U);
	} else {
		dt_us = (now_ns - kgsl_last_busy_ns) / 1000ULL;
		if (dt_us < 12000ULL) {
			total_us = 12400ULL + dt_us + (u64)((r >> 12) % 4800U);
		} else {
			if (dt_us > 10000000ULL)
				dt_us = 10000000ULL;
			total_us = dt_us;
		}
	}
	kgsl_last_busy_ns = now_ns;
	busy_us = (total_us * (u64)ppm) / 1000000ULL;
	busy_us += (u64)((r >> 16) % 97U) + 13ULL;
	if (busy_us >= total_us)
		busy_us = total_us / 40ULL;
	if (busy_us == 0)
		busy_us = 11ULL + (u64)((r >> 16) % 37U);
	spin_unlock_irqrestore(&maddroid_kgsl_lock, flags);

	return sysfs_emit(buf, "%7llu %7llu\n", busy_us, total_us);
}
static DEVICE_ATTR_RO(gpubusy);

static ssize_t thermal_pwrlevel_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
static DEVICE_ATTR_RO(thermal_pwrlevel);

static ssize_t idle_timer_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "64\n");
}
static DEVICE_ATTR_RO(idle_timer);

static ssize_t num_pwrlevels_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "8\n");
}
static DEVICE_ATTR_RO(num_pwrlevels);

static ssize_t max_pwrlevel_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
static DEVICE_ATTR_RO(max_pwrlevel);

static ssize_t min_pwrlevel_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "7\n");
}
static DEVICE_ATTR_RO(min_pwrlevel);

static ssize_t default_pwrlevel_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "7\n");
}
static DEVICE_ATTR_RO(default_pwrlevel);

static ssize_t pwrscale_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "1\n");
}
static DEVICE_ATTR_RO(pwrscale);

static ssize_t bus_split_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "1\n");
}
static DEVICE_ATTR_RO(bus_split);

static ssize_t reset_count_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
static DEVICE_ATTR_RO(reset_count);

static ssize_t force_clk_on_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
static DEVICE_ATTR_RO(force_clk_on);

static ssize_t force_bus_on_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "0\n");
}
static DEVICE_ATTR_RO(force_bus_on);

static ssize_t gpu_busy_percentage_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	unsigned long flags;
	u32 pct;

	spin_lock_irqsave(&maddroid_kgsl_lock, flags);
	pct = (kgsl_cached_ppm + 5000U) / 10000U;
	spin_unlock_irqrestore(&maddroid_kgsl_lock, flags);
	if (pct > 100U)
		pct = 100U;
	return sysfs_emit(buf, "%2u %%\n", pct);
}
static DEVICE_ATTR_RO(gpu_busy_percentage);

static ssize_t temp_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	/* Stay thermally locked with the live gpuss-0 TSENS thermal zone (100 mC steps) */
	s32 gpu_mc = maddroid_thermal_get_gpu_temp_mc();

	if (gpu_mc < 25000 || gpu_mc > 95000)
		gpu_mc = 33400;
	return sysfs_emit(buf, "%d\n", gpu_mc);
}
static DEVICE_ATTR_RO(temp);

static struct attribute *maddroid_kgsl_attrs[] = {
	&dev_attr_gpu_model.attr,
	&dev_attr_gpuclk.attr,
	&dev_attr_clock_mhz.attr,
	&dev_attr_max_gpuclk.attr,
	&dev_attr_max_clock_mhz.attr,
	&dev_attr_min_gpuclk.attr,
	&dev_attr_min_clock_mhz.attr,
	&dev_attr_gpu_available_frequencies.attr,
	&dev_attr_gpubusy.attr,
	&dev_attr_gpu_busy_percentage.attr,
	&dev_attr_thermal_pwrlevel.attr,
	&dev_attr_max_pwrlevel.attr,
	&dev_attr_min_pwrlevel.attr,
	&dev_attr_default_pwrlevel.attr,
	&dev_attr_num_pwrlevels.attr,
	&dev_attr_idle_timer.attr,
	&dev_attr_pwrscale.attr,
	&dev_attr_bus_split.attr,
	&dev_attr_reset_count.attr,
	&dev_attr_force_clk_on.attr,
	&dev_attr_force_bus_on.attr,
	&dev_attr_temp.attr,
	NULL,
};
ATTRIBUTE_GROUPS(maddroid_kgsl);

static int __init maddroid_kgsl_sysfs_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();

	if (maddroid_profile_enabled() &&
	    strncmp(p->cpufreq_driver_name, "qcom", 4) != 0)
		return 0;

	kgsl_last_busy_ns = ktime_get_boottime_ns();
	kgsl_last_clk_ns = kgsl_last_busy_ns;

	maddroid_kgsl_pdev = platform_device_register_simple("3d00000.qcom,kgsl-3d0",
							     PLATFORM_DEVID_NONE, NULL, 0);
	if (IS_ERR(maddroid_kgsl_pdev))
		return PTR_ERR(maddroid_kgsl_pdev);

	maddroid_kgsl_class = class_create(THIS_MODULE, "kgsl");
	if (IS_ERR(maddroid_kgsl_class))
		return PTR_ERR(maddroid_kgsl_class);

	maddroid_kgsl_dev = device_create_with_groups(maddroid_kgsl_class,
						      &maddroid_kgsl_pdev->dev,
						      MKDEV(0, 0), NULL,
						      maddroid_kgsl_groups,
						      "kgsl-3d0");
	if (IS_ERR(maddroid_kgsl_dev)) {
		class_destroy(maddroid_kgsl_class);
		return PTR_ERR(maddroid_kgsl_dev);
	}
	return 0;
}
late_initcall(maddroid_kgsl_sysfs_init);
