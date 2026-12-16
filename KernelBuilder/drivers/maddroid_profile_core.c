// SPDX-License-Identifier: GPL-2.0
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/utsname.h>
#include <linux/maddroid_profile.h>

/*
 * Embedded profile descriptor stamped per-VM into uncompressed ARM64 Image
 * by MadDroidKernel's KernelArtifactComposer. Aligned to 4 KiB for fast lookup.
 */
struct maddroid_profile_v5 maddroid_active_profile __aligned(4096) = {
	.magic_sig = MADDROID_PROFILE_V5_SIG,
	.magic = MADDROID_PROFILE_V5_MAGIC,
	.version = MADDROID_PROFILE_V5_VERSION,
	.enabled = 0,
	.struct_size = sizeof(struct maddroid_profile_v5),
	.cpu_count = 8,
	.cluster_count = 4,
	.thermal_zone_count = 8,
	.bogomips_x100 = 3840,
	.cpufreq_driver_name = "qcom-cpufreq-hw",
	.batt_platform_name = "c440000.qcom,spmi",
	.touch_device_name = "sec_touchscreen",
	.touch_vendor_id = 0x04e8,
	.touch_product_id = 0x1001,
	.gpu_max_clk_mhz = 1000,
	.battery_capacity_mah = 5000,
	.battery_nominal_mv = 4184,
	.battery_temp_deci_c = 298,
	.battery_initial_pct = 82,
	.battery_cycle_count = 27,
	.gpu_min_clk_mhz = 220,
};

static DEFINE_SPINLOCK(maddroid_prng_lock);
static u64 maddroid_prng_state = 0x9e3779b97f4a7c15ULL;

const struct maddroid_profile_v5 *maddroid_get_profile(void)
{
	return &maddroid_active_profile;
}

u32 maddroid_prng_next(void)
{
	unsigned long flags;
	u64 x;

	spin_lock_irqsave(&maddroid_prng_lock, flags);
	x = maddroid_prng_state ^ ktime_get_ns();
	if (x == 0)
		x = 0x2545f4914f6cdd1dULL;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	maddroid_prng_state = x;
	spin_unlock_irqrestore(&maddroid_prng_lock, flags);
	return (u32)((x * 0x2545f4914f6cdd1dULL) >> 32);
}

static int __init maddroid_profile_uts_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();

	BUILD_BUG_ON(sizeof(struct maddroid_profile_v5) != 2452);

	if (!maddroid_profile_enabled())
		return 0;

	if (p->rng_seed != 0)
		maddroid_prng_state ^= p->rng_seed;

	if (p->uts_release[0] != '\0')
		strscpy(init_uts_ns.name.release, p->uts_release,
			sizeof(init_uts_ns.name.release));
	if (p->uts_version[0] != '\0')
		strscpy(init_uts_ns.name.version, p->uts_version,
			sizeof(init_uts_ns.name.version));

	return 0;
}
early_initcall(maddroid_profile_uts_init);
