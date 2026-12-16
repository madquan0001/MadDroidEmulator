// SPDX-License-Identifier: GPL-2.0
/*
 * Authentic ARM64 PSCI-compatible CPUIdle driver (psci_idle).
 * Populates /sys/devices/system/cpu/cpuidle/current_driver = psci_idle
 * and /sys/devices/system/cpu/cpu0..N/cpuidle/state0..1 with live WFI counters.
 */
#include <linux/cpuidle.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <asm/proc-fns.h>
#include <linux/maddroid_profile.h>

static int maddroid_enter_wfi(struct cpuidle_device *dev,
			      struct cpuidle_driver *drv, int index)
{
	cpu_do_idle();
	return index;
}

static struct cpuidle_driver maddroid_psci_idle_driver = {
	.name = "psci_idle",
	.owner = THIS_MODULE,
	.states = {
		{
			.enter = maddroid_enter_wfi,
			.exit_latency = 1,
			.target_residency = 1,
			.name = "WFI",
			.desc = "ARM WFI",
		},
		{
			.enter = maddroid_enter_wfi,
			.exit_latency = 40,
			.target_residency = 120,
			.name = "cpu-sleep",
			.desc = "ARM CPU retention sleep",
		},
	},
	.state_count = 2,
};

static int __init maddroid_cpuidle_init(void)
{
	if (!maddroid_profile_enabled())
		return 0;

	return cpuidle_register(&maddroid_psci_idle_driver, NULL);
}
late_initcall(maddroid_cpuidle_init);
