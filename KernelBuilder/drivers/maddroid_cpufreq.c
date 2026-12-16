// SPDX-License-Identifier: GPL-2.0
/*
 * Multi-cluster profile-driven CPUFreq driver (replaces dummy_cpufreq).
 * Creates exactly N authentic Linux cpufreq policies (e.g. policy0/2/4/7)
 * matching each profile's SoC cluster layout, OPP tables, and EAS schedutil,
 * plus live kcpustat_cpu busy% telemetry for thermal and PMIC battery drivers.
 */
#include <linux/cpufreq.h>
#include <linux/cpumask.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/sched/loadavg.h>
#include <linux/sched/stat.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/maddroid_profile.h>

static DEFINE_SPINLOCK(maddroid_cpufreq_lock);
static DEFINE_SPINLOCK(maddroid_busy_lock);

static u32 cluster_cur_freq_khz[MADDROID_MAX_CLUSTERS];
static u32 cluster_cur_idx[MADDROID_MAX_CLUSTERS];
static u32 cluster_opp_count[MADDROID_MAX_CLUSTERS];
static struct cpufreq_frequency_table *cluster_tables[MADDROID_MAX_CLUSTERS];

/* Live per-CPU kcpustat busy-time sliding window (150 ms cadence) */
#define MADDROID_BUSY_SAMPLE_NS 150000000ULL
static bool busy_state_init;
static u64 busy_last_sample_ns;
static u64 prev_cpu_busy_ns[MADDROID_MAX_CPUS];
static u32 cached_cluster_busy_pct[MADDROID_MAX_CLUSTERS];
static u32 cached_total_busy_pct;

static u32 default_opps_khz[MADDROID_MAX_CLUSTERS][8] = {
	{ 307200, 556800, 825600, 1113600, 1401600, 1747200, 2016000, 2265600 },
	{ 518400, 844800, 1171200, 1555200, 1958400, 2380800, 2688000, 2956800 },
	{ 518400, 844800, 1248000, 1651200, 2054400, 2496000, 2860800, 3148800 },
	{ 672000, 1056000, 1478400, 1920000, 2380800, 2803200, 3187200, 3398400 },
};

static u32 default_masks[MADDROID_MAX_CLUSTERS] = { 0x03, 0x0c, 0x70, 0x80 };

static unsigned int maddroid_cpu_to_cluster(unsigned int cpu)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();

	if (maddroid_profile_enabled() && cpu < MADDROID_MAX_CPUS) {
		u8 c = p->cpu_cluster_id[cpu];

		if (c < MADDROID_MAX_CLUSTERS && c < p->cluster_count)
			return c;
	}
	if (cpu <= 1)
		return 0;
	if (cpu <= 3)
		return 1;
	if (cpu <= 6)
		return 2;
	return 3;
}

static u64 read_cpu_busy_ns(unsigned int cpu)
{
	struct kernel_cpustat *kcs = &kcpustat_cpu(cpu);

	return kcs->cpustat[CPUTIME_USER] +
	       kcs->cpustat[CPUTIME_NICE] +
	       kcs->cpustat[CPUTIME_SYSTEM] +
	       kcs->cpustat[CPUTIME_IRQ] +
	       kcs->cpustat[CPUTIME_SOFTIRQ];
}

static void refresh_cpu_busy_locked(u64 now_ns)
{
	unsigned int cpu;
	u64 dt_ns;
	u32 cluster_sum[MADDROID_MAX_CLUSTERS] = { 0 };
	u32 cluster_cnt[MADDROID_MAX_CLUSTERS] = { 0 };
	u32 total_sum = 0;
	u32 total_cnt = 0;
	unsigned int c;

	if (!busy_state_init) {
		for_each_online_cpu(cpu) {
			if (cpu < MADDROID_MAX_CPUS)
				prev_cpu_busy_ns[cpu] = read_cpu_busy_ns(cpu);
		}
		busy_last_sample_ns = now_ns;
		busy_state_init = true;
		return;
	}

	if (now_ns <= busy_last_sample_ns ||
	    (now_ns - busy_last_sample_ns) < MADDROID_BUSY_SAMPLE_NS)
		return;

	dt_ns = now_ns - busy_last_sample_ns;
	for_each_online_cpu(cpu) {
		u64 cur_busy, delta_busy;
		u32 pct;

		if (cpu >= MADDROID_MAX_CPUS)
			continue;
		cur_busy = read_cpu_busy_ns(cpu);
		delta_busy = (cur_busy > prev_cpu_busy_ns[cpu]) ? (cur_busy - prev_cpu_busy_ns[cpu]) : 0ULL;
		prev_cpu_busy_ns[cpu] = cur_busy;

		pct = (u32)div64_u64(delta_busy * 100ULL, dt_ns);
		if (pct > 100U)
			pct = 100U;

		c = maddroid_cpu_to_cluster(cpu);
		if (c < MADDROID_MAX_CLUSTERS) {
			cluster_sum[c] += pct;
			cluster_cnt[c]++;
		}
		total_sum += pct;
		total_cnt++;
	}

	for (c = 0; c < MADDROID_MAX_CLUSTERS; c++) {
		if (cluster_cnt[c] > 0)
			cached_cluster_busy_pct[c] = cluster_sum[c] / cluster_cnt[c];
	}
	if (total_cnt > 0)
		cached_total_busy_pct = total_sum / total_cnt;
	busy_last_sample_ns = now_ns;
}

static void maybe_refresh_cpu_busy_nonblocking(void)
{
	unsigned long flags;
	u64 now_ns = ktime_get_boottime_ns();

	if (busy_state_init &&
	    (now_ns <= busy_last_sample_ns ||
	     (now_ns - busy_last_sample_ns) < MADDROID_BUSY_SAMPLE_NS))
		return;

	if (spin_trylock_irqsave(&maddroid_busy_lock, flags)) {
		refresh_cpu_busy_locked(now_ns);
		spin_unlock_irqrestore(&maddroid_busy_lock, flags);
	}
}

u32 maddroid_cpu_get_cluster_busy_pct(unsigned int cluster)
{
	unsigned long flags;
	u32 pct;

	if (cluster >= MADDROID_MAX_CLUSTERS)
		return 0;

	spin_lock_irqsave(&maddroid_busy_lock, flags);
	refresh_cpu_busy_locked(ktime_get_boottime_ns());
	pct = cached_cluster_busy_pct[cluster];
	spin_unlock_irqrestore(&maddroid_busy_lock, flags);
	return pct;
}

u32 maddroid_cpu_get_total_busy_pct(void)
{
	unsigned long flags;
	u32 pct;

	spin_lock_irqsave(&maddroid_busy_lock, flags);
	refresh_cpu_busy_locked(ktime_get_boottime_ns());
	pct = cached_total_busy_pct;
	spin_unlock_irqrestore(&maddroid_busy_lock, flags);
	return pct;
}

static unsigned int maddroid_cpufreq_get(unsigned int cpu)
{
	unsigned int c = maddroid_cpu_to_cluster(cpu);

	return cluster_cur_freq_khz[c];
}

u32 maddroid_cpufreq_get_cluster_khz(unsigned int cluster)
{
	if (cluster >= MADDROID_MAX_CLUSTERS)
		return 0;
	return cluster_cur_freq_khz[cluster];
}

u32 maddroid_cpufreq_get_cluster_max_khz(unsigned int cluster)
{
	u32 cnt;

	if (cluster >= MADDROID_MAX_CLUSTERS || !cluster_tables[cluster])
		return 2400000U;
	cnt = cluster_opp_count[cluster];
	if (cnt == 0)
		return 2400000U;
	return cluster_tables[cluster][cnt - 1].frequency;
}

/*
 * Honor schedutil / governor OPP requests immediately (authentic OSM/EPSS DVFS
 * switches in ~50 us). Never reject or partially clamp fast_switch, otherwise
 * schedutil caches next_freq == target_freq and leaves a cluster stuck at low OPP.
 */
static unsigned int maddroid_cpufreq_apply_cluster(struct cpufreq_policy *policy,
						   unsigned int c,
						   unsigned int req_idx)
{
	unsigned long flags;
	unsigned int count;
	u32 freq;

	if (!policy->freq_table || c >= MADDROID_MAX_CLUSTERS)
		return cluster_cur_freq_khz[c < MADDROID_MAX_CLUSTERS ? c : 0];

	spin_lock_irqsave(&maddroid_cpufreq_lock, flags);
	count = cluster_opp_count[c];
	if (count == 0) {
		freq = cluster_cur_freq_khz[c];
		spin_unlock_irqrestore(&maddroid_cpufreq_lock, flags);
		return freq;
	}
	if (req_idx >= count)
		req_idx = count - 1;

	if (policy->freq_table[req_idx].frequency != CPUFREQ_TABLE_END) {
		cluster_cur_idx[c] = req_idx;
		cluster_cur_freq_khz[c] = policy->freq_table[req_idx].frequency;
	}
	freq = cluster_cur_freq_khz[c];
	spin_unlock_irqrestore(&maddroid_cpufreq_lock, flags);

	maybe_refresh_cpu_busy_nonblocking();
	return freq;
}

static int maddroid_cpufreq_target_index(struct cpufreq_policy *policy,
					 unsigned int index)
{
	unsigned int c = maddroid_cpu_to_cluster(policy->cpu);

	(void)maddroid_cpufreq_apply_cluster(policy, c, index);
	return 0;
}

static unsigned int maddroid_cpufreq_fast_switch(struct cpufreq_policy *policy,
						 unsigned int target_freq)
{
	unsigned int c = maddroid_cpu_to_cluster(policy->cpu);
	int idx = cpufreq_frequency_table_target(policy, target_freq, CPUFREQ_RELATION_L);

	if (idx >= 0)
		return maddroid_cpufreq_apply_cluster(policy, c, (unsigned int)idx);
	return cluster_cur_freq_khz[c];
}

static int maddroid_cpufreq_init(struct cpufreq_policy *policy)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	unsigned int c = maddroid_cpu_to_cluster(policy->cpu);
	struct cpufreq_frequency_table *table;
	u32 mask;
	u32 opp_count;
	unsigned int i, k;

	if (maddroid_profile_enabled() && c < p->cluster_count &&
	    p->clusters[c].opp_count >= 2 && p->clusters[c].opp_count <= MADDROID_MAX_OPPS) {
		mask = p->clusters[c].cpu_mask;
		opp_count = p->clusters[c].opp_count;
	} else {
		mask = default_masks[c];
		opp_count = 8;
	}

	cpumask_clear(policy->cpus);
	if (policy->cpu < 32 && (mask & (1U << policy->cpu))) {
		for_each_online_cpu(k) {
			if (k < 32 && (mask & (1U << k)))
				cpumask_set_cpu(k, policy->cpus);
		}
	} else {
		cpumask_set_cpu(policy->cpu, policy->cpus);
	}

	if (!cluster_tables[c]) {
		table = kcalloc(opp_count + 1, sizeof(*table), GFP_KERNEL);
		if (!table)
			return -ENOMEM;

		for (i = 0; i < opp_count; i++) {
			u32 freq;

			if (maddroid_profile_enabled() && c < p->cluster_count &&
			    p->clusters[c].opp_count >= 2)
				freq = p->clusters[c].opps_khz[i];
			else
				freq = default_opps_khz[c][i];
			table[i].driver_data = i;
			table[i].frequency = freq;
		}
		table[opp_count].frequency = CPUFREQ_TABLE_END;
		cluster_tables[c] = table;
		cluster_opp_count[c] = opp_count;
		if (maddroid_profile_enabled() && c < p->cluster_count &&
		    p->clusters[c].initial_freq_khz > 0) {
			u32 want = p->clusters[c].initial_freq_khz;
			unsigned int best = opp_count / 2;

			for (i = 0; i < opp_count; i++) {
				if (table[i].frequency >= want) {
					best = i;
					break;
				}
			}
			cluster_cur_idx[c] = best;
			cluster_cur_freq_khz[c] = table[best].frequency;
		} else {
			cluster_cur_idx[c] = opp_count / 2;
			cluster_cur_freq_khz[c] = table[opp_count / 2].frequency;
		}
	}

	policy->freq_table = cluster_tables[c];
	policy->cpuinfo.transition_latency = 50000;
	policy->fast_switch_possible = true;
	return 0;
}

static struct cpufreq_driver maddroid_cpufreq_driver = {
	.name = "qcom-cpufreq-hw",
	.flags = CPUFREQ_HAVE_GOVERNOR_PER_POLICY | CPUFREQ_NEED_INITIAL_FREQ_CHECK,
	.verify = cpufreq_generic_frequency_table_verify,
	.target_index = maddroid_cpufreq_target_index,
	.fast_switch = maddroid_cpufreq_fast_switch,
	.get = maddroid_cpufreq_get,
	.init = maddroid_cpufreq_init,
	.attr = cpufreq_generic_attr,
};

static int __init maddroid_cpufreq_driver_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();

	if (maddroid_profile_enabled() && p->cpufreq_driver_name[0] != '\0') {
		strscpy(maddroid_cpufreq_driver.name, p->cpufreq_driver_name,
			sizeof(maddroid_cpufreq_driver.name));
	}
	return cpufreq_register_driver(&maddroid_cpufreq_driver);
}
late_initcall(maddroid_cpufreq_driver_init);
