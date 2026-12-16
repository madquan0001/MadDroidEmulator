// SPDX-License-Identifier: GPL-2.0
/*
 * Profile-driven native OEM battery power_supply driver (replaces goldfish_battery).
 * Registered on a clean platform device (e.g. c440000.qcom,spmi) with real
 * Li-ion PMIC physics: USB 500 mA input budget minus dynamic CPU load current,
 * negative discharge under heavy multi-core load, Ohm's law internal resistance
 * voltage sag (R_int = 85 mOhm), and true continuous Coulomb integration dQ = I(t)*dt.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/platform_device.h>
#include <linux/power_supply.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/maddroid_profile.h>

static struct platform_device *maddroid_batt_pdev;
static struct power_supply *maddroid_psy_battery;
static struct power_supply *maddroid_psy_ac;
static struct power_supply *maddroid_psy_usb;

static DEFINE_SPINLOCK(maddroid_batt_lock);
static bool maddroid_batt_state_init;
static u64 maddroid_batt_last_temp_ns;
static u64 maddroid_batt_last_elec_ns;
static u64 maddroid_batt_last_coulomb_ns;
static int maddroid_batt_cached_temp_dc;
static int maddroid_batt_cached_mv_jitter;
static int maddroid_batt_cached_ua;
static int maddroid_batt_cached_avg_ua;
static s64 maddroid_batt_charge_uas;

/*
 * 5V 500mA USB-SDP buck-converted to ~4.1V cell rail at ~88% efficiency (~540 mA max).
 * At idle (~185 mA system draw), net battery current is ~+355 mA (charging).
 * Under 8-core 100% CPU burn (~1950 mA SoC draw, ~8 W), net current swings strongly
 * negative (~-1595 mA discharging) with realistic ~135 mV IR voltage sag (85 mOhm cell).
 */
#define MADDROID_USB_BUCK_IN_UA  540000
#define MADDROID_SYS_IDLE_UA     185000
#define MADDROID_CELL_RINT_MOHM  85

static void refresh_battery_telemetry_locked(const struct maddroid_profile_v5 *p,
					     int mah,
					     u32 total_busy_pct,
					     u64 now_ns)
{
	int base_temp = (p->battery_temp_deci_c >= 200 && p->battery_temp_deci_c <= 420)
			? p->battery_temp_deci_c : 298;
	int base_pct = (p->battery_initial_pct >= 20 && p->battery_initial_pct <= 95)
			? (int)p->battery_initial_pct : 82;
	s64 full_uah = (s64)mah * 985LL;
	s64 min_uas = ((full_uah * 20LL) / 100LL) * 3600LL;
	s64 max_uas = ((full_uah * 96LL) / 100LL) * 3600LL;

	if (!maddroid_batt_state_init) {
		u32 r = maddroid_prng_next();
		s64 base_uah = (full_uah * (s64)base_pct) / 100LL;
		int init_ua = 335000 + (int)(r % 42000U);

		maddroid_batt_state_init = true;
		maddroid_batt_cached_temp_dc = base_temp;
		maddroid_batt_cached_mv_jitter = (int)((r >> 16) % 3U) - 1;
		maddroid_batt_cached_ua = init_ua;
		maddroid_batt_cached_avg_ua = init_ua - 2800 + (int)((r >> 8) % 5600U);
		maddroid_batt_charge_uas = base_uah * 3600LL;
		maddroid_batt_last_temp_ns = now_ns;
		maddroid_batt_last_elec_ns = now_ns;
		maddroid_batt_last_coulomb_ns = now_ns;
		return;
	}

	/* True continuous Coulomb integration: dQ = I(t) * dt (in uA*s = 1/3600 uAh) */
	if (now_ns > maddroid_batt_last_coulomb_ns) {
		u64 dt_ns = now_ns - maddroid_batt_last_coulomb_ns;
		s64 dt_ms = (s64)(dt_ns / 1000000ULL);

		if (dt_ms > 0) {
			s64 delta_uas = ((s64)maddroid_batt_cached_ua * dt_ms) / 1000LL;

			maddroid_batt_charge_uas += delta_uas;
			if (maddroid_batt_charge_uas > max_uas)
				maddroid_batt_charge_uas = max_uas;
			if (maddroid_batt_charge_uas < min_uas)
				maddroid_batt_charge_uas = min_uas;
			maddroid_batt_last_coulomb_ns += (u64)dt_ms * 1000000ULL;
		}
	}

	/* Fuel-gauge ADC 4 Hz (250 ms) polling cadence coupled to live multi-core CPU load */
	if (now_ns > maddroid_batt_last_elec_ns &&
	    (now_ns - maddroid_batt_last_elec_ns) >= 250000000ULL) {
		u32 r = maddroid_prng_next();
		int jitter_ua = (int)((r >> 8) % 28001U) - 14000;
		int cpu_draw_ua = (int)total_busy_pct * 19500;
		int inst_ua = MADDROID_USB_BUCK_IN_UA - MADDROID_SYS_IDLE_UA - cpu_draw_ua + jitter_ua;

		if (inst_ua < -2400000)
			inst_ua = -2400000;
		if (inst_ua > 448000)
			inst_ua = 448000;

		/* Fast ADC tracking (75% new + 25% previous) so burn/idle transitions respond within ~500 ms */
		maddroid_batt_cached_ua = (maddroid_batt_cached_ua + inst_ua * 3) / 4;
		maddroid_batt_cached_avg_ua = (maddroid_batt_cached_avg_ua * 3 + maddroid_batt_cached_ua) / 4;
		maddroid_batt_cached_mv_jitter = (int)(r % 5U) - 2;
		maddroid_batt_last_elec_ns = now_ns;
	}

	/* Li-ion cell thermal inertia: warms gently under sustained heavy discharge (>800 mA) */
	if (now_ns > maddroid_batt_last_temp_ns &&
	    (now_ns - maddroid_batt_last_temp_ns) >= 4000000000ULL) {
		int target_t = base_temp;

		if (maddroid_batt_cached_ua < -600000)
			target_t += 12;
		else if (maddroid_batt_cached_ua < -200000)
			target_t += 5;

		if (maddroid_batt_cached_temp_dc < target_t)
			maddroid_batt_cached_temp_dc += 1;
		else if (maddroid_batt_cached_temp_dc > target_t)
			maddroid_batt_cached_temp_dc -= 1;

		if (maddroid_batt_cached_temp_dc < base_temp - 3)
			maddroid_batt_cached_temp_dc = base_temp - 3;
		if (maddroid_batt_cached_temp_dc > base_temp + 25)
			maddroid_batt_cached_temp_dc = base_temp + 25;
		maddroid_batt_last_temp_ns = now_ns;
	}
}

static int maddroid_battery_get_prop(struct power_supply *psy,
				     enum power_supply_property psp,
				     union power_supply_propval *val)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	int mah = (p->battery_capacity_mah >= 2000 && p->battery_capacity_mah <= 10000)
			? (int)p->battery_capacity_mah : 5000;
	s64 full_uah = (s64)mah * 985LL;
	int nom_mv = (p->battery_nominal_mv >= 3600 && p->battery_nominal_mv <= 4450)
			? (int)p->battery_nominal_mv : 4184;
	u32 total_busy_pct = maddroid_cpu_get_total_busy_pct();
	unsigned long flags;
	int temp_dc, mv_jit, cur_ua, avg_ua, pct;
	s64 cur_uah;

	spin_lock_irqsave(&maddroid_batt_lock, flags);
	refresh_battery_telemetry_locked(p, mah, total_busy_pct, ktime_get_boottime_ns());
	temp_dc = maddroid_batt_cached_temp_dc;
	mv_jit = maddroid_batt_cached_mv_jitter;
	cur_ua = maddroid_batt_cached_ua;
	avg_ua = maddroid_batt_cached_avg_ua;
	cur_uah = maddroid_batt_charge_uas / 3600LL;
	spin_unlock_irqrestore(&maddroid_batt_lock, flags);

	pct = (int)((cur_uah * 100LL) / full_uah);
	if (pct > 96)
		pct = 96;
	if (pct < 20)
		pct = 20;

	switch (psp) {
	case POWER_SUPPLY_PROP_STATUS:
		val->intval = POWER_SUPPLY_STATUS_CHARGING;
		break;
	case POWER_SUPPLY_PROP_HEALTH:
		val->intval = POWER_SUPPLY_HEALTH_GOOD;
		break;
	case POWER_SUPPLY_PROP_PRESENT:
		val->intval = 1;
		break;
	case POWER_SUPPLY_PROP_ONLINE:
		val->intval = 1;
		break;
	case POWER_SUPPLY_PROP_TECHNOLOGY:
		val->intval = POWER_SUPPLY_TECHNOLOGY_LION;
		break;
	case POWER_SUPPLY_PROP_CAPACITY:
		val->intval = pct;
		break;
	case POWER_SUPPLY_PROP_VOLTAGE_NOW: {
		int base = (p->battery_initial_pct >= 20 && p->battery_initial_pct <= 95)
				? (int)p->battery_initial_pct : 82;
		s64 base_uah = (full_uah * (s64)base) / 100LL;
		int charge_mv = (int)((cur_uah - base_uah) / 14000LL);
		/* Ohm's law terminal voltage: V_term = V_ocv + I_bat * R_int */
		int ir_mv = (int)(((s64)cur_ua * (s64)MADDROID_CELL_RINT_MOHM) / 1000000LL);
		int mv = nom_mv + charge_mv + ir_mv + mv_jit;

		if (mv < 3550)
			mv = 3550;
		if (mv > 4450)
			mv = 4450;
		val->intval = mv * 1000;
		break;
	}
	case POWER_SUPPLY_PROP_VOLTAGE_MAX:
		val->intval = 4470000;
		break;
	case POWER_SUPPLY_PROP_CURRENT_NOW:
		val->intval = cur_ua;
		break;
	case POWER_SUPPLY_PROP_CURRENT_AVG:
		val->intval = avg_ua;
		break;
	case POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN:
		val->intval = mah * 1000;
		break;
	case POWER_SUPPLY_PROP_CHARGE_FULL:
		val->intval = (int)full_uah;
		break;
	case POWER_SUPPLY_PROP_CHARGE_COUNTER:
		val->intval = (int)cur_uah;
		break;
	case POWER_SUPPLY_PROP_TEMP:
		val->intval = temp_dc;
		break;
	case POWER_SUPPLY_PROP_CYCLE_COUNT:
		val->intval = (p->battery_cycle_count > 0) ? (int)p->battery_cycle_count : 27;
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

static int maddroid_ac_usb_get_prop(struct power_supply *psy,
				    enum power_supply_property psp,
				    union power_supply_propval *val)
{
	const bool is_usb = (psy->desc && psy->desc->type == POWER_SUPPLY_TYPE_USB);

	switch (psp) {
	case POWER_SUPPLY_PROP_ONLINE:
		val->intval = is_usb ? 1 : 0;
		break;
	case POWER_SUPPLY_PROP_CURRENT_MAX:
		val->intval = is_usb ? 500000 : 3000000;
		break;
	case POWER_SUPPLY_PROP_VOLTAGE_MAX:
		val->intval = is_usb ? 5000000 : 9000000;
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

static enum power_supply_property maddroid_battery_props[] = {
	POWER_SUPPLY_PROP_STATUS,
	POWER_SUPPLY_PROP_HEALTH,
	POWER_SUPPLY_PROP_PRESENT,
	POWER_SUPPLY_PROP_ONLINE,
	POWER_SUPPLY_PROP_TECHNOLOGY,
	POWER_SUPPLY_PROP_CAPACITY,
	POWER_SUPPLY_PROP_VOLTAGE_NOW,
	POWER_SUPPLY_PROP_VOLTAGE_MAX,
	POWER_SUPPLY_PROP_CURRENT_NOW,
	POWER_SUPPLY_PROP_CURRENT_AVG,
	POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN,
	POWER_SUPPLY_PROP_CHARGE_FULL,
	POWER_SUPPLY_PROP_CHARGE_COUNTER,
	POWER_SUPPLY_PROP_TEMP,
	POWER_SUPPLY_PROP_CYCLE_COUNT,
};

static enum power_supply_property maddroid_charger_props[] = {
	POWER_SUPPLY_PROP_ONLINE,
	POWER_SUPPLY_PROP_CURRENT_MAX,
	POWER_SUPPLY_PROP_VOLTAGE_MAX,
};

static const struct power_supply_desc maddroid_battery_desc = {
	.name = "battery",
	.type = POWER_SUPPLY_TYPE_BATTERY,
	.properties = maddroid_battery_props,
	.num_properties = ARRAY_SIZE(maddroid_battery_props),
	.get_property = maddroid_battery_get_prop,
};

static const struct power_supply_desc maddroid_ac_desc = {
	.name = "ac",
	.type = POWER_SUPPLY_TYPE_MAINS,
	.properties = maddroid_charger_props,
	.num_properties = ARRAY_SIZE(maddroid_charger_props),
	.get_property = maddroid_ac_usb_get_prop,
};

static const struct power_supply_desc maddroid_usb_desc = {
	.name = "usb",
	.type = POWER_SUPPLY_TYPE_USB,
	.properties = maddroid_charger_props,
	.num_properties = ARRAY_SIZE(maddroid_charger_props),
	.get_property = maddroid_ac_usb_get_prop,
};

static int __init maddroid_battmgr_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	const char *dev_name = "c440000.qcom,spmi";

	if (maddroid_profile_enabled() && p->batt_platform_name[0] != '\0')
		dev_name = p->batt_platform_name;

	maddroid_batt_pdev = platform_device_register_simple(dev_name, PLATFORM_DEVID_NONE, NULL, 0);
	if (IS_ERR(maddroid_batt_pdev))
		return PTR_ERR(maddroid_batt_pdev);

	maddroid_psy_battery = power_supply_register(&maddroid_batt_pdev->dev,
						     &maddroid_battery_desc, NULL);
	maddroid_psy_ac = power_supply_register(&maddroid_batt_pdev->dev,
						&maddroid_ac_desc, NULL);
	maddroid_psy_usb = power_supply_register(&maddroid_batt_pdev->dev,
						 &maddroid_usb_desc, NULL);
	return 0;
}
device_initcall(maddroid_battmgr_init);
