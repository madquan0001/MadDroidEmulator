// SPDX-License-Identifier: GPL-2.0
/*
 * Profile-driven Linux SoC bus driver (/sys/devices/soc0/...).
 * Exposes standard soc_device attributes plus authentic SoC extended attributes
 * (serial_number, raw_id, raw_version, hw_platform, platform_subtype, foundry_id,
 * pmic_model, build_id, image_version, etc.) derived from the stamped device profile.
 */
#include <linux/device.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sys_soc.h>
#include <linux/maddroid_profile.h>

static struct soc_device *maddroid_soc_dev;

static char soc_serial_buf[24] = "0x7a4e1c93";
static const char *soc_raw_id = "0x0000022d";
static const char *soc_raw_version = "0x00020000";
static const char *soc_hw_platform = "MTP";
static const char *soc_platform_subtype = "Unknown";
static const char *soc_platform_subtype_id = "0";
static const char *soc_platform_version = "0x00010000";
static const char *soc_foundry_id = "3";
static const char *soc_pmic_model = "PM8550";
static const char *soc_pmic_die_rev = "0x00010002";
static const char *soc_build_id = "SM8650-LA-1-0";
static const char *soc_image_version = "10:APPS:SM8650.LA.1.0";
static const char *soc_image_variant = "pineapple-user";

static ssize_t raw_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_raw_id);
}
static DEVICE_ATTR_RO(raw_id);

static ssize_t raw_version_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_raw_version);
}
static DEVICE_ATTR_RO(raw_version);

static ssize_t hw_platform_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_hw_platform);
}
static DEVICE_ATTR_RO(hw_platform);

static ssize_t platform_subtype_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_platform_subtype);
}
static DEVICE_ATTR_RO(platform_subtype);

static ssize_t platform_subtype_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_platform_subtype_id);
}
static DEVICE_ATTR_RO(platform_subtype_id);

static ssize_t platform_version_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_platform_version);
}
static DEVICE_ATTR_RO(platform_version);

static ssize_t foundry_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_foundry_id);
}
static DEVICE_ATTR_RO(foundry_id);

static ssize_t pmic_model_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_pmic_model);
}
static DEVICE_ATTR_RO(pmic_model);

static ssize_t pmic_die_revision_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_pmic_die_rev);
}
static DEVICE_ATTR_RO(pmic_die_revision);

static ssize_t build_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_build_id);
}
static DEVICE_ATTR_RO(build_id);

static ssize_t image_version_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_image_version);
}
static DEVICE_ATTR_RO(image_version);

static ssize_t image_variant_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%s\n", soc_image_variant);
}
static DEVICE_ATTR_RO(image_variant);

static struct attribute *maddroid_socinfo_attrs[] = {
	&dev_attr_raw_id.attr,
	&dev_attr_raw_version.attr,
	&dev_attr_hw_platform.attr,
	&dev_attr_platform_subtype.attr,
	&dev_attr_platform_subtype_id.attr,
	&dev_attr_platform_version.attr,
	&dev_attr_foundry_id.attr,
	&dev_attr_pmic_model.attr,
	&dev_attr_pmic_die_revision.attr,
	&dev_attr_build_id.attr,
	&dev_attr_image_version.attr,
	&dev_attr_image_variant.attr,
	NULL,
};

static const struct attribute_group maddroid_socinfo_attr_group = {
	.attrs = maddroid_socinfo_attrs,
};

static int __init maddroid_socinfo_init(void)
{
	const struct maddroid_profile_v5 *p = maddroid_get_profile();
	struct soc_device_attribute *attr;
	u32 chip_serial;

	if (!maddroid_profile_enabled())
		return 0;

	attr = kzalloc(sizeof(*attr), GFP_KERNEL);
	if (!attr)
		return -ENOMEM;

	chip_serial = (u32)(p->rng_seed ^ (p->rng_seed >> 32));
	if (!chip_serial)
		chip_serial = 0x7a4e1c93U;
	scnprintf(soc_serial_buf, sizeof(soc_serial_buf), "0x%08x", chip_serial);

	if (strncmp(p->cpufreq_driver_name, "exynos", 6) == 0) {
		attr->family = "Exynos";
		attr->machine = "S5E9945";
		attr->soc_id = "9945";
		attr->revision = "1.0";
		soc_raw_id = "0x000026d9";
		soc_raw_version = "0x00010000";
		soc_hw_platform = "ERD";
		soc_foundry_id = "2";
		soc_pmic_model = "S2MPS27";
		soc_build_id = "S5E9945-A14";
		soc_image_version = "10:APPS:S5E9945.1.0";
		soc_image_variant = "s5e9945-user";
	} else if (strncmp(p->cpufreq_driver_name, "mtk", 3) == 0) {
		attr->family = "Dimensity";
		attr->machine = "MT6989";
		attr->soc_id = "6989";
		attr->revision = "1.0";
		soc_raw_id = "0x00001b4d";
		soc_raw_version = "0x00010000";
		soc_hw_platform = "EVB";
		soc_foundry_id = "3";
		soc_pmic_model = "MT6363";
		soc_build_id = "MT6989-A14";
		soc_image_version = "10:APPS:MT6989.1.0";
		soc_image_variant = "mt6989-user";
	} else if (strncmp(p->cpufreq_driver_name, "gs-", 3) == 0) {
		attr->family = "Tensor";
		attr->machine = "GS301";
		attr->soc_id = "301";
		attr->revision = "1.0";
		soc_raw_id = "0x0000012d";
		soc_raw_version = "0x00010000";
		soc_hw_platform = "MP1.0";
		soc_foundry_id = "2";
		soc_pmic_model = "S2MPG14";
		soc_build_id = "GS301-A14";
		soc_image_version = "10:APPS:GS301.1.0";
		soc_image_variant = "zuma-user";
	} else if (strstr(p->soc_hardware_line, "Kalama") != NULL) {
		attr->family = "Snapdragon";
		attr->machine = "SM8550";
		attr->soc_id = "519";
		attr->revision = "2.0";
		soc_raw_id = "0x00000207";
		soc_raw_version = "0x00020000";
		soc_hw_platform = "QRD";
		soc_foundry_id = "3";
		soc_pmic_model = "PM8550";
		soc_build_id = "SM8550-LA-1-0";
		soc_image_version = "10:APPS:SM8550.LA.1.0";
		soc_image_variant = "kalama-user";
	} else {
		attr->family = "Snapdragon";
		attr->machine = "SM8650";
		attr->soc_id = "557";
		attr->revision = "2.0";
		soc_raw_id = "0x0000022d";
		soc_raw_version = "0x00020000";
		soc_hw_platform = "MTP";
		soc_foundry_id = "3";
		soc_pmic_model = "PM8550";
		soc_build_id = "SM8650-LA-1-0";
		soc_image_version = "10:APPS:SM8650.LA.1.0";
		soc_image_variant = "pineapple-user";
	}

	attr->serial_number = soc_serial_buf;
	attr->custom_attr_group = &maddroid_socinfo_attr_group;

	maddroid_soc_dev = soc_device_register(attr);
	if (IS_ERR(maddroid_soc_dev)) {
		kfree(attr);
		maddroid_soc_dev = NULL;
	}
	return 0;
}
late_initcall(maddroid_socinfo_init);
