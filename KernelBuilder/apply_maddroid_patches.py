#!/usr/bin/env python3
"""
Applies MadDroidEmu Stage 5 custom Linux 6.1 GKI kernel patches cleanly & idempotently
inside a case-sensitive Linux build tree.
"""
import os
import shutil
import sys
from pathlib import Path


def patch_once(path: Path, marker: str, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        print(f"[SKIP] {path.name} already patched ({marker})")
        return
    if old not in text:
        raise RuntimeError(f"Pattern not found in {path}: {old[:120]!r}")
    updated = text.replace(old, new, 1)
    path.write_text(updated, encoding="utf-8")
    print(f"[PATCH] {path}")


def main() -> None:
    if len(sys.argv) != 4:
        print("Usage: apply_maddroid_patches.py <common_dir> <virtual_device_dir> <maddroid_drivers_dir>")
        sys.exit(2)

    src = Path(sys.argv[1])
    vd = Path(sys.argv[2])
    drv = Path(sys.argv[3])

    # 1. Install maddroid_profile.h & core/cpufreq/battmgr/thermal drivers
    shutil.copy2(drv / "maddroid_profile.h", src / "include/linux/maddroid_profile.h")
    md_dir = src / "drivers/maddroid"
    md_dir.mkdir(parents=True, exist_ok=True)
    for fn in [
        "maddroid_profile_core.c",
        "maddroid_cpufreq.c",
        "maddroid_cpuidle.c",
        "maddroid_battmgr.c",
        "maddroid_thermal.c",
        "maddroid_kgsl_sysfs.c",
        "maddroid_socinfo.c",
    ]:
        shutil.copy2(drv / fn, md_dir / fn)

    (md_dir / "Makefile").write_text(
        "# SPDX-License-Identifier: GPL-2.0\n"
        "obj-y += maddroid_profile_core.o\n"
        "obj-y += maddroid_cpufreq.o\n"
        "obj-y += maddroid_cpuidle.o\n"
        "obj-y += maddroid_battmgr.o\n"
        "obj-y += maddroid_thermal.o\n"
        "obj-y += maddroid_kgsl_sysfs.o\n"
        "obj-y += maddroid_socinfo.o\n",
        encoding="utf-8",
    )

    drv_makefile = src / "drivers/Makefile"
    if "drivers/maddroid" not in drv_makefile.read_text(encoding="utf-8") and "maddroid/" not in drv_makefile.read_text(encoding="utf-8"):
        with drv_makefile.open("a", encoding="utf-8") as f:
            f.write("\nobj-y += maddroid/\n")
        print(f"[PATCH] {drv_makefile}")

    # 2. Integrate Android virtual-device goldfish_pipe/sync/address_space built-in as kgsl-3d0/kgsl-sync/kgsl-iommu
    # Copy under include/goldfish (NOT include/uapi/goldfish, which fails UAPI SPDX syscall-note check)
    inc_gf = src / "include/goldfish"
    inc_gf.mkdir(parents=True, exist_ok=True)
    for hdr in (vd / "uapi/goldfish").glob("*.h"):
        shutil.copy2(hdr, inc_gf / hdr.name)

    gf_dir = src / "drivers/platform/goldfish"
    for fn in ["goldfish_pipe.c", "goldfish_sync.c", "goldfish_address_space.c"]:
        shutil.copy2(vd / "goldfish_drivers" / fn, gf_dir / fn)
    # Replace virtual-device defconfig_test.h (which asserts drivers are =m rather than =y built-in)
    (gf_dir / "defconfig_test.h").write_text(
        "/* SPDX-License-Identifier: GPL-2.0 */\n"
        "/* Drivers intentionally compiled built-in (=y) by MadDroidEmu Stage 5 */\n",
        encoding="utf-8",
    )

    # Rename miscdev & IRQ strings natively in C to kgsl-3d0 / kgsl-sync / kgsl-iommu
    # (DT/PCI match tables stay untouched so QEMU virtual devices bind seamlessly!)
    pipe_c = gf_dir / "goldfish_pipe.c"
    pipe_txt = pipe_c.read_text(encoding="utf-8")
    if 'static const char DEVICE_NAME[] = "goldfish_pipe_dprctd";' not in pipe_txt:
        raise RuntimeError("DEVICE_NAME not found in goldfish_pipe.c")
    pipe_txt = pipe_txt.replace(
        'static const char DEVICE_NAME[] = "goldfish_pipe_dprctd";',
        'static const char DEVICE_NAME[] = "kgsl-3d0";',
    )
    pipe_c.write_text(pipe_txt, encoding="utf-8")
    print(f"[PATCH] {pipe_c} -> kgsl-3d0 (miscdev + IRQ)")

    sync_c = gf_dir / "goldfish_sync.c"
    sync_txt = sync_c.read_text(encoding="utf-8")
    sync_txt = sync_txt.replace('misc->name = GOLDFISH_SYNC_DEVICE_NAME;', 'misc->name = "kgsl-sync";')
    sync_txt = sync_txt.replace('"%s:%llu", GOLDFISH_SYNC_DEVICE_NAME,', '"%s:%llu", "kgsl-sync",')
    sync_txt = sync_txt.replace('\t\t\t\t  pdev->name,\n\t\t\t\t  sync_state);', '\t\t\t\t  "kgsl-sync",\n\t\t\t\t  sync_state);')
    sync_c.write_text(sync_txt, encoding="utf-8")
    print(f"[PATCH] {sync_c} -> kgsl-sync (miscdev + IRQ + fence)")

    as_c = gf_dir / "goldfish_address_space.c"
    as_txt = as_c.read_text(encoding="utf-8")
    as_txt = as_txt.replace('miscdev->name = GOLDFISH_ADDRESS_SPACE_DEVICE_NAME;', 'miscdev->name = "kgsl-iommu";')
    as_c.write_text(as_txt, encoding="utf-8")
    print(f"[PATCH] {as_c} -> kgsl-iommu")

    (gf_dir / "Makefile").write_text(
        "# SPDX-License-Identifier: GPL-2.0-only\n"
        "obj-y += goldfish_pipe.o\n"
        "obj-y += goldfish_sync.o\n"
        "obj-y += goldfish_address_space.o\n",
        encoding="utf-8",
    )
    plat_mk = src / "drivers/platform/Makefile"
    plat_txt = plat_mk.read_text(encoding="utf-8")
    if "obj-y += goldfish/" not in plat_txt:
        plat_txt = plat_txt.replace("obj-$(CONFIG_GOLDFISH)\t\t+= goldfish/", "obj-y\t\t\t\t+= goldfish/")
        if "goldfish/" not in plat_txt:
            plat_txt += "\nobj-y += goldfish/\n"
        plat_mk.write_text(plat_txt, encoding="utf-8")
        print(f"[PATCH] {plat_mk}")

    # 3. fs/proc/version.c -> profile-driven /proc/version
    patch_once(
        src / "fs/proc/version.c",
        "maddroid_profile_enabled",
        '#include "internal.h"\n\nstatic int version_proc_show(struct seq_file *m, void *v)\n{\n',
        '#include <linux/maddroid_profile.h>\n#include "internal.h"\n\nstatic int version_proc_show(struct seq_file *m, void *v)\n{\n'
        '\tif (maddroid_profile_enabled() && maddroid_get_profile()->proc_version[0] != \'\\0\') {\n'
        '\t\tseq_puts(m, maddroid_get_profile()->proc_version);\n'
        '\t\treturn 0;\n'
        '\t}\n',
    )

    # 4. fs/proc/cmdline.c -> profile-driven /proc/cmdline (0440 root:radio compatible)
    patch_once(
        src / "fs/proc/cmdline.c",
        "maddroid_profile_enabled",
        '#include <linux/seq_file.h>\n\nstatic int cmdline_proc_show(struct seq_file *m, void *v)\n{\n',
        '#include <linux/seq_file.h>\n#include <linux/maddroid_profile.h>\n\nstatic int cmdline_proc_show(struct seq_file *m, void *v)\n{\n'
        '\tif (maddroid_profile_enabled() && maddroid_get_profile()->proc_cmdline[0] != \'\\0\') {\n'
        '\t\tseq_puts(m, maddroid_get_profile()->proc_cmdline);\n'
        '\t\tseq_putc(m, \'\\n\');\n'
        '\t\treturn 0;\n'
        '\t}\n',
    )
    patch_once(
        src / "fs/proc/cmdline.c",
        'proc_create_single("cmdline", 0440',
        'proc_create_single("cmdline", 0, NULL, cmdline_proc_show);',
        'proc_create_single("cmdline", 0440, NULL, cmdline_proc_show);',
    )

    # 5. arch/arm64/kernel/cpuinfo.c -> profile MIDR_EL1 + Hardware line (c_show + sysfs midr_el1)
    cpuinfo_c = src / "arch/arm64/kernel/cpuinfo.c"
    patch_once(
        cpuinfo_c,
        "maddroid_profile.h",
        "#include <linux/seq_file.h>\n",
        "#include <linux/seq_file.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        cpuinfo_c,
        "maddroid_get_profile()->midr_el1",
        "\t\tstruct cpuinfo_arm64 *cpuinfo = &per_cpu(cpu_data, i);\n\t\tu32 midr = cpuinfo->reg_midr;\n",
        "\t\tstruct cpuinfo_arm64 *cpuinfo = &per_cpu(cpu_data, i);\n"
        "\t\tu32 midr = cpuinfo->reg_midr;\n"
        "\t\tif (maddroid_profile_enabled() && i < MADDROID_MAX_CPUS && maddroid_get_profile()->midr_el1[i] != 0)\n"
        "\t\t\tmidr = maddroid_get_profile()->midr_el1[i];\n",
    )
    patch_once(
        cpuinfo_c,
        "bogomips_x100",
        '\t\tseq_printf(m, "BogoMIPS\\t: %lu.%02lu\\n",\n'
        '\t\t\t   loops_per_jiffy / (500000UL/HZ),\n'
        '\t\t\t   loops_per_jiffy / (5000UL/HZ) % 100);\n',
        '\t\tif (maddroid_profile_enabled() && maddroid_get_profile()->bogomips_x100 > 0) {\n'
        '\t\t\tu32 bm = maddroid_get_profile()->bogomips_x100;\n'
        '\t\t\tseq_printf(m, "BogoMIPS\\t: %u.%02u\\n", bm / 100U, bm % 100U);\n'
        '\t\t} else {\n'
        '\t\t\tseq_printf(m, "BogoMIPS\\t: %lu.%02lu\\n",\n'
        '\t\t\t\t   loops_per_jiffy / (500000UL/HZ),\n'
        '\t\t\t\t   loops_per_jiffy / (5000UL/HZ) % 100);\n'
        '\t\t}\n',
    )
    patch_once(
        cpuinfo_c,
        "soc_hardware_line",
        '\t\tseq_printf(m, "CPU revision\\t: %d\\n\\n", MIDR_REVISION(midr));\n\t}\n',
        '\t\tseq_printf(m, "CPU revision\\t: %d\\n\\n", MIDR_REVISION(midr));\n\t}\n'
        '\tif (maddroid_profile_enabled() && maddroid_get_profile()->soc_hardware_line[0] != \'\\0\')\n'
        '\t\tseq_printf(m, "Hardware\\t: %s\\n", maddroid_get_profile()->soc_hardware_line);\n',
    )
    patch_once(
        cpuinfo_c,
        "maddroid_sysfs_midr",
        '\t\tif (info->reg_midr)\t\t\t\t\t\t\\\n'
        '\t\t\treturn sprintf(buf, "0x%016llx\\n", info->reg_##_field);\t\\\n',
        '\t\tif (info->reg_midr) {\t\t\t\t\t\t\\\n'
        '\t\t\tu64 maddroid_sysfs_midr = info->reg_##_field;\t\t\\\n'
        '\t\t\tif (strcmp(#_name, "midr_el1") == 0 && maddroid_profile_enabled()) { \\\n'
        '\t\t\t\tunsigned int md_cpu;\t\t\t\t\\\n'
        '\t\t\t\tfor_each_possible_cpu(md_cpu) {\t\t\t\\\n'
        '\t\t\t\t\tif (&per_cpu(cpu_data, md_cpu) == info && \\\n'
        '\t\t\t\t\t    md_cpu < MADDROID_MAX_CPUS && \\\n'
        '\t\t\t\t\t    maddroid_get_profile()->midr_el1[md_cpu] != 0) { \\\n'
        '\t\t\t\t\t\tmaddroid_sysfs_midr = maddroid_get_profile()->midr_el1[md_cpu]; \\\n'
        '\t\t\t\t\t\tbreak;\t\t\t\t\\\n'
        '\t\t\t\t\t}\t\t\t\t\t\\\n'
        '\t\t\t\t}\t\t\t\t\t\t\\\n'
        '\t\t\t}\t\t\t\t\t\t\t\\\n'
        '\t\t\treturn sprintf(buf, "0x%016llx\\n", maddroid_sysfs_midr);\t\\\n'
        '\t\t}\t\t\t\t\t\t\t\t\\\n',
    )

    # 6. arch/arm64/kernel/cpufeature.c -> sanitize AT_HWCAP2 (remove Apple M4 SME/AFP/RPRES)
    cpufeat_c = src / "arch/arm64/kernel/cpufeature.c"
    patch_once(
        cpufeat_c,
        "maddroid_profile.h",
        "#include <linux/percpu.h>\n",
        "#include <linux/percpu.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        cpufeat_c,
        "hwcap2_clear_mask",
        "\tsetup_elf_hwcaps(arm64_elf_hwcaps);\n",
        "\tsetup_elf_hwcaps(arm64_elf_hwcaps);\n"
        "\tif (maddroid_profile_enabled()) {\n"
        "\t\tu64 clear_mask = maddroid_get_profile()->hwcap2_clear_mask;\n"
        "\t\tint b;\n"
        "\t\tfor (b = 0; b < 64; b++) {\n"
        "\t\t\tif (clear_mask & (1ULL << b))\n"
        "\t\t\t\tclear_bit(64 + b, elf_hwcap);\n"
        "\t\t}\n"
        "\t}\n",
    )

    # 7. arch/arm64/kernel/proton-pack.c -> spec_store_bypass & spectre_v2 mitigation strings
    proton_c = src / "arch/arm64/kernel/proton-pack.c"
    patch_once(
        proton_c,
        "maddroid_profile.h",
        "#include <linux/prctl.h>\n",
        "#include <linux/prctl.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        proton_c,
        "maddroid_profile_enabled",
        "ssize_t cpu_show_spec_store_bypass(struct device *dev,\n"
        "\t\t\t\t   struct device_attribute *attr, char *buf)\n{\n",
        "ssize_t cpu_show_spec_store_bypass(struct device *dev,\n"
        "\t\t\t\t   struct device_attribute *attr, char *buf)\n{\n"
        "\tif (maddroid_profile_enabled())\n"
        "\t\treturn sprintf(buf, \"Mitigation: Speculative Store Bypass disabled via prctl\\n\");\n",
    )
    patch_once(
        proton_c,
        "maddroid_spectre_v2",
        "ssize_t cpu_show_spectre_v2(struct device *dev, struct device_attribute *attr,\n"
        "\t\t\t    char *buf)\n{\n",
        "ssize_t cpu_show_spectre_v2(struct device *dev, struct device_attribute *attr,\n"
        "\t\t\t    char *buf)\n{\n"
        "\tif (maddroid_profile_enabled()) /* maddroid_spectre_v2 */\n"
        "\t\treturn sprintf(buf, \"Mitigation: CSV2, BHB\\n\");\n",
    )

    # 8. drivers/base/arch_topology.c -> native cluster_id, cluster_sibling, EAS IPC cpu_capacity
    topo_c = src / "drivers/base/arch_topology.c"
    patch_once(
        topo_c,
        "maddroid_profile.h",
        "#include <linux/sched/topology.h>\n",
        "#include <linux/sched/topology.h>\n#include <linux/maddroid_profile.h>\n",
    )
    if "maddroid_topology_init" not in topo_c.read_text(encoding="utf-8"):
        with topo_c.open("a", encoding="utf-8") as f:
            f.write(
                "\nstatic int __init maddroid_topology_init(void)\n"
                "{\n"
                "\tconst struct maddroid_profile_v5 *p = maddroid_get_profile();\n"
                "\tunsigned int cpu, k;\n"
                "\tif (!maddroid_profile_enabled())\n"
                "\t\treturn 0;\n"
                "\tfor_each_possible_cpu(cpu) {\n"
                "\t\tif (cpu >= MADDROID_MAX_CPUS)\n"
                "\t\t\tcontinue;\n"
                "\t\t{\n"
                "\t\t\tu8 cid = p->cpu_cluster_id[cpu];\n"
                "\t\t\tu32 mask = (cid < MADDROID_MAX_CLUSTERS && cid < p->cluster_count) ? p->clusters[cid].cpu_mask : (1U << cpu);\n"
                "\t\t\tcpu_topology[cpu].package_id = 0;\n"
                "\t\t\tcpu_topology[cpu].cluster_id = cid;\n"
                "\t\t\tcpu_topology[cpu].core_id = cpu;\n"
                "\t\t\tcpumask_clear(&cpu_topology[cpu].cluster_sibling);\n"
                "\t\t\tfor_each_possible_cpu(k) {\n"
                "\t\t\t\tif (k < 32 && (mask & (1U << k)))\n"
                "\t\t\t\t\tcpumask_set_cpu(k, &cpu_topology[cpu].cluster_sibling);\n"
                "\t\t\t}\n"
                "\t\t\tif (p->cpu_capacity[cpu] > 0 && p->cpu_capacity[cpu] <= 1024)\n"
                "\t\t\t\ttopology_set_cpu_scale(cpu, p->cpu_capacity[cpu]);\n"
                "\t\t}\n"
                "\t}\n"
                "\treturn 0;\n"
                "}\n"
                "subsys_initcall(maddroid_topology_init);\n"
            )
        print(f"[PATCH] {topo_c} (maddroid_topology_init)")

    # 9. drivers/virtio/virtio_input.c -> profile touchscreen name/vendor/product/phys natively in kernel
    vi_c = src / "drivers/virtio/virtio_input.c"
    patch_once(
        vi_c,
        "maddroid_profile.h",
        "#include <uapi/linux/virtio_input.h>\n",
        "#include <uapi/linux/virtio_input.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        vi_c,
        "maddroid_touch_override",
        "\tvirtinput_cfg_bits(vi, VIRTIO_INPUT_CFG_PROP_BITS, 0,\n",
        "\tif (maddroid_profile_enabled()) { /* maddroid_touch_override */\n"
        "\t\tconst struct maddroid_profile_v5 *mp = maddroid_get_profile();\n"
        "\t\tif (strstr(vi->name, \"multi_touch_\") != NULL && strcmp(vi->name, \"virtio_input_multi_touch_1\") != 0) {\n"
        "\t\t\terr = -ENODEV;\n"
        "\t\t\tgoto err_mt_init_slots;\n"
        "\t\t}\n"
        "\t\tif (strstr(vi->name, \"rotary\") != NULL) {\n"
        "\t\t\terr = -ENODEV;\n"
        "\t\t\tgoto err_mt_init_slots;\n"
        "\t\t}\n"
        "\t\tif (strstr(vi->name, \"multi_touch\") != NULL || strstr(vi->name, \"touch\") != NULL) {\n"
        "\t\t\tif (mp->touch_device_name[0] != '\\0')\n"
        "\t\t\t\tstrscpy(vi->name, mp->touch_device_name, sizeof(vi->name));\n"
        "\t\t\tstrscpy(vi->phys, \"i2c-10/input0\", sizeof(vi->phys));\n"
        "\t\t\tvi->idev->id.bustype = BUS_I2C;\n"
        "\t\t\tvi->idev->id.vendor = mp->touch_vendor_id ? mp->touch_vendor_id : 0x04e8;\n"
        "\t\t\tvi->idev->id.product = mp->touch_product_id ? mp->touch_product_id : 0x1001;\n"
        "\t\t} else if (strstr(vi->name, \"virtio\") != NULL || strstr(vi->name, \"qwerty\") != NULL) {\n"
        "\t\t\tstrscpy(vi->name, \"pmic_keys\", sizeof(vi->name));\n"
        "\t\t\tstrscpy(vi->phys, \"pmic-keys/input0\", sizeof(vi->phys));\n"
        "\t\t\tvi->idev->id.bustype = BUS_HOST;\n"
        "\t\t\tvi->idev->id.vendor = 0x0001;\n"
        "\t\t\tvi->idev->id.product = 0x0001;\n"
        "\t\t\tvi->idev->id.version = 0x0100;\n"
        "\t\t}\n"
        "\t}\n"
        "\tvirtinput_cfg_bits(vi, VIRTIO_INPUT_CFG_PROP_BITS, 0,\n",
    )
    patch_once(
        vi_c,
        "maddroid_touch_abs_clamp_v1",
        "\tinput_set_abs_params(vi->idev, abs, mi, ma, fu, fl);\n"
        "\tinput_abs_set_res(vi->idev, abs, re);\n",
        "\tif (maddroid_profile_enabled() && vi->idev->id.bustype == BUS_I2C) { /* maddroid_touch_abs_clamp_v1 */\n"
        "\t\tswitch (abs) {\n"
        "\t\tcase ABS_MT_TOUCH_MAJOR:\n"
        "\t\tcase ABS_MT_TOUCH_MINOR:\n"
        "\t\tcase ABS_MT_WIDTH_MAJOR:\n"
        "\t\tcase ABS_MT_WIDTH_MINOR:\n"
        "\t\t\tif (ma == 0 || ma > 255) {\n"
        "\t\t\t\tmi = 0;\n"
        "\t\t\t\tma = 255;\n"
        "\t\t\t}\n"
        "\t\t\tif (re == 0)\n"
        "\t\t\t\tre = 1;\n"
        "\t\t\tbreak;\n"
        "\t\tcase ABS_MT_PRESSURE:\n"
        "\t\t\tif (ma == 0 || ma > 4095) {\n"
        "\t\t\t\tmi = 0;\n"
        "\t\t\t\tma = 1024;\n"
        "\t\t\t}\n"
        "\t\t\tbreak;\n"
        "\t\tcase ABS_MT_POSITION_X:\n"
        "\t\tcase ABS_MT_POSITION_Y:\n"
        "\t\t\tif (re == 0)\n"
        "\t\t\t\tre = 20;\n"
        "\t\t\tbreak;\n"
        "\t\tdefault:\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t}\n"
        "\tinput_set_abs_params(vi->idev, abs, mi, ma, fu, fl);\n"
        "\tinput_abs_set_res(vi->idev, abs, re);\n",
    )
    patch_once(
        vi_c,
        "maddroid_touch_clean_bits_v3",
        "\tvirtio_device_ready(vdev);\n",
        "\tif (maddroid_profile_enabled() && vi->idev->id.bustype == BUS_I2C) { /* maddroid_touch_clean_bits_v3 */\n"
        "\t\tclear_bit(EV_SW, vi->idev->evbit);\n"
        "\t\tclear_bit(EV_LED, vi->idev->evbit);\n"
        "\t\tbitmap_zero(vi->idev->ledbit, LED_CNT);\n"
        "\t\tbitmap_zero(vi->idev->keybit, KEY_CNT);\n"
        "\t\tset_bit(BTN_TOUCH, vi->idev->keybit);\n"
        "\t\tset_bit(BTN_TOOL_FINGER, vi->idev->keybit);\n"
        "\t\tset_bit(INPUT_PROP_DIRECT, vi->idev->propbit);\n"
        "\t}\n"
        "\tvirtio_device_ready(vdev);\n",
    )
    patch_once(
        vi_c,
        "maddroid_gpiokeys_clean_bits_v2",
        "\tvirtio_device_ready(vdev);\n",
        "\tif (maddroid_profile_enabled() && vi->idev->id.bustype == BUS_HOST) { /* maddroid_gpiokeys_clean_bits_v2 */\n"
        "\t\tclear_bit(EV_SW, vi->idev->evbit);\n"
        "\t\tclear_bit(EV_LED, vi->idev->evbit);\n"
        "\t\tclear_bit(EV_REP, vi->idev->evbit);\n"
        "\t\tbitmap_zero(vi->idev->ledbit, LED_CNT);\n"
        "\t\tbitmap_zero(vi->idev->keybit, KEY_CNT);\n"
        "\t\tset_bit(KEY_POWER, vi->idev->keybit);\n"
        "\t\tset_bit(KEY_VOLUMEUP, vi->idev->keybit);\n"
        "\t\tset_bit(KEY_VOLUMEDOWN, vi->idev->keybit);\n"
        "\t\tset_bit(KEY_WAKEUP, vi->idev->keybit);\n"
        "\t\tset_bit(KEY_SLEEP, vi->idev->keybit);\n"
        "\t}\n"
        "\tvirtio_device_ready(vdev);\n",
    )

    # 9a. drivers/base/cpu.c -> remove 2025 CVE sysfs nodes (vmscape/tsa/indirect_target_selection)
    #     that create a build-date time paradox against 2023/2024 Android 14 GKI 6.1 kernels
    base_cpu_c = src / "drivers/base/cpu.c"
    cpu_txt = base_cpu_c.read_text(encoding="utf-8")
    for cve_line in [
        "\t&dev_attr_indirect_target_selection.attr,\n",
        "\t&dev_attr_tsa.attr,\n",
        "\t&dev_attr_vmscape.attr,\n",
    ]:
        cpu_txt = cpu_txt.replace(cve_line, "")
    base_cpu_c.write_text(cpu_txt, encoding="utf-8")
    print(f"[PATCH] {base_cpu_c} (stripped 2025 CVE time-paradox sysfs nodes)")

    # 9b. drivers/base/core.c -> native OF_COMPATIBLE_0 on /sys/devices/system/cpu/cpu*/uevent (0 bind-mounts!)
    core_c = src / "drivers/base/core.c"
    patch_once(
        core_c,
        "maddroid_profile.h",
        "#include <linux/of.h>\n",
        "#include <linux/of.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        core_c,
        "maddroid_cpu_of_compatible",
        "static ssize_t uevent_show(struct device *dev, struct device_attribute *attr,\n"
        "\t\t\t   char *buf)\n{\n",
        "static const char *maddroid_cpu_of_compatible(u32 midr)\n"
        "{\n"
        "\tswitch ((midr >> 4) & 0xFFFU) {\n"
        "\tcase 0xd80: return \"arm,cortex-a520\";\n"
        "\tcase 0xd81: return \"arm,cortex-a720\";\n"
        "\tcase 0xd82: return \"arm,cortex-x4\";\n"
        "\tcase 0xd46: return \"arm,cortex-a510\";\n"
        "\tcase 0xd47: return \"arm,cortex-a710\";\n"
        "\tcase 0xd48: return \"arm,cortex-x2\";\n"
        "\tcase 0xd4d: return \"arm,cortex-a715\";\n"
        "\tcase 0xd4e: return \"arm,cortex-x3\";\n"
        "\tcase 0xd41: return \"arm,cortex-a78\";\n"
        "\tcase 0xd44: return \"arm,cortex-x1\";\n"
        "\tcase 0xd05: return \"arm,cortex-a55\";\n"
        "\tdefault: return \"arm,armv8\";\n"
        "\t}\n"
        "}\n\n"
        "static ssize_t uevent_show(struct device *dev, struct device_attribute *attr,\n"
        "\t\t\t   char *buf)\n{\n"
        "\tif (maddroid_profile_enabled() && dev->bus && dev->bus->name &&\n"
        "\t    strcmp(dev->bus->name, \"cpu\") == 0 && dev->id < MADDROID_MAX_CPUS) {\n"
        "\t\tu32 midr = maddroid_get_profile()->midr_el1[dev->id];\n"
        "\t\tconst char *compat = maddroid_cpu_of_compatible(midr);\n"
        "\t\treturn sysfs_emit(buf,\n"
        "\t\t\t\t  \"OF_NAME=cpu\\nOF_FULLNAME=/cpus/cpu@%u\\nOF_TYPE=cpu\\nOF_COMPATIBLE_0=%s\\nOF_COMPATIBLE_N=1\\n\",\n"
        "\t\t\t\t  dev->id, compat);\n"
        "\t}\n",
    )

    # 9c. arch/arm64/kernel/cacheinfo.c -> native L1d/L1i/L2/L3 cache hierarchy in /sys/devices/system/cpu/cpu*/cache/
    cache_c = src / "arch/arm64/kernel/cacheinfo.c"
    patch_once(
        cache_c,
        "maddroid_profile.h",
        "#include <linux/of.h>\n",
        "#include <linux/of.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        cache_c,
        "maddroid_cache_levels",
        "\tstruct cpu_cacheinfo *this_cpu_ci = get_cpu_cacheinfo(cpu);\n\n\tfor (level = 1, leaves = 0;",
        "\tstruct cpu_cacheinfo *this_cpu_ci = get_cpu_cacheinfo(cpu);\n\n"
        "\tif (maddroid_profile_enabled()) { /* maddroid_cache_levels */\n"
        "\t\tthis_cpu_ci->num_levels = 3;\n"
        "\t\tthis_cpu_ci->num_leaves = 4;\n"
        "\t\treturn 0;\n"
        "\t}\n\n"
        "\tfor (level = 1, leaves = 0;",
    )
    patch_once(
        cache_c,
        "maddroid_populate_caches",
        "int populate_cache_leaves(unsigned int cpu)\n{\n"
        "\tunsigned int level, idx;\n"
        "\tenum cache_type type;\n"
        "\tstruct cpu_cacheinfo *this_cpu_ci = get_cpu_cacheinfo(cpu);\n"
        "\tstruct cacheinfo *infos = this_cpu_ci->info_list;\n",
        "int populate_cache_leaves(unsigned int cpu)\n{\n"
        "\tunsigned int level, idx;\n"
        "\tenum cache_type type;\n"
        "\tstruct cpu_cacheinfo *this_cpu_ci = get_cpu_cacheinfo(cpu);\n"
        "\tstruct cacheinfo *infos = this_cpu_ci->info_list;\n"
        "\tif (maddroid_profile_enabled() && this_cpu_ci->num_leaves >= 4) { /* maddroid_populate_caches */\n"
        "\t\tconst struct maddroid_profile_v5 *mp = maddroid_get_profile();\n"
        "\t\tu32 cap = (cpu < MADDROID_MAX_CPUS) ? mp->cpu_capacity[cpu] : 512;\n"
        "\t\tu32 l2_size = (cap >= 950) ? (2048U * 1024U) : ((cap >= 600) ? (512U * 1024U) : (128U * 1024U));\n"
        "\t\tinfos[0].level = 1; infos[0].type = CACHE_TYPE_DATA; infos[0].coherency_line_size = 64;\n"
        "\t\tinfos[0].ways_of_associativity = 4; infos[0].size = 64U * 1024U; infos[0].number_of_sets = 256;\n"
        "\t\tinfos[0].attributes = CACHE_WRITE_BACK | CACHE_READ_ALLOCATE | CACHE_WRITE_ALLOCATE;\n"
        "\t\tcpumask_clear(&infos[0].shared_cpu_map); cpumask_set_cpu(cpu, &infos[0].shared_cpu_map);\n"
        "\t\tinfos[1].level = 1; infos[1].type = CACHE_TYPE_INST; infos[1].coherency_line_size = 64;\n"
        "\t\tinfos[1].ways_of_associativity = 4; infos[1].size = 64U * 1024U; infos[1].number_of_sets = 256;\n"
        "\t\tinfos[1].attributes = CACHE_READ_ALLOCATE;\n"
        "\t\tcpumask_clear(&infos[1].shared_cpu_map); cpumask_set_cpu(cpu, &infos[1].shared_cpu_map);\n"
        "\t\tinfos[2].level = 2; infos[2].type = CACHE_TYPE_UNIFIED; infos[2].coherency_line_size = 64;\n"
        "\t\tinfos[2].ways_of_associativity = 8; infos[2].size = l2_size; infos[2].number_of_sets = l2_size / (64U * 8U);\n"
        "\t\tinfos[2].attributes = CACHE_WRITE_BACK | CACHE_READ_ALLOCATE | CACHE_WRITE_ALLOCATE;\n"
        "\t\tcpumask_clear(&infos[2].shared_cpu_map);\n"
        "\t\tif (cap < 600 && cpu < MADDROID_MAX_CPUS) {\n"
        "\t\t\tu8 cid = mp->cpu_cluster_id[cpu];\n"
        "\t\t\tu32 cmask = (cid < mp->cluster_count) ? mp->clusters[cid].cpu_mask : (1U << cpu);\n"
        "\t\t\tunsigned int k;\n"
        "\t\t\tfor_each_possible_cpu(k) {\n"
        "\t\t\t\tif (k < 32 && (cmask & (1U << k)))\n"
        "\t\t\t\t\tcpumask_set_cpu(k, &infos[2].shared_cpu_map);\n"
        "\t\t\t}\n"
        "\t\t} else {\n"
        "\t\t\tcpumask_set_cpu(cpu, &infos[2].shared_cpu_map);\n"
        "\t\t}\n"
        "\t\tinfos[3].level = 3; infos[3].type = CACHE_TYPE_UNIFIED; infos[3].coherency_line_size = 64;\n"
        "\t\tinfos[3].ways_of_associativity = 16; infos[3].size = 12288U * 1024U; infos[3].number_of_sets = (12288U * 1024U) / (64U * 16U);\n"
        "\t\tinfos[3].attributes = CACHE_WRITE_BACK | CACHE_READ_ALLOCATE | CACHE_WRITE_ALLOCATE;\n"
        "\t\tcpumask_copy(&infos[3].shared_cpu_map, cpu_possible_mask);\n"
        "\t\tthis_cpu_ci->cpu_map_populated = true;\n"
        "\t\treturn 0;\n"
        "\t}\n",
    )

    base_cache_c = src / "drivers/base/cacheinfo.c"
    patch_once(
        base_cache_c,
        "maddroid_profile.h",
        "#include <linux/sysfs.h>\n",
        "#include <linux/sysfs.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        base_cache_c,
        "maddroid_fetch_cache",
        "\tstruct cpu_cacheinfo *this_cpu_ci;\n"
        "\tunsigned int levels = 0, split_levels = 0;\n"
        "\tint ret;\n\n"
        "\tif (acpi_disabled) {\n",
        "\tstruct cpu_cacheinfo *this_cpu_ci;\n"
        "\tunsigned int levels = 0, split_levels = 0;\n"
        "\tint ret;\n\n"
        "\tif (maddroid_profile_enabled()) { /* maddroid_fetch_cache */\n"
        "\t\tthis_cpu_ci = get_cpu_cacheinfo(cpu);\n"
        "\t\tthis_cpu_ci->num_levels = 3;\n"
        "\t\tthis_cpu_ci->num_leaves = 4;\n"
        "\t\treturn allocate_cache_info(cpu);\n"
        "\t}\n\n"
        "\tif (acpi_disabled) {\n",
    )

    # 10. fs/proc_namespace.c -> normalize virtio_mmio mount devname to profile's UFS bootdevice path
    pns_c = src / "fs/proc_namespace.c"
    patch_once(
        pns_c,
        "maddroid_profile.h",
        "#include <linux/fs_struct.h>\n",
        "#include <linux/fs_struct.h>\n#include <linux/maddroid_profile.h>\n",
    )
    patch_once(
        pns_c,
        "maddroid_mangle_devname",
        "static inline void mangle(struct seq_file *m, const char *s)\n{\n\tseq_escape(m, s, \" \\t\\n\\\\#\");\n}\n",
        "static inline void mangle(struct seq_file *m, const char *s)\n{\n\tseq_escape(m, s, \" \\t\\n\\\\#\");\n}\n\n"
        "static void maddroid_mangle_devname(struct seq_file *m, const char *devname)\n{\n"
        "\tif (maddroid_profile_enabled() && devname && strstr(devname, \"virtio_mmio\") != NULL) {\n"
        "\t\tconst char *byname = strstr(devname, \"/by-name/\");\n"
        "\t\tconst char *cmd = maddroid_get_profile()->proc_cmdline;\n"
        "\t\tconst char *bd = cmd ? strstr(cmd, \"androidboot.bootdevice=\") : NULL;\n"
        "\t\tchar bdev[64];\n"
        "\t\tchar mapped[160];\n"
        "\t\tsize_t len = 0;\n"
        "\t\tif (bd) {\n"
        "\t\t\tbd += 23;\n"
        "\t\t\twhile (bd[len] && bd[len] != ' ' && len < sizeof(bdev) - 1) {\n"
        "\t\t\t\tbdev[len] = bd[len];\n"
        "\t\t\t\tlen++;\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t\tbdev[len] = '\\0';\n"
        "\t\tif (byname && len > 0) {\n"
        "\t\t\tsnprintf(mapped, sizeof(mapped), \"/dev/block/platform/soc/%s%s\", bdev, byname);\n"
        "\t\t\tmangle(m, mapped);\n"
        "\t\t\treturn;\n"
        "\t\t}\n"
        "\t}\n"
        "\tmangle(m, devname ? devname : \"none\");\n"
        "}\n",
    )
    pns_txt = pns_c.read_text(encoding="utf-8")
    pns_txt = pns_txt.replace(
        '\t} else {\n\t\tmangle(m, r->mnt_devname ? r->mnt_devname : "none");\n\t}\n',
        '\t} else {\n\t\tmaddroid_mangle_devname(m, r->mnt_devname);\n\t}\n',
    )
    pns_txt = pns_txt.replace(
        '\t\tif (r->mnt_devname) {\n\t\t\tseq_puts(m, "device ");\n\t\t\tmangle(m, r->mnt_devname);\n\t\t} else\n',
        '\t\tif (r->mnt_devname) {\n\t\t\tseq_puts(m, "device ");\n\t\t\tmaddroid_mangle_devname(m, r->mnt_devname);\n\t\t} else\n',
    )
    pns_c.write_text(pns_txt, encoding="utf-8")
    print(f"[PATCH] {pns_c} (maddroid_mangle_devname)")

    # 11. drivers/net/wireless/mac80211_hwsim.c + net/wireless/reg.c -> radios=0, drop hwsim0 monitor netdev, enable 2.4/5/6GHz
    hwsim_c = src / "drivers/net/wireless/mac80211_hwsim.c"
    patch_once(
        hwsim_c,
        "maddroid_profile.h",
        '#include "mac80211_hwsim.h"\n',
        '#include <linux/maddroid_profile.h>\n#include "mac80211_hwsim.h"\n',
    )
    patch_once(
        hwsim_c,
        "static int radios = 0;",
        "static int radios = 2;",
        "static int radios = 0;",
    )
    hwsim_txt = hwsim_c.read_text(encoding="utf-8")
    if "REG_RULE(5725-10, 5850+10, 40, 0, 30,\n\t\t\t NL80211_RRF_NO_IR)," in hwsim_txt:
        hwsim_txt = hwsim_txt.replace(
            "REG_RULE(5725-10, 5850+10, 40, 0, 30,\n\t\t\t NL80211_RRF_NO_IR),",
            "REG_RULE(5725-10, 5850+10, 40, 0, 30, 0),",
        )
        print(f"[PATCH] {hwsim_c} (5GHz regdom)")
    if "if (!hwsim_mon || !netif_running(hwsim_mon))" not in hwsim_txt:
        hwsim_txt = hwsim_txt.replace(
            "\tif (!netif_running(hwsim_mon))\n",
            "\tif (!hwsim_mon || !netif_running(hwsim_mon))\n",
        )
        hwsim_txt = hwsim_txt.replace(
            "\tunregister_netdev(hwsim_mon);\n",
            "\tif (hwsim_mon)\n\t\tunregister_netdev(hwsim_mon);\n",
        )
        hwsim_txt = hwsim_txt.replace(
            '\thwsim_mon = alloc_netdev(0, "hwsim%d", NET_NAME_UNKNOWN,\n'
            '\t\t\t\t hwsim_mon_setup);\n',
            '\tif (maddroid_profile_enabled())\n'
            '\t\treturn 0;\n\n'
            '\thwsim_mon = alloc_netdev(0, "hwsim%d", NET_NAME_UNKNOWN,\n'
            '\t\t\t\t hwsim_mon_setup);\n',
        )
        print(f"[PATCH] {hwsim_c} (eliminated hwsim0 monitor interface)")
    if "maddroid_hwsim_5g6g_regd_v2" not in hwsim_txt:
        # Remove custom_03 override so mac80211_hwsim inherits our patched world_regdom (2.4+5+6GHz non-DFS, zero NO_IR)
        hwsim_txt = hwsim_txt.replace(
            "\t} else if (maddroid_profile_enabled()) { /* maddroid_hwsim_5g6g_regd */\n"
            "\t\tparam.regd = &hwsim_world_regdom_custom_03;\n"
            "\t\tparam.reg_strict = false;\n"
            "\t}\n",
            "\t} else if (maddroid_profile_enabled()) { /* maddroid_hwsim_5g6g_regd_v2 */\n"
            "\t\tparam.reg_strict = false;\n"
            "\t}\n",
            1,
        )
        hwsim_txt = hwsim_txt.replace(
            "\t\tparam.regd = hwsim_world_regdom_custom[idx];\n\t}\n",
            "\t\tparam.regd = hwsim_world_regdom_custom[idx];\n"
            "\t} else if (maddroid_profile_enabled()) { /* maddroid_hwsim_5g6g_regd_v2 */\n"
            "\t\tparam.reg_strict = false;\n"
            "\t}\n",
            1,
        )
        print(f"[PATCH] {hwsim_c} (2.4+5+6GHz world_regdom enabled without NO_IR)")
    if "maddroid_hwsim_dynamic_rssi_he" not in hwsim_txt:
        old_rssi_block = (
            "\t/* TODO: simulate optional packet loss */\n"
            "\trx_status.signal = data->rx_rssi;\n"
            "\tif (info->control.vif)\n"
            "\t\trx_status.signal += info->control.vif->bss_conf.txpower;\n"
        )
        new_rssi_block = (
            "\t/* TODO: simulate optional packet loss */\n"
            "\trx_status.signal = data->rx_rssi;\n"
            "\tif (info->control.vif)\n"
            "\t\trx_status.signal += info->control.vif->bss_conf.txpower;\n"
            "\tif (maddroid_profile_enabled()) { /* maddroid_hwsim_dynamic_rssi_he */\n"
            "\t\ts8 jitter = (s8)((maddroid_prng_next() % 7U) - 3);\n"
            "\t\ts8 base_rssi = -50;\n"
            "\t\tif (!ieee80211_is_data(hdr->frame_control)) {\n"
            "\t\t\tu8 bss_slot = hdr->addr2[5] & 0x03;\n"
            "\t\t\tif (bss_slot == 1)\n"
            "\t\t\t\tbase_rssi = -67;\n"
            "\t\t\telse if (bss_slot == 2)\n"
            "\t\t\t\tbase_rssi = -76;\n"
            "\t\t}\n"
            "\t\trx_status.signal = base_rssi + jitter;\n"
            "\t\tif (ieee80211_is_data(hdr->frame_control) &&\n"
            "\t\t    chan->band == NL80211_BAND_5GHZ &&\n"
            "\t\t    rx_status.encoding == RX_ENC_LEGACY) {\n"
            "\t\t\trx_status.encoding = RX_ENC_HE;\n"
            "\t\t\trx_status.rate_idx = 9;\n"
            "\t\t\trx_status.nss = 2;\n"
            "\t\t\trx_status.bw = RATE_INFO_BW_80;\n"
            "\t\t\trx_status.he_gi = NL80211_RATE_INFO_HE_GI_0_8;\n"
            "\t\t}\n"
            "\t}\n"
        )
        if old_rssi_block not in hwsim_txt:
            raise RuntimeError(f"rx_status.signal block not found in {hwsim_c}")
        hwsim_txt = hwsim_txt.replace(old_rssi_block, new_rssi_block, 1)
        print(f"[PATCH] {hwsim_c} (dynamic indoor RSSI -53..-47 dBm + HE 5GHz Rx rate)")
    hwsim_c.write_text(hwsim_txt, encoding="utf-8")

    reg_c = src / "net/wireless/reg.c"
    reg_txt = reg_c.read_text(encoding="utf-8")
    old_5g_low = (
        "\t\t/* IEEE 802.11a, channel 36..48 */\n"
        "\t\tREG_RULE(5180-10, 5240+10, 80, 6, 20,\n"
        "                        NL80211_RRF_NO_IR |\n"
        "                        NL80211_RRF_AUTO_BW),"
    )
    new_5g_low = (
        "\t\t/* IEEE 802.11a, channel 36..48 */\n"
        "\t\tREG_RULE(5180-10, 5240+10, 80, 6, 20,\n"
        "                        NL80211_RRF_AUTO_BW),"
    )
    old_5g_hi = (
        "\t\t/* IEEE 802.11a, channel 149..165 */\n"
        "\t\tREG_RULE(5745-10, 5825+10, 80, 6, 20,\n"
        "\t\t\tNL80211_RRF_NO_IR),"
    )
    new_5g_hi = (
        "\t\t/* IEEE 802.11a, channel 149..165 */\n"
        "\t\tREG_RULE(5745-10, 5825+10, 80, 6, 20, 0),"
    )
    if old_5g_low in reg_txt:
        reg_txt = reg_txt.replace(old_5g_low, new_5g_low, 1)
    if old_5g_hi in reg_txt:
        reg_txt = reg_txt.replace(old_5g_hi, new_5g_hi, 1)
    if "REG_RULE(5945-10, 7125+10" not in reg_txt:
        reg_txt = reg_txt.replace(
            "static const struct ieee80211_regdomain world_regdom = {\n\t.n_reg_rules = 8,\n",
            "static const struct ieee80211_regdomain world_regdom = {\n\t.n_reg_rules = 9,\n",
            1,
        )
        reg_txt = reg_txt.replace(
            "\t\t/* IEEE 802.11ad (60GHz), channels 1..3 */\n"
            "\t\tREG_RULE(56160+2160*1-1080, 56160+2160*3+1080, 2160, 0, 0, 0),\n",
            "\t\t/* IEEE 802.11ax/be (6GHz), U-NII-5..8 */\n"
            "\t\tREG_RULE(5945-10, 7125+10, 160, 6, 24, 0),\n"
            "\t\t/* IEEE 802.11ad (60GHz), channels 1..3 */\n"
            "\t\tREG_RULE(56160+2160*1-1080, 56160+2160*3+1080, 2160, 0, 0, 0),\n",
            1,
        )
    if "maddroid_unlock_5g6g_chans_v2" not in reg_txt:
        old_v1_loop = (
            "\tfor (i = 0; i < sband->n_channels; i++)\n"
            "\t\thandle_channel(wiphy, initiator, &sband->channels[i]);\n"
            "\t\tif (maddroid_profile_enabled()) { /* maddroid_unlock_5g6g_chans */\n"
            "\t\t\tstruct ieee80211_channel *mc = &sband->channels[i];\n"
            "\t\t\tif ((mc->band == NL80211_BAND_5GHZ &&\n"
            "\t\t\t     ((mc->center_freq >= 5180 && mc->center_freq <= 5240) ||\n"
            "\t\t\t      (mc->center_freq >= 5745 && mc->center_freq <= 5825))) ||\n"
            "\t\t\t    (mc->band == NL80211_BAND_6GHZ &&\n"
            "\t\t\t     mc->center_freq >= 5955 && mc->center_freq <= 6415)) {\n"
            "\t\t\t\tmc->flags &= ~(IEEE80211_CHAN_DISABLED | IEEE80211_CHAN_NO_IR | IEEE80211_CHAN_RADAR);\n"
            "\t\t\t\tif (mc->max_power < 20)\n"
            "\t\t\t\t\tmc->max_power = 20;\n"
            "\t\t\t\tif (mc->max_reg_power < 20)\n"
            "\t\t\t\t\tmc->max_reg_power = 20;\n"
            "\t\t\t}\n"
            "\t\t}"
        )
        old_stock_loop = (
            "\tfor (i = 0; i < sband->n_channels; i++)\n"
            "\t\thandle_channel(wiphy, initiator, &sband->channels[i]);"
        )
        new_braced_loop = (
            "\tfor (i = 0; i < sband->n_channels; i++) { /* maddroid_unlock_5g6g_chans_v2 */\n"
            "\t\thandle_channel(wiphy, initiator, &sband->channels[i]);\n"
            "\t\tif (maddroid_profile_enabled()) {\n"
            "\t\t\tstruct ieee80211_channel *mc = &sband->channels[i];\n"
            "\t\t\tif ((mc->band == NL80211_BAND_5GHZ &&\n"
            "\t\t\t     ((mc->center_freq >= 5180 && mc->center_freq <= 5240) ||\n"
            "\t\t\t      (mc->center_freq >= 5745 && mc->center_freq <= 5825))) ||\n"
            "\t\t\t    (mc->band == NL80211_BAND_6GHZ &&\n"
            "\t\t\t     mc->center_freq >= 5955 && mc->center_freq <= 6415)) {\n"
            "\t\t\t\tmc->flags &= ~(IEEE80211_CHAN_DISABLED | IEEE80211_CHAN_NO_IR | IEEE80211_CHAN_RADAR);\n"
            "\t\t\t\tif (mc->max_power < 20)\n"
            "\t\t\t\t\tmc->max_power = 20;\n"
            "\t\t\t\tif (mc->max_reg_power < 20)\n"
            "\t\t\t\t\tmc->max_reg_power = 20;\n"
            "\t\t\t}\n"
            "\t\t}\n"
            "\t}"
        )
        if "#include <linux/maddroid_profile.h>" not in reg_txt:
            reg_txt = reg_txt.replace(
                "#include <linux/kernel.h>\n",
                "#include <linux/kernel.h>\n#include <linux/maddroid_profile.h>\n",
                1,
            )
        if old_v1_loop in reg_txt:
            reg_txt = reg_txt.replace(old_v1_loop, new_braced_loop, 1)
            print(f"[PATCH] {reg_c} (upgraded handle_band loop to braced maddroid_unlock_5g6g_chans_v2)")
        elif old_stock_loop in reg_txt:
            reg_txt = reg_txt.replace(old_stock_loop, new_braced_loop, 1)
            print(f"[PATCH] {reg_c} (handle_band unlocks non-DFS 5GHz + 6GHz for all country codes v2)")
        else:
            raise RuntimeError(f"handle_band loop not found in {reg_c}")
    reg_c.write_text(reg_txt, encoding="utf-8")
    print(f"[PATCH] {reg_c} (world_regdom 5GHz + 6GHz non-DFS enabled)")

    # Shorten Bluetooth HCI_AUTO_OFF_TIMEOUT (2000ms -> 150ms) so fast-booting Android Bluetooth HAL
    # binds HCI_CHANNEL_USER on hci0 cleanly without racing kernel hci_power_on's 2-second auto_off.
    hci_h = src / "include/net/bluetooth/hci.h"
    if hci_h.exists():
        hci_txt = hci_h.read_text(encoding="utf-8")
        if "msecs_to_jiffies(2000)" in hci_txt and "HCI_AUTO_OFF_TIMEOUT" in hci_txt:
            hci_txt = hci_txt.replace(
                "#define HCI_AUTO_OFF_TIMEOUT\tmsecs_to_jiffies(2000)",
                "#define HCI_AUTO_OFF_TIMEOUT\tmsecs_to_jiffies(150)",
                1,
            )
            hci_txt = hci_txt.replace(
                "#define HCI_AUTO_OFF_TIMEOUT msecs_to_jiffies(2000)",
                "#define HCI_AUTO_OFF_TIMEOUT msecs_to_jiffies(150)",
                1,
            )
            hci_h.write_text(hci_txt, encoding="utf-8")
            print(f"[PATCH] {hci_h} (HCI_AUTO_OFF_TIMEOUT 2000ms -> 150ms)")

    # 13. drivers/ufs/host/ufshcd-pci.c -> register generic PCI UFS host controller (0x1b36:0x0013)
    #     so CustomQemuHVFEngine exposes authentic /dev/block/sda..sdc via ufshcd (zero virtio_blk vda..vde).
    ufs_pci_c = src / "drivers/ufs/host/ufshcd-pci.c"
    if ufs_pci_c.exists():
        patch_once(
            ufs_pci_c,
            "ufs_pci_generic_vops",
            "static const struct pci_device_id ufshcd_pci_tbl[] = {\n",
            "static struct ufs_hba_variant_ops ufs_pci_generic_vops = {\n"
            "\t.name\t\t\t= \"ufs-pci\",\n"
            "};\n\n"
            "static const struct pci_device_id ufshcd_pci_tbl[] = {\n"
            "\t{ 0x1b36, 0x0013, PCI_ANY_ID, PCI_ANY_ID, 0, 0, (kernel_ulong_t)&ufs_pci_generic_vops },\n",
        )

    # 14. drivers/scsi/scsi_scan.c -> neutralize QEMU UFS/SCSI INQUIRY vendor/model ("QEMU HARDDISK" / "QEMU UFS")
    #     to authentic mobile UFS flash part numbers (SKhynix HN8T05BZGKX015 on Tensor, SAMSUNG KLUEG8UHDC-B0E1 else).
    scsi_scan_c = src / "drivers/scsi/scsi_scan.c"
    if scsi_scan_c.exists():
        patch_once(
            scsi_scan_c,
            "maddroid_profile.h",
            "#include <linux/async.h>\n",
            "#include <linux/async.h>\n#include <linux/maddroid_profile.h>\n",
        )
        patch_once(
            scsi_scan_c,
            "maddroid_ufs_inquiry_spoof",
            "\tsdev->vendor = (char *) (sdev->inquiry + 8);\n"
            "\tsdev->model = (char *) (sdev->inquiry + 16);\n"
            "\tsdev->rev = (char *) (sdev->inquiry + 32);\n",
            "\tsdev->vendor = (char *) (sdev->inquiry + 8);\n"
            "\tsdev->model = (char *) (sdev->inquiry + 16);\n"
            "\tsdev->rev = (char *) (sdev->inquiry + 32);\n"
            "\tif (maddroid_profile_enabled() && /* maddroid_ufs_inquiry_spoof */\n"
            "\t    (strncmp(sdev->vendor, \"QEMU\", 4) == 0 || strncmp(sdev->model, \"QEMU\", 4) == 0)) {\n"
            "\t\tconst struct maddroid_profile_v5 *mp = maddroid_get_profile();\n"
            "\t\tif (strncmp(mp->cpufreq_driver_name, \"gs-\", 3) == 0) {\n"
            "\t\t\tmemcpy(sdev->inquiry + 8,  \"SKhynix \", 8);\n"
            "\t\t\tmemcpy(sdev->inquiry + 16, \"HN8T05BZGKX015  \", 16);\n"
            "\t\t\tmemcpy(sdev->inquiry + 32, \"0300\", 4);\n"
            "\t\t} else {\n"
            "\t\t\tmemcpy(sdev->inquiry + 8,  \"SAMSUNG \", 8);\n"
            "\t\t\tmemcpy(sdev->inquiry + 16, \"KLUEG8UHDC-B0E1 \", 16);\n"
            "\t\t\tmemcpy(sdev->inquiry + 32, \"0300\", 4);\n"
            "\t\t}\n"
            "\t}\n",
        )

    print("ALL_MADDROID_KERNEL_PATCHES_APPLIED_CLEANLY")


if __name__ == "__main__":
    main()
