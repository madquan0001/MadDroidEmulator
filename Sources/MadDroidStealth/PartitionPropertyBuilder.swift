import Foundation
import MadDroidDomain

public struct PartitionPropertyBuilder: Sendable {
    private static let partitionNamespaces: [String] = [
        "system",
        "vendor",
        "product",
        "odm",
        "system_ext",
        "bootimage",
        "system_dlkm",
        "vendor_dlkm",
        "odm_dlkm"
    ]

    public init() {}

    public func buildProperties(
        profile: DeviceProfile,
        identity: DeviceIdentity,
        stealthLevel: StealthLevel
    ) -> [String: String] {
        var props: [String: String] = [:]
        let build = profile.build

        // Root product identity
        props["ro.product.brand"] = build.brand
        props["ro.product.manufacturer"] = build.manufacturer
        props["ro.product.model"] = build.model
        props["ro.product.brand_for_attestation"] = build.brand
        props["ro.product.manufacturer_for_attestation"] = build.manufacturer
        props["ro.product.model_for_attestation"] = build.model
        props["ro.product.device_for_attestation"] = build.device
        props["ro.product.name_for_attestation"] = build.productName
        props["ro.product.device"] = build.device
        props["ro.product.name"] = build.productName
        props["ro.product.board"] = build.board
        props["ro.product.first_api_level"] = String(build.firstAPILevel)

        // Synchronize across all 8 Android partitions (real OEM image build timestamps sit ~18 min AFTER kernel compile)
        let imageBuildUTC = build.buildDateUTC + 1114
        let formattedBuildDate = formatOEMBuildDate(utcSeconds: imageBuildUTC, manufacturer: profile.manufacturer)
        for partition in Self.partitionNamespaces {
            props["ro.product.\(partition).brand"] = build.brand
            props["ro.product.\(partition).manufacturer"] = build.manufacturer
            props["ro.product.\(partition).model"] = build.model
            props["ro.product.\(partition).device"] = build.device
            props["ro.product.\(partition).name"] = build.productName
            props["ro.\(partition).build.fingerprint"] = build.fingerprint
            props["ro.\(partition).build.id"] = build.buildID
            props["ro.\(partition).build.tags"] = build.buildTags
            props["ro.\(partition).build.type"] = build.buildType
            props["ro.\(partition).build.version.incremental"] = build.incremental
            props["ro.\(partition).build.version.release"] = build.releaseVersion
            props["ro.\(partition).build.version.release_or_codename"] = build.releaseVersion
            props["ro.\(partition).build.version.sdk"] = String(build.sdkInt)
            props["ro.\(partition).build.date"] = formattedBuildDate
            props["ro.\(partition).build.date.utc"] = String(imageBuildUTC)
        }

        // Core ro.build.* properties
        props["ro.build.characteristics"] = "phone"
        props["ro.build.fingerprint"] = build.fingerprint
        props["ro.build.description"] = build.buildDescription
        props["ro.build.id"] = build.buildID
        props["ro.build.display.id"] = build.displayID
        props["ro.build.product"] = build.device
        props["ro.build.tags"] = build.buildTags
        props["ro.build.type"] = build.buildType
        props["ro.build.user"] = build.buildUser
        props["ro.build.host"] = build.buildHost
        props["ro.build.date"] = formattedBuildDate
        props["ro.build.date.utc"] = String(imageBuildUTC)
        let bootloaderVersion: String
        let gsmBasebandVersion: String
        let basebandName: String
        let bootDevicesPath: String
        let usbControllerName: String
        let rilImplName: String
        switch profile.soc.vendor {
        case .qualcomm:
            bootloaderVersion = build.incremental
            gsmBasebandVersion = build.incremental
            basebandName = "msm"
            bootDevicesPath = "soc/1d84000.ufshc"
            usbControllerName = "a600000.dwc3"
            rilImplName = "Qualcomm RIL 1.0"
        case .googleTensor:
            bootloaderVersion = "ripcurrent-14.4-11798718"
            gsmBasebandVersion = "g5300q-240308-240525-B-11898727"
            basebandName = "g5300q"
            bootDevicesPath = "13200000.ufs"
            usbControllerName = "11210000.dwc3"
            rilImplName = "Samsung RIL v5.0"
        case .samsungExynos:
            bootloaderVersion = build.incremental
            gsmBasebandVersion = build.incremental
            basebandName = "exynos"
            bootDevicesPath = "13120000.ufs"
            usbControllerName = "10c00000.dwc3"
            rilImplName = "Samsung RIL v5.0"
        case .mediaTek:
            bootloaderVersion = build.incremental
            gsmBasebandVersion = build.incremental
            basebandName = "mtk"
            bootDevicesPath = "11270000.ufshci"
            usbControllerName = "11201000.usb0"
            rilImplName = "MediaTek RIL 1.0"
        case .arm:
            bootloaderVersion = build.incremental
            gsmBasebandVersion = build.incremental
            basebandName = "msm"
            bootDevicesPath = "soc/1d84000.ufshc"
            usbControllerName = "a600000.dwc3"
            rilImplName = "Qualcomm RIL 1.0"
        }
        props["ro.bootloader"] = bootloaderVersion
        props["gsm.version.baseband"] = gsmBasebandVersion
        props["ro.baseband"] = basebandName
        props["ro.bootmode"] = "normal"
        props["ro.boot.boot_devices"] = bootDevicesPath
        props["sys.usb.controller"] = usbControllerName
        props["gsm.version.ril-impl"] = rilImplName
        props["ro.build.flavor"] = "\(build.productName)-\(build.buildType)"
        props["ro.build.version.incremental"] = build.incremental
        props["ro.build.version.release"] = build.releaseVersion
        props["ro.build.version.release_or_codename"] = build.releaseVersion
        props["ro.build.version.sdk"] = String(build.sdkInt)
        props["ro.build.version.security_patch"] = build.securityPatchDate
        props["ro.vendor.build.security_patch"] = build.securityPatchDate

        // SoC & Hardware properties
        props["ro.board.platform"] = profile.soc.boardPlatform
        props["ro.hardware"] = profile.soc.hardwareName
        props["ro.boot.hardware"] = profile.soc.bootHardwareName
        props["ro.soc.manufacturer"] = profile.soc.vendor.rawValue
        props["ro.soc.model"] = profile.soc.socModelCode
        let gpuDriverFamily = profile.gpu.vendor == .qualcommAdreno ? "adreno" : "mali"
        props["ro.hardware.egl"] = gpuDriverFamily
        props["ro.hardware.vulkan"] = gpuDriverFamily
        props["ro.boot.hardware.vulkan"] = gpuDriverFamily
        props["ro.hardware.audio.primary"] = profile.soc.boardPlatform
        props["ro.hardware.power"] = profile.soc.hardwareName
        props["dalvik.vm.isa.arm64.variant"] = profile.soc.vendor.arm64ARTVariant
        props["ro.bionic.cpu_variant"] = profile.soc.vendor.arm64ARTVariant
        props["ro.recovery.usb.vid"] = profile.manufacturer.usbVendorIDHex
        props["ro.recovery.usb.adb.pid"] = profile.manufacturer.usbAdbProductIDHex
        if profile.manufacturer != .samsung {
            props["ro.recovery.usb.fastboot.pid"] = profile.manufacturer.usbFastbootProductIDHex
        } else {
            props["ro.recovery.usb.fastboot.pid"] = ""
        }
        props["dalvik.vm.heapsize"] = "576m"
        props["ro.config.ringtone"] = profile.manufacturer.defaultRingtoneFilename
        props["ro.config.notification_sound"] = profile.manufacturer.defaultNotificationFilename
        props["ro.config.alarm_alert"] = profile.manufacturer.defaultAlarmFilename
        props["ro.control_privapp_permissions"] = "enforce"
        props["ro.setupwizard.mode"] = "OPTIONAL"
        props["sys.usb.configfs"] = "1"
        if let hwRevision = profile.build.oemProperties["ro.boot.hardware.revision"], !hwRevision.isEmpty {
            props["ro.revision"] = hwRevision
        } else {
            props["ro.revision"] = "1.0"
        }
        props["debug.hwui.renderer"] = "skiagl"

        // Verified boot & security posture
        props["ro.boot.verifiedbootstate"] = "green"
        props["ro.boot.vbmeta.device_state"] = "locked"
        props["ro.boot.flash.locked"] = "1"
        if profile.manufacturer == .samsung {
            props["ro.boot.warranty_bit"] = "0"
        }
        props["ro.boot.veritymode"] = "enforcing"
        props["ro.secure"] = "1"
        props["ro.debuggable"] = "0"
        props["ro.adb.secure"] = "1"

        // Unique per-VM Identity & Telephony
        props["ro.serialno"] = identity.serialNumber
        props["ro.boot.serialno"] = identity.serialNumber
        props["persist.sys.timezone"] = identity.timezone
        props["persist.sys.locale"] = identity.locale
        props["ro.product.locale"] = profile.manufacturer == .google ? "en-US" : identity.locale
        props["gsm.operator.alpha"] = identity.operatorName
        props["gsm.sim.operator.alpha"] = identity.operatorName
        props["gsm.operator.numeric"] = identity.mcc + identity.mnc
        props["gsm.sim.operator.numeric"] = identity.mcc + identity.mnc
        props["gsm.operator.iso-country"] = identity.countryISO
        props["gsm.sim.operator.iso-country"] = identity.countryISO
        props["gsm.sim.state"] = "READY"
        props["ro.boot.wificountrycode"] = identity.countryISO.uppercased()
        props["net.bt.name"] = profile.marketingName
        props["bluetooth.device.default_name"] = profile.marketingName

        // Deep / Paranoid anti-emulator properties
        if stealthLevel == .deepHardware || stealthLevel == .paranoidKernel {
            props["ro.dalvik.vm.native.bridge"] = "0"
            props["ro.zygote.disable_gl_preload"] = "false"

            // Delete all QEMU/Ranchu/Goldfish/emulator metadata & debug boot properties cleanly
            let emulatorPropertiesToScrub: [String] = [
                "ro.kernel.qemu",
                "ro.cpuvulkan.version",
                "ro.boot.qemu",
                "ro.boot.qemu.gles",
                "ro.boot.hardware.gltransport",
                "ro.boot.debug.sf.nobootanimation",
                "ro.boot.logcat",
                "ro.boot.debug.hwui.renderer",
                "ro.boot.dalvik.vm.heapsize",
                "ro.hardware.audio.tinyalsa.host_latency_ms",
                "persist.sys.disable_rescue",
                "debug.sf.vsync_reactor_ignore_present_fences",
                "init.svc.btlinux-1.1",
                "init.svc.qemu-props",
                "init.svc.qemu-adb-keys",
                "init.svc.qemu-adb-setup",
                "init.svc.qemu-device-state",
                "init.svc.ranchu-net",
                "init.svc.ranchu-setup",
                "init.svc.dhcpclient_wifi",
                "init.svc.bt_vhci_forwarder",
                "init.svc.android-hardware-media-c2-goldfish-hal-1-0",
                "init.svc.neuralnetworks_hal_service_sample_all",
                "init.svc.neuralnetworks_hal_service_sample_limited",
                "init.svc.neuralnetworks_hal_service_aidl_sample_limited",
                "init.svc.neuralnetworks_hal_service_shim_sample",
                "init.svc.neuralnetworks_hal_service_sample_float_fast",
                "init.svc.neuralnetworks_hal_service_sample_float_slow",
                "init.svc.neuralnetworks_hal_service_sample_minimal",
                "init.svc.neuralnetworks_hal_service_sample_quant",
                "qemu.sf.lcd_density",
                "ro.boot.qemu.avd_name",
                "ro.boot.qemu.camera_hq_edge_processing",
                "ro.boot.qemu.camera_protocol_ver",
                "ro.boot.qemu.cpuvulkan.version",
                "ro.boot.qemu.gltransport.drawFlushInterval",
                "ro.boot.qemu.gltransport.name",
                "ro.boot.qemu.hwcodec.avcdec",
                "ro.boot.qemu.hwcodec.hevcdec",
                "ro.boot.qemu.hwcodec.vpxdec",
                "ro.boot.qemu.settings.system.screen_off_timeout",
                "ro.boot.qemu.skin",
                "ro.boot.qemu.virtiowifi",
                "ro.boot.qemu.vsync",
                "vendor.qemu.sf.fake_camera",
                "vendor.qemu.timezone",
                "vendor.qemu.vport.bluetooth",
                "vendor.qemu.vport.modem"
            ]
            for key in emulatorPropertiesToScrub {
                props[key] = ""
            }
        }

        // OEM-specific properties (Samsung CSC/OneUI, Xiaomi HyperOS/MIUI, Sony SEMC, etc.)
        for (key, value) in build.oemProperties {
            props[key] = value
        }

        return props
    }

    public func serializeAsEnvFile(_ properties: [String: String]) -> String {
        properties
            .sorted { $0.key < $1.key }
            .map { "\($0.key)=\($0.value)" }
            .joined(separator: "\n") + "\n"
    }

    private func formatOEMBuildDate(utcSeconds: Int, manufacturer: DeviceManufacturer) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        let tzID: String
        let tzAbbrev: String
        switch manufacturer {
        case .samsung:
            tzID = "Asia/Seoul"
            tzAbbrev = "KST"
        case .sony:
            tzID = "Asia/Tokyo"
            tzAbbrev = "JST"
        case .xiaomi, .onePlus, .oppo, .huawei:
            tzID = "Asia/Shanghai"
            tzAbbrev = "CST"
        case .google:
            tzID = "UTC"
            tzAbbrev = "UTC"
        }
        formatter.dateFormat = "EEE MMM dd HH:mm:ss '\(tzAbbrev)' yyyy"
        if let tz = TimeZone(identifier: tzID) {
            formatter.timeZone = tz
        } else {
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
        }
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(utcSeconds)))
    }
}
