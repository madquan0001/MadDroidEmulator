public enum SoCVendor: String, Codable, Sendable, CaseIterable, Hashable {
    case qualcomm = "Qualcomm"
    case arm = "ARM"
    case samsungExynos = "Samsung"
    case googleTensor = "Google"
    case mediaTek = "Mediatek"

    public var cpuImplementerHex: String {
        switch self {
        case .qualcomm:
            return "0x41"
        case .arm:
            return "0x41"
        case .samsungExynos:
            return "0x41"
        case .googleTensor:
            return "0x41"
        case .mediaTek:
            return "0x41"
        }
    }

    public var cpufreqDriverName: String {
        switch self {
        case .qualcomm:
            return "qcom-cpufreq-hw"
        case .samsungExynos, .googleTensor:
            return "exynos-acme"
        case .mediaTek:
            return "mtk-cpufreq"
        case .arm:
            return "cpufreq-dt"
        }
    }

    public var ufsBootDevicePath: String {
        switch self {
        case .qualcomm:
            return "soc/1d84000.ufshc"
        case .samsungExynos, .googleTensor:
            return "14700000.ufs"
        case .mediaTek:
            return "11270000.ufshci"
        case .arm:
            return "soc/1d84000.ufshc"
        }
    }

    public var usbControllerDeviceName: String {
        switch self {
        case .qualcomm:
            return "a600000.dwc3"
        case .samsungExynos, .googleTensor:
            return "13200000.dwc3"
        case .mediaTek:
            return "11201000.usb0"
        case .arm:
            return "a600000.dwc3"
        }
    }

    public var basebandType: String {
        switch self {
        case .qualcomm:
            return "msm"
        case .samsungExynos:
            return "shannon"
        case .googleTensor:
            return "s5300"
        case .mediaTek:
            return "mtk"
        case .arm:
            return "msm"
        }
    }

    /// Mask of ARM64 AT_HWCAP2 bits authentic to mobile ARMv8.6/v9 SoCs:
    /// keeps dcpodp(0), flagm2(7), frint(8), i8mm(13), bf16(14), dgh(15), rng(16), bti(17), ecv(19),
    /// while stripping Apple Silicon host-only SME_* (23..30), AFP (20), and contradictory SVE2* bits.
    public var arm64HWCAP2KeepMask: UInt64 {
        switch self {
        case .qualcomm, .samsungExynos, .googleTensor, .mediaTek, .arm:
            return 0x0000_0000_000B_E181
        }
    }

    /// Valid Android ART / Bionic ARM64 ISA variant string supported by libart/dex2oat.
    public var arm64ARTVariant: String {
        switch self {
        case .qualcomm:
            return "kryo785"
        case .samsungExynos, .googleTensor, .mediaTek, .arm:
            return "cortex-a76"
        }
    }
}
