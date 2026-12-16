public enum DeviceManufacturer: String, Codable, Sendable, CaseIterable, Hashable {
    case samsung = "samsung"
    case xiaomi = "Xiaomi"
    case sony = "Sony"
    case google = "Google"
    case onePlus = "OnePlus"
    case oppo = "OPPO"
    case huawei = "HUAWEI"

    public var requiredOEMPropertyPrefix: String {
        switch self {
        case .samsung:
            return "ro.csc."
        case .xiaomi:
            return "ro.miui."
        case .sony:
            return "ro.semc."
        case .google:
            return "ro.boot.hardware."
        case .onePlus:
            return "ro.oplus."
        case .oppo:
            return "ro.oplus."
        case .huawei:
            return "ro.build.hw_"
        }
    }

    public var usbVendorIDHex: String {
        switch self {
        case .samsung:
            return "04E8"
        case .xiaomi:
            return "2717"
        case .sony:
            return "0FCE"
        case .google:
            return "18D1"
        case .onePlus:
            return "2A70"
        case .oppo:
            return "22D9"
        case .huawei:
            return "12D1"
        }
    }

    public var usbFastbootProductIDHex: String {
        switch self {
        case .samsung:
            return "6860"
        case .xiaomi:
            return "FF48"
        case .sony:
            return "0DDE"
        case .google:
            return "4EE0"
        case .onePlus:
            return "9011"
        case .oppo:
            return "2764"
        case .huawei:
            return "107E"
        }
    }

    public var usbAdbProductIDHex: String {
        switch self {
        case .samsung:
            return "6860"
        case .xiaomi:
            return "FF48"
        case .sony:
            return "51E5"
        case .google:
            return "4EE7"
        case .onePlus:
            return "901D"
        case .oppo:
            return "2765"
        case .huawei:
            return "107E"
        }
    }

    public var defaultRingtoneFilename: String {
        switch self {
        case .samsung:
            return "Over_the_Horizon.ogg"
        case .xiaomi:
            return "MiRemix.ogg"
        case .sony:
            return "xperia.ogg"
        case .google:
            return "The_big_adventure.ogg"
        case .onePlus:
            return "OnePlus_Tune.ogg"
        case .oppo:
            return "Calm.ogg"
        case .huawei:
            return "Huawei_Tune_Living.ogg"
        }
    }

    public var defaultNotificationFilename: String {
        switch self {
        case .samsung:
            return "Spaceline.ogg"
        case .xiaomi:
            return "Droplets.ogg"
        case .sony:
            return "notification.ogg"
        case .google:
            return "Popcorn.ogg"
        case .onePlus:
            return "Meet.ogg"
        case .oppo:
            return "Dewdrop.ogg"
        case .huawei:
            return "Bongo.ogg"
        }
    }

    public var defaultAlarmFilename: String {
        switch self {
        case .samsung:
            return "Homecoming.ogg"
        case .xiaomi:
            return "Morning_Breeze.ogg"
        case .sony:
            return "alarm.ogg"
        case .google:
            return "Bright_morning.ogg"
        case .onePlus:
            return "Spring.ogg"
        case .oppo:
            return "Sunrise.ogg"
        case .huawei:
            return "Forest_Melody.ogg"
        }
    }
}
