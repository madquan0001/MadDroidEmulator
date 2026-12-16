import Foundation

/// Deterministic, per-VM authentic Wi-Fi home LAN + carrier CGNAT cellular network topology.
/// Eliminates QEMU SLIRP signatures (`10.0.2.15`, `10.0.2.2`, `10.0.2.3`, `fec0::3`, `AndroidWifi`)
/// consistently across both `aospHeadlessHVF` and `customQemuHVF` backends.
public struct VMNetworkTopology: Sendable, Equatable {
    public let wifiSsid: String
    public let wifiPassphrase: String
    public let wifiApBssid: String
    public let wifiApChannel: Int
    public let wifiCountryCode: String
    public let wifiLanSubnetPrefix: String
    public let wifiLanGateway: String
    public let wifiLanClientIp: String
    public let uplinkSubnetCIDR: String
    public let uplinkGateway: String
    public let uplinkClientIp: String
    public let uplinkDns: String
    public let cellInterfaceName: String
    public let cellClientIp: String
    public let cellGateway: String
    public let cellDnsPrimary: String
    public let cellDnsSecondary: String

    public init(
        instanceID: UUID,
        countryISO: String,
        backend: HypervisorBackendKind,
        socVendor: SoCVendor = .qualcomm
    ) {
        let bytes = withUnsafeBytes(of: instanceID.uuid) { Array($0) }
        let b0 = UInt32(bytes[0])
        let b2 = UInt32(bytes[2])
        let b3 = UInt32(bytes[3])
        let b4 = UInt32(bytes[4])
        let b5 = UInt32(bytes[5])

        let normalizedCountry = countryISO.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let effectiveCountry = normalizedCountry.count == 2 ? normalizedCountry : "US"
        self.wifiCountryCode = effectiveCountry

        let ssidBrandPairs: [(prefix: String, oui: String)]
        switch effectiveCountry {
        case "VN":
            // Authentic Vietnamese ISP ONT & consumer router (SSID prefix, hardware OUI) pairs
            ssidBrandPairs = [
                ("VNPT_5G", "00:e0:fc"),     // Huawei ONT
                ("FPT_5G", "e8:65:d4"),      // ZTE ONT
                ("Viettel_5G", "d4:72:26"),  // ZTE ONT
                ("TP-Link_5G", "c0:25:e9")   // TP-Link Archer
            ]
        case "KR":
            ssidBrandPairs = [
                ("KT_GiGA_5G", "00:08:9f"),
                ("SK_WiFiGIGA5G", "00:1d:93"),
                ("U+Net5G", "a8:2b:b9")
            ]
        case "JP":
            ssidBrandPairs = [
                ("Buffalo-A", "10:6f:3f"),
                ("aterm-5g", "00:3a:9d"),
                ("ELECOM-5G", "04:ab:18")
            ]
        case "GB":
            ssidBrandPairs = [
                ("BT-5G", "00:24:17"),
                ("SkyWiFi-5G", "7c:4c:a5"),
                ("VirginMedia5G", "c0:05:c2")
            ]
        default:
            ssidBrandPairs = [
                ("Xfinity_5G", "a0:40:a0"),
                ("ASUS_5G", "04:d9:f5"),
                ("Netgear_5G", "a0:40:a0"),
                ("TP-Link_5G", "c0:25:e9")
            ]
        }
        let chosenBrand = ssidBrandPairs[Int(b0) % ssidBrandPairs.count]
        let suffixHex = String(format: "%02X%02X", bytes[6], bytes[7])
        self.wifiSsid = "\(chosenBrand.prefix)_\(suffixHex)"
        self.wifiPassphrase = String(format: "HomeNet%02X%02X%02X!", bytes[8], bytes[9], bytes[10])

        // Align BSSID LSB to 4-address IEEE 802.11 multi-BSSID block (..00 primary, ..01/..02 neighbor APs)
        let bssidLastByte = bytes[13] & 0xFC
        self.wifiApBssid = String(format: "%@:%02x:%02x:%02x", chosenBrand.oui, bytes[11], bytes[12], bssidLastByte)

        // Primary 80MHz lower non-DFS 5GHz channels (HT40+ always valid)
        let channels5G = [36, 44, 149, 157]
        self.wifiApChannel = channels5G[Int(b2) % channels5G.count]

        // Authentic home router LAN subnet (192.168.{1,0,10,31,50}.0/24)
        let lanThirdOctets = [1, 0, 10, 31, 50]
        let lanOctet = lanThirdOctets[Int(b3) % lanThirdOctets.count]
        let lanHost = 102 + Int(b4 % 96)
        self.wifiLanSubnetPrefix = "192.168.\(lanOctet)"
        self.wifiLanGateway = "192.168.\(lanOctet).1"
        self.wifiLanClientIp = "192.168.\(lanOctet).\(lanHost)"

        // Carrier-grade NAT (RFC 6598 100.64.0.0/10) for upstream radio uplink & rmnet_data0
        let uplinkOctet = 64 + Int(b5 % 50) * 2
        let cellOctet = uplinkOctet + 1
        switch backend {
        case .aospHeadlessHVF:
            self.uplinkSubnetCIDR = "100.64.\(uplinkOctet).0/24"
            self.uplinkGateway = "100.64.\(uplinkOctet).1"
            self.uplinkClientIp = "100.64.\(uplinkOctet).10"
            self.uplinkDns = "100.64.\(uplinkOctet).3"
        case .customQemuHVF:
            self.uplinkSubnetCIDR = "192.168.137.0/24"
            self.uplinkGateway = "192.168.137.1"
            self.uplinkClientIp = "192.168.137.15"
            self.uplinkDns = "192.168.137.3"
        }

        let cellHost = 18 + Int(b4 % 40)
        self.cellInterfaceName = Self.cellularInterfaceName(for: socVendor)
        self.cellGateway = "100.64.\(cellOctet).1"
        self.cellClientIp = "100.64.\(cellOctet).\(cellHost)"
        switch effectiveCountry {
        case "VN":
            self.cellDnsPrimary = "203.113.131.1"
            self.cellDnsSecondary = "203.113.131.2"
        case "KR":
            self.cellDnsPrimary = "168.126.63.1"
            self.cellDnsSecondary = "168.126.63.2"
        case "GB":
            self.cellDnsPrimary = "194.168.4.100"
            self.cellDnsSecondary = "194.168.8.100"
        default:
            self.cellDnsPrimary = "8.8.8.8"
            self.cellDnsSecondary = "8.8.4.4"
        }
    }

    public static func cellularInterfaceName(for socVendor: SoCVendor) -> String {
        socVendor == .qualcomm ? "rmnet_data0" : "rmnet0"
    }

    /// Argument string for Android Emulator `-network-user-mode-options`.
    /// Note: Emulator rejects `dns=` inside user-mode-options (DNS is passed via `-dns-server`).
    public var emulatorRadioUserModeOptions: String {
        "ipv6=off,net=\(uplinkSubnetCIDR),host=\(uplinkGateway),dhcpstart=\(uplinkClientIp)"
    }
}
