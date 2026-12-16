import Foundation

public struct DeviceIdentity: Codable, Sendable, Equatable, Hashable {
    public let profileID: String
    public let imei: String
    public let serialNumber: String
    public let wifiMACAddress: String
    public let bluetoothMACAddress: String
    public let imsi: String
    public let iccid: String
    public let androidID: String
    public let gsfID: String
    public let advertisingID: UUID
    public let drmDeviceUniqueIDHex: String
    public let phoneNumber: String
    public let operatorName: String
    public let countryISO: String
    public let mcc: String
    public let mnc: String
    public let timezone: String
    public let locale: String

    public init(
        profileID: String,
        imei: String,
        serialNumber: String,
        wifiMACAddress: String,
        bluetoothMACAddress: String,
        imsi: String,
        iccid: String,
        androidID: String,
        gsfID: String,
        advertisingID: UUID,
        drmDeviceUniqueIDHex: String,
        phoneNumber: String,
        operatorName: String,
        countryISO: String,
        mcc: String,
        mnc: String,
        timezone: String,
        locale: String
    ) {
        self.profileID = profileID
        self.imei = imei
        self.serialNumber = serialNumber
        self.wifiMACAddress = wifiMACAddress
        self.bluetoothMACAddress = bluetoothMACAddress
        self.imsi = imsi
        self.iccid = iccid
        self.androidID = androidID
        self.gsfID = gsfID
        self.advertisingID = advertisingID
        self.drmDeviceUniqueIDHex = drmDeviceUniqueIDHex
        self.phoneNumber = phoneNumber
        self.operatorName = operatorName
        self.countryISO = countryISO
        self.mcc = mcc
        self.mnc = mnc
        self.timezone = timezone
        self.locale = locale
    }
}
