public protocol DeviceProfileRepository: Sendable {
    func loadAllProfiles() throws -> [DeviceProfile]
    func loadProfile(byID profileID: String) throws -> DeviceProfile
    func profiles(for manufacturer: DeviceManufacturer) throws -> [DeviceProfile]
}
