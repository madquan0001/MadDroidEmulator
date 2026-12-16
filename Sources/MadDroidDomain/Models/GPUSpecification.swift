public struct GPUSpecification: Codable, Sendable, Equatable, Hashable {
    public let vendor: GPUVendor
    public let glVendor: String
    public let glRenderer: String
    public let glVersion: String
    public let glShadingLanguageVersion: String
    public let vulkanVendorID: UInt32
    public let vulkanDeviceID: UInt32
    public let vulkanDriverVersion: UInt32
    public let vulkanAPIVersion: UInt32
    public let vulkanDeviceName: String
    public let eglVendor: String

    public init(
        vendor: GPUVendor,
        glVendor: String,
        glRenderer: String,
        glVersion: String,
        glShadingLanguageVersion: String,
        vulkanVendorID: UInt32,
        vulkanDeviceID: UInt32,
        vulkanDriverVersion: UInt32,
        vulkanAPIVersion: UInt32,
        vulkanDeviceName: String,
        eglVendor: String
    ) {
        self.vendor = vendor
        self.glVendor = glVendor
        self.glRenderer = glRenderer
        self.glVersion = glVersion
        self.glShadingLanguageVersion = glShadingLanguageVersion
        self.vulkanVendorID = vulkanVendorID
        self.vulkanDeviceID = vulkanDeviceID
        self.vulkanDriverVersion = vulkanDriverVersion
        self.vulkanAPIVersion = vulkanAPIVersion
        self.vulkanDeviceName = vulkanDeviceName
        self.eglVendor = eglVendor
    }
}
