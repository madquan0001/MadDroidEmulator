public enum AuditCategory: String, Codable, Sendable, CaseIterable, Hashable {
    case buildProperties = "build_properties"
    case cpuAndSoC = "cpu_soc"
    case gpuGraphics = "gpu_graphics"
    case telephonyAndIdentity = "telephony_identity"
    case sensorsAndBattery = "sensors_battery"
    case antiEmulatorStealth = "anti_emulator_stealth"
}
