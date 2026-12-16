public enum SensorKind: String, Codable, Sendable, CaseIterable, Hashable {
    case accelerometer
    case gyroscope
    case magnetometer = "magnetic-field"
    case light
    case proximity
    case pressure
    case humidity
    case temperature
}
