public enum BatteryChargingState: String, Codable, Sendable, CaseIterable, Hashable {
    case discharging
    case charging
    case full
    case notCharging = "not-charging"
}
