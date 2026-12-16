public enum AuditSeverity: String, Codable, Sendable, CaseIterable, Hashable {
    case pass
    case warning
    case criticalFail = "critical_fail"
}
