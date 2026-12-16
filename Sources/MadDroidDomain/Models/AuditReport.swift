import Foundation

public struct AuditCheckResult: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let category: AuditCategory
    public let title: String
    public let expected: String
    public let observed: String
    public let severity: AuditSeverity

    public init(
        id: String,
        category: AuditCategory,
        title: String,
        expected: String,
        observed: String,
        severity: AuditSeverity
    ) {
        self.id = id
        self.category = category
        self.title = title
        self.expected = expected
        self.observed = observed
        self.severity = severity
    }
}

public struct AuditReport: Codable, Sendable, Equatable, Hashable {
    public let vmID: UUID
    public let profileID: String
    public let generatedAt: Date
    public let checks: [AuditCheckResult]

    public var passCount: Int {
        checks.filter { $0.severity == .pass }.count
    }

    public var warningCount: Int {
        checks.filter { $0.severity == .warning }.count
    }

    public var criticalFailCount: Int {
        checks.filter { $0.severity == .criticalFail }.count
    }

    public var fidelityScorePercent: Double {
        guard !checks.isEmpty else { return 0.0 }
        let weighted = checks.reduce(0.0) { partial, item in
            switch item.severity {
            case .pass:
                return partial + 1.0
            case .warning:
                return partial + 0.5
            case .criticalFail:
                return partial
            }
        }
        return (weighted / Double(checks.count)) * 100.0
    }

    public init(
        vmID: UUID,
        profileID: String,
        generatedAt: Date,
        checks: [AuditCheckResult]
    ) {
        self.vmID = vmID
        self.profileID = profileID
        self.generatedAt = generatedAt
        self.checks = checks
    }
}
