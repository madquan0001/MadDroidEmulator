import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct AuditReportSheetView: View {
    public let report: AuditReport
    public let localization: LocalizationService
    public let onClose: () -> Void

    public init(
        report: AuditReport,
        localization: LocalizationService,
        onClose: @escaping () -> Void
    ) {
        self.report = report
        self.localization = localization
        self.onClose = onClose
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(localization.require(.auditTitle))
                        .font(.title2.bold())
                    Text(localization.require(.auditScoreFormat, arguments: [
                        "score": String(format: "%.1f", report.fidelityScorePercent)
                    ]))
                    .font(.headline)
                    .foregroundStyle(report.criticalFailCount == 0 ? .green : .orange)
                }
                Spacer()
                Button(localization.require(.auditActionClose), action: onClose)
                    .buttonStyle(.borderedProminent)
            }

            Text(localization.require(.auditSummaryFormat, arguments: [
                "pass": String(report.passCount),
                "warning": String(report.warningCount),
                "critical": String(report.criticalFailCount)
            ]))
            .font(.subheadline)
            .foregroundStyle(.secondary)

            List(report.checks) { check in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(localization.require(check.category.localizationKey))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(localization.require(check.severity.localizationKey))
                            .font(.caption.bold())
                            .foregroundStyle(color(for: check.severity))
                    }
                    Text(check.title)
                        .font(.subheadline.bold())
                    Text("Expected: \(check.expected)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text("Observed: \(check.observed)")
                        .font(.caption.monospaced())
                }
                .padding(.vertical, 4)
            }
        }
        .padding(20)
        .frame(minWidth: 680, minHeight: 500)
    }

    private func color(for severity: AuditSeverity) -> Color {
        switch severity {
        case .pass: return .green
        case .warning: return .orange
        case .criticalFail: return .red
        }
    }
}
