import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct DevicePlayerWindowView: View {
    @State private var viewModel: DeviceWindowViewModel
    public let localization: LocalizationService
    public let onClose: () -> Void

    public init(
        viewModel: DeviceWindowViewModel,
        localization: LocalizationService,
        onClose: @escaping () -> Void
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.localization = localization
        self.onClose = onClose
    }

    public var body: some View {
        HStack(spacing: 0) {
            MetalDeviceView(
                renderer: viewModel.renderer,
                onPointerEvent: { phase, x, y in
                    viewModel.handlePointerEvent(phase: phase, normalizedX: x, normalizedY: y)
                },
                onScrollDelta: { x, y, dx, dy in
                    viewModel.handleScroll(normalizedX: x, normalizedY: y, deltaX: dx, deltaY: dy)
                },
                onKeyPress: { keyCode, chars in
                    viewModel.handleMacKeyPress(macKeyCode: keyCode, characters: chars)
                }
            )
            .frame(minWidth: 420, minHeight: 740)

            Divider()

            VStack(spacing: 12) {
                Button(localization.require(.deviceToolbarBack)) {
                    Task { await viewModel.sendAndroidKey(4) }
                }
                Button(localization.require(.deviceToolbarHome)) {
                    Task { await viewModel.sendAndroidKey(3) }
                }
                Button(localization.require(.deviceToolbarRecents)) {
                    Task { await viewModel.sendAndroidKey(187) }
                }
                Divider()
                Button(localization.require(.deviceToolbarRotate)) {
                    viewModel.toggleOrientation()
                }
                Button(localization.require(.deviceToolbarAudit)) {
                    Task { await viewModel.runAudit() }
                }
                if let errorText = viewModel.lastError {
                    Text(errorText)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.red)
                        .lineLimit(4)
                }
                Spacer()
                Button(localization.require(.auditActionClose), action: onClose)
            }
            .buttonStyle(.bordered)
            .padding(12)
            .frame(width: 148)
        }
        .task {
            await viewModel.startStream()
        }
        .onDisappear {
            Task { await viewModel.stopStream() }
        }
        .sheet(item: Binding(
            get: { viewModel.auditReport.map(IdentifiedAuditReport.init) },
            set: { if $0 == nil { viewModel.auditReport = nil } }
        )) { wrapped in
            AuditReportSheetView(report: wrapped.report, localization: localization) {
                viewModel.auditReport = nil
            }
        }
    }
}

private struct IdentifiedAuditReport: Identifiable {
    let id = UUID()
    let report: AuditReport
}
