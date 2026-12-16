import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct DeviceCardView: View {
    public let instance: VirtualMachineInstance
    public let profile: DeviceProfile
    public let localization: LocalizationService
    public let onStart: () -> Void
    public let onStop: () -> Void
    public let onOpenWindow: () -> Void
    public let onClone: () -> Void
    public let onBuildKernel: () -> Void
    public let onAudit: () -> Void
    public let onDelete: () -> Void

    public init(
        instance: VirtualMachineInstance,
        profile: DeviceProfile,
        localization: LocalizationService,
        onStart: @escaping () -> Void,
        onStop: @escaping () -> Void,
        onOpenWindow: @escaping () -> Void,
        onClone: @escaping () -> Void,
        onBuildKernel: @escaping () -> Void,
        onAudit: @escaping () -> Void,
        onDelete: @escaping () -> Void
    ) {
        self.instance = instance
        self.profile = profile
        self.localization = localization
        self.onStart = onStart
        self.onStop = onStop
        self.onOpenWindow = onOpenWindow
        self.onClone = onClone
        self.onBuildKernel = onBuildKernel
        self.onAudit = onAudit
        self.onDelete = onDelete
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(instance.config.name)
                        .font(.headline)
                    Text("\(profile.manufacturer.rawValue) \(profile.marketingName) (\(profile.modelCode))")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text(localization.require(instance.state.localizationKey))
                    .font(.caption.bold())
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(statusColor.opacity(0.18), in: Capsule())
                    .foregroundStyle(statusColor)
            }

            Text(localized(.deviceStatusIdentity, arguments: [
                "imei": instance.identity.imei,
                "serial": instance.identity.serialNumber,
                "mac": instance.identity.wifiMACAddress
            ]))
            .font(.caption.monospaced())
            .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Text(localized(.deviceStatusResolution, arguments: [
                    "width": String(instance.config.displayWidth),
                    "height": String(instance.config.displayHeight),
                    "dpi": String(instance.config.displayDPI),
                    "fps": String(instance.config.maxFPS)
                ]))
                Text(localized(.deviceStatusGPU, arguments: [
                    "renderer": profile.gpu.glRenderer,
                    "vendor": profile.gpu.glVendor
                ]))
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                if instance.state == .running || instance.state == .booting {
                    Button(localized(.managerActionOpenWindow), action: onOpenWindow)
                        .buttonStyle(.borderedProminent)
                    Button(localized(.managerActionAudit), action: onAudit)
                        .buttonStyle(.bordered)
                    Button(localized(.managerActionStop), action: onStop)
                        .buttonStyle(.bordered)
                } else {
                    Button(localized(.managerActionStart), action: onStart)
                        .buttonStyle(.borderedProminent)
                    Button(localized(.managerActionBuildKernel), action: onBuildKernel)
                        .buttonStyle(.bordered)
                    Button(localized(.managerActionClone), action: onClone)
                        .buttonStyle(.bordered)
                }
                Spacer()
                Button(localized(.managerActionDelete), role: .destructive, action: onDelete)
                    .buttonStyle(.bordered)
            }
        }
        .padding(14)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    private var statusColor: Color {
        switch instance.state {
        case .running: return .green
        case .booting, .stopping: return .orange
        case .paused: return .yellow
        case .error: return .red
        case .stopped: return .secondary
        }
    }

    private func localized(_ key: LocalizationKey, arguments: [String: String] = [:]) -> String {
        do {
            return arguments.isEmpty
                ? try localization.text(for: key)
                : try localization.text(for: key, arguments: arguments)
        } catch {
            preconditionFailure("Localization invariant violated for key '\(key.rawValue)': \(error)")
        }
    }
}
