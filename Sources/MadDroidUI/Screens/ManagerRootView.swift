import AppKit
import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct ManagerRootView: View {
    @State private var viewModel: ManagerViewModel
    @State private var activeCreateViewModel: CreateDeviceViewModel?
    @State private var windowHost = DevicePlayerWindowHost()

    public init(viewModel: ManagerViewModel) {
        self._viewModel = State(initialValue: viewModel)
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            if let errorMessage = viewModel.errorMessage {
                HStack {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(errorMessage)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                }
                .padding(10)
                .background(.red.opacity(0.12))
            }

            if let statusMessage = viewModel.statusMessage {
                HStack {
                    Image(systemName: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Text(statusMessage)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                }
                .padding(10)
                .background(.green.opacity(0.12))
            }

            if viewModel.instances.isEmpty {
                emptyStateView
            } else {
                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(viewModel.instances) { instance in
                            if let profile = viewModel.profiles.first(where: { $0.id == instance.config.profileID }) {
                                DeviceCardView(
                                    instance: instance,
                                    profile: profile,
                                    localization: viewModel.localization,
                                    onStart: { Task { await viewModel.start(instance: instance) } },
                                    onStop: { Task { await viewModel.stop(instance: instance) } },
                                    onOpenWindow: { openDeviceWindow(for: instance) },
                                    onClone: { Task { await viewModel.clone(instance: instance) } },
                                    onBuildKernel: { Task { await viewModel.buildKernelArtifacts(for: instance) } },
                                    onAudit: { Task { await viewModel.runAudit(for: instance) } },
                                    onDelete: { Task { await viewModel.delete(instance: instance) } }
                                )
                            }
                        }
                    }
                    .padding(16)
                }
            }
        }
        .frame(minWidth: 860, minHeight: 580)
        .task {
            await viewModel.reload()
        }
        .sheet(isPresented: Binding(
            get: { activeCreateViewModel != nil },
            set: { if !$0 { activeCreateViewModel = nil } }
        )) {
            if let createVM = activeCreateViewModel {
                CreateDeviceSheetView(
                    viewModel: createVM,
                    localization: viewModel.localization,
                    onCancel: { activeCreateViewModel = nil },
                    onConfirm: { request in
                        activeCreateViewModel = nil
                        Task { await viewModel.createDevice(request: request) }
                    },
                    onError: { viewModel.errorMessage = $0 }
                )
            }
        }
        .sheet(item: Binding(
            get: { viewModel.activeAuditReport.map(IdentifiedManagerAudit.init) },
            set: { if $0 == nil { viewModel.activeAuditReport = nil } }
        )) { wrapped in
            AuditReportSheetView(report: wrapped.report, localization: viewModel.localization) {
                viewModel.activeAuditReport = nil
            }
        }
    }

    private func openCreateSheet() {
        do {
            activeCreateViewModel = try CreateDeviceViewModel(profiles: viewModel.profiles)
            viewModel.errorMessage = nil
        } catch {
            viewModel.errorMessage = String(describing: error)
        }
    }

    private func openDeviceWindow(for instance: VirtualMachineInstance) {
        do {
            let profile = try viewModel.profile(for: instance.config.profileID)
            let deviceVM = try DeviceWindowViewModel(
                instance: instance,
                profile: profile,
                guestBridge: viewModel.guestBridge,
                auditor: viewModel.auditor
            )
            windowHost.openWindow(
                for: instance,
                profile: profile,
                viewModel: deviceVM,
                localization: viewModel.localization
            )
            viewModel.errorMessage = nil
        } catch {
            viewModel.errorMessage = String(describing: error)
        }
    }

    private var headerBar: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(viewModel.localization.require(.appTitle))
                    .font(.title2.bold())
                Text(viewModel.localization.require(.appSubtitle))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            LanguagePickerView(localization: viewModel.localization) { message in
                viewModel.errorMessage = message
            }
            Button(viewModel.localization.require(.managerActionRefresh)) {
                Task { await viewModel.reload() }
            }
            .buttonStyle(.bordered)
            Button(viewModel.localization.require(.managerActionCreate)) {
                openCreateSheet()
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(16)
    }

    private var emptyStateView: some View {
        VStack(spacing: 12) {
            Spacer()
            Text(viewModel.localization.require(.managerEmptyTitle))
                .font(.title3.bold())
            Text(viewModel.localization.require(.managerEmptyDescription))
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
            Button(viewModel.localization.require(.managerActionCreate)) {
                openCreateSheet()
            }
            .buttonStyle(.borderedProminent)
            Spacer()
        }
        .padding(32)
    }
}

private struct IdentifiedManagerAudit: Identifiable {
    let id = UUID()
    let report: AuditReport
}
