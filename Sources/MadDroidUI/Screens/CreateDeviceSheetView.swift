import MadDroidDomain
import MadDroidLocalization
import SwiftUI

public struct CreateDeviceSheetView: View {
    @State private var viewModel: CreateDeviceViewModel
    public let localization: LocalizationService
    public let onCancel: () -> Void
    public let onConfirm: (VirtualMachineCreateRequest) -> Void
    public let onError: (String) -> Void

    public init(
        viewModel: CreateDeviceViewModel,
        localization: LocalizationService,
        onCancel: @escaping () -> Void,
        onConfirm: @escaping (VirtualMachineCreateRequest) -> Void,
        onError: @escaping (String) -> Void
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.localization = localization
        self.onCancel = onCancel
        self.onConfirm = onConfirm
        self.onError = onError
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(localization.require(.createTitle))
                .font(.title2.bold())

            Form {
                TextField(localization.require(.createFieldName), text: $viewModel.name)

                Picker(localization.require(.createFieldManufacturer), selection: Binding(
                    get: { viewModel.selectedManufacturer },
                    set: { viewModel.manufacturerDidChange($0) }
                )) {
                    ForEach(availableManufacturers, id: \.self) { brand in
                        Text(brand.rawValue).tag(brand)
                    }
                }

                Picker(localization.require(.createFieldProfile), selection: Binding(
                    get: { viewModel.selectedProfileID },
                    set: { id in
                        if let found = viewModel.filteredProfiles.first(where: { $0.id == id }) {
                            viewModel.selectProfile(found)
                        }
                    }
                )) {
                    ForEach(viewModel.filteredProfiles) { profile in
                        Text("\(profile.marketingName) (\(profile.modelCode)) — \(profile.soc.marketingName)")
                            .tag(profile.id)
                    }
                }

                Picker(localization.require(.createFieldAPILevel), selection: $viewModel.selectedAPILevel) {
                    ForEach(AndroidAPILevel.allCases, id: \.self) { api in
                        Text("\(api.rawValue) (SDK \(api.sdkInt))").tag(api)
                    }
                }

                Picker(localization.require(.createFieldBackend), selection: $viewModel.selectedBackend) {
                    ForEach(HypervisorBackendKind.allCases, id: \.self) { backend in
                        Text(localization.require(backend.localizationKey)).tag(backend)
                    }
                }

                Picker(localization.require(.createFieldStealth), selection: $viewModel.selectedStealthLevel) {
                    ForEach(StealthLevel.allCases, id: \.self) { level in
                        Text(localization.require(level.localizationKey)).tag(level)
                    }
                }

                Picker(localization.require(.createFieldGraphics), selection: $viewModel.selectedGraphicsMode) {
                    ForEach(GraphicsMode.allCases, id: \.self) { mode in
                        Text(localization.require(mode.localizationKey)).tag(mode)
                    }
                }

                TextField(localization.require(.createFieldKeybox), text: $viewModel.keyboxXMLPath)

                Stepper("\(localization.require(.createFieldCPU)): \(viewModel.cpuCoreCount)", value: $viewModel.cpuCoreCount, in: 2...12)
                Stepper("\(localization.require(.createFieldRAM)): \(viewModel.ramMegabytes)", value: $viewModel.ramMegabytes, in: 2048...16384, step: 1024)
                Stepper("\(localization.require(.createFieldFPS)): \(viewModel.maxFPS)", value: $viewModel.maxFPS, in: 60...120, step: 30)
            }

            HStack {
                Spacer()
                Button(localization.require(.createActionCancel), action: onCancel)
                    .buttonStyle(.bordered)
                Button(localization.require(.createActionConfirm)) {
                    do {
                        let request = try viewModel.buildRequest()
                        onConfirm(request)
                    } catch {
                        onError(String(describing: error))
                    }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(minWidth: 540)
    }

    private var availableManufacturers: [DeviceManufacturer] {
        var unique: [DeviceManufacturer] = []
        for profile in viewModel.allProfiles where !unique.contains(profile.manufacturer) {
            unique.append(profile.manufacturer)
        }
        return unique
    }
}
