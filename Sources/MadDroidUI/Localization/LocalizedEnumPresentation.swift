import MadDroidDomain
import MadDroidLocalization

public extension VirtualMachineState {
    var localizationKey: LocalizationKey {
        switch self {
        case .stopped: return .stateStopped
        case .booting: return .stateBooting
        case .running: return .stateRunning
        case .paused: return .statePaused
        case .stopping: return .stateStopping
        case .error: return .stateError
        }
    }
}

public extension StealthLevel {
    var localizationKey: LocalizationKey {
        switch self {
        case .standard: return .stealthStandard
        case .deepHardware: return .stealthDeepHardware
        case .paranoidKernel: return .stealthParanoidKernel
        }
    }
}

public extension GraphicsMode {
    var localizationKey: LocalizationKey {
        switch self {
        case .hostMetal: return .graphicsHostMetal
        case .angleMetal: return .graphicsAngleMetal
        case .vulkanHost: return .graphicsVulkanHost
        }
    }
}

public extension HypervisorBackendKind {
    var localizationKey: LocalizationKey {
        switch self {
        case .aospHeadlessHVF: return .backendAOSP
        case .customQemuHVF: return .backendCustomQemu
        }
    }
}

public extension AuditCategory {
    var localizationKey: LocalizationKey {
        switch self {
        case .buildProperties: return .auditCategoryBuildProps
        case .cpuAndSoC: return .auditCategoryCPU
        case .gpuGraphics: return .auditCategoryGPU
        case .telephonyAndIdentity: return .auditCategoryTelephony
        case .sensorsAndBattery: return .auditCategorySensors
        case .antiEmulatorStealth: return .auditCategoryStealth
        }
    }
}

public extension AuditSeverity {
    var localizationKey: LocalizationKey {
        switch self {
        case .pass: return .auditSeverityPass
        case .warning: return .auditSeverityWarning
        case .criticalFail: return .auditSeverityCritical
        }
    }
}
