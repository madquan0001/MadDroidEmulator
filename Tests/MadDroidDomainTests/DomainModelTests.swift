import Foundation
import MadDroidDomain
import Testing

@Suite("MadDroidDomain")
struct DomainModelTests {
    @Test("AuditReport computes exact weighted fidelity score")
    func auditReportScoring() {
        let report = AuditReport(
            vmID: UUID(),
            profileID: "samsung_galaxy_s24_ultra",
            generatedAt: Date(),
            checks: [
                AuditCheckResult(id: "1", category: .buildProperties, title: "brand", expected: "samsung", observed: "samsung", severity: .pass),
                AuditCheckResult(id: "2", category: .cpuAndSoC, title: "cpu", expected: "Pineapple", observed: "Pineapple", severity: .pass),
                AuditCheckResult(id: "3", category: .cpuAndSoC, title: "kernel", expected: "6.1", observed: "5.15", severity: .warning),
                AuditCheckResult(id: "4", category: .antiEmulatorStealth, title: "pipe", expected: "hidden", observed: "visible", severity: .criticalFail)
            ]
        )

        #expect(report.passCount == 2)
        #expect(report.warningCount == 1)
        #expect(report.criticalFailCount == 1)
        #expect(report.fidelityScorePercent == 62.5)
    }

    @Test("GPUVendor exposes exact IEEE/Khronos Vulkan vendor IDs")
    func gpuVendorIDs() {
        #expect(GPUVendor.qualcommAdreno.expectedVulkanVendorID == 0x5143)
        #expect(GPUVendor.armMali.expectedVulkanVendorID == 0x13B5)
        #expect(GPUVendor.samsungXclipse.expectedVulkanVendorID == 0x144D)
    }
}
