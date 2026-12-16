import MadDroidDomain

public struct EarlyInitScriptGenerator: Sendable {
    public init() {}

    public func generateInitRC(
        profile: DeviceProfile,
        stealthLevel: StealthLevel,
        backend: HypervisorBackendKind = .aospHeadlessHVF
    ) -> String {
        let customQemuADBBlock: String
        if backend == .customQemuHVF {
            customQemuADBBlock = """

        on post-fs-data
            setprop service.adb.tcp.port 5555

        on boot
            start adbd
        """
        } else {
            customQemuADBBlock = ""
        }
        return """
        # MadDroidEmu 3-Phase Hardware Fidelity Init Script (Profile: \(profile.id))
        # Phase 1 (post-fs): installs GLES/EGL/Vulkan HAL proxies, patched Sensor HAL, System Features XML,
        #                    strips emulator RRO overlays, and binds procfs BEFORE SurfaceFlinger/HALs/Zygote start.
        # Phase 2 (post-fs-data): applies 8-partition build/identity properties before Zygote reads android.os.Build.
        # Phase 3 (boot_completed): applies HAL-critical properties and scrubs residual qemu/ranchu metadata.

        on post-fs
            chmod 0755 ${MAGISKTMP}/maddroid-stealthd
            chmod 0755 ${MAGISKTMP}/maddroid-audit
            chmod 0755 ${MAGISKTMP}/maddroid-wifi-radios
            chmod 0755 ${MAGISKTMP}/magiskpolicy
            chmod 0644 ${MAGISKTMP}/libmaddroid_ril_proxy.so
            chmod 0644 ${MAGISKTMP}/libmaddroid_sensors_proxy.so
            chmod 0644 ${MAGISKTMP}/libGLESv2_maddroid_proxy.so
            chmod 0644 ${MAGISKTMP}/libEGL_maddroid_proxy.so
            chmod 0644 ${MAGISKTMP}/libvulkan_maddroid_hal.so
            chmod 0644 ${MAGISKTMP}/libVkLayer_maddroid_spoof.so
            chmod 0644 ${MAGISKTMP}/libEGL_maddroid_shim.so
            exec u:r:magisk:s0 root root -- ${MAGISKTMP}/maddroid-stealthd --dir ${MAGISKTMP} --prefix maddroid_ --level \(stealthLevel.rawValue) --phase fs

        on post-fs-data
            exec u:r:magisk:s0 root root -- ${MAGISKTMP}/maddroid-stealthd --dir ${MAGISKTMP} --prefix maddroid_ --level \(stealthLevel.rawValue) --phase early
        \(customQemuADBBlock)
        on property:init.svc.ranchu-net=stopped
            exec u:r:magisk:s0 root root -- ${MAGISKTMP}/maddroid-stealthd --dir ${MAGISKTMP} --prefix maddroid_ --level \(stealthLevel.rawValue) --phase net

        on property:sys.boot_completed=1
            exec u:r:magisk:s0 root root -- ${MAGISKTMP}/maddroid-stealthd --dir ${MAGISKTMP} --prefix maddroid_ --level \(stealthLevel.rawValue) --phase late
        """
    }
}
