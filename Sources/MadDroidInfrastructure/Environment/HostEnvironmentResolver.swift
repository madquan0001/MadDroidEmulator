import Foundation
import MadDroidDomain

public struct HostEnvironmentResolver: Sendable {
    public init() {}

    public func resolve(
        androidSDKRootOverride: URL? = nil,
        storageRootOverride: URL? = nil,
        guestNativeDirectoryOverride: URL? = nil
    ) throws -> HostEnvironment {
        let fm = FileManager.default
        let homeDirectory = fm.homeDirectoryForCurrentUser

        let sdkRoot: URL
        if let explicit = androidSDKRootOverride {
            sdkRoot = explicit
        } else if let envPath = ProcessInfo.processInfo.environment["ANDROID_HOME"], !envPath.isEmpty {
            sdkRoot = URL(fileURLWithPath: envPath, isDirectory: true)
        } else {
            sdkRoot = homeDirectory
                .appendingPathComponent("Library/Android/sdk", isDirectory: true)
        }

        try requireDirectory(sdkRoot, name: "Android SDK")

        let emulatorURL = sdkRoot.appendingPathComponent("emulator/emulator")
        try requireExecutable(emulatorURL, name: "emulator")

        let adbURL = sdkRoot.appendingPathComponent("platform-tools/adb")
        try requireExecutable(adbURL, name: "adb")

        let qemuImgURL = sdkRoot.appendingPathComponent("emulator/qemu-img")
        try requireExecutable(qemuImgURL, name: "qemu-img")

        let qemuSystemURL = try resolveRequiredTool(
            name: "qemu-system-aarch64",
            candidates: ["/opt/homebrew/bin/qemu-system-aarch64", "/usr/local/bin/qemu-system-aarch64"]
        )
        let dtcURL = try resolveRequiredTool(
            name: "dtc",
            candidates: ["/opt/homebrew/bin/dtc", "/usr/local/bin/dtc"]
        )
        let lz4URL = try resolveRequiredTool(
            name: "lz4",
            candidates: ["/opt/homebrew/bin/lz4", "/usr/local/bin/lz4"]
        )
        let gzipURL = try resolveRequiredTool(
            name: "gzip",
            candidates: ["/usr/bin/gzip", "/opt/homebrew/bin/gzip"]
        )
        let xzURL = try resolveRequiredTool(
            name: "xz",
            candidates: ["/opt/homebrew/bin/xz", "/usr/local/bin/xz", "/usr/bin/xz"]
        )
        let cpioURL = try resolveRequiredTool(
            name: "cpio",
            candidates: ["/usr/bin/cpio", "/opt/homebrew/bin/cpio"]
        )

        let ndkContainer = sdkRoot.appendingPathComponent("ndk", isDirectory: true)
        try requireDirectory(ndkContainer, name: "Android NDK container")

        let ndkVersions: [URL]
        do {
            ndkVersions = try fm.contentsOfDirectory(
                at: ndkContainer,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
            ).filter { url in
                (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true
            }.sorted { $0.lastPathComponent > $1.lastPathComponent }
        } catch {
            throw MadDroidError.ioFailure(
                path: ndkContainer.path,
                operation: "list_ndk_versions",
                reason: error.localizedDescription
            )
        }

        guard let ndkRoot = ndkVersions.first else {
            throw MadDroidError.missingRequiredDirectory(
                directoryName: "Android NDK version",
                expectedPath: ndkContainer.path
            )
        }

        let guestNativeDir: URL
        if let explicitNative = guestNativeDirectoryOverride {
            guestNativeDir = explicitNative
        } else if let envNative = ProcessInfo.processInfo.environment["MADDROID_GUEST_NATIVE_DIR"],
                  !envNative.isEmpty {
            guestNativeDir = URL(fileURLWithPath: envNative, isDirectory: true)
        } else if let bundleResource = Bundle.main.resourceURL?
            .appendingPathComponent("GuestNative/arm64-v8a", isDirectory: true),
                  fm.fileExists(atPath: bundleResource.path) {
            guestNativeDir = bundleResource
        } else {
            guestNativeDir = URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
                .appendingPathComponent("GuestNative/build/arm64-v8a", isDirectory: true)
        }

        let storageRoot: URL
        if let explicitStorage = storageRootOverride {
            storageRoot = explicitStorage
        } else {
            storageRoot = homeDirectory
                .appendingPathComponent("Library/Application Support/MadDroidEmu", isDirectory: true)
        }

        let debugfsURL = resolveOptionalTool(candidates: [
            "/opt/homebrew/opt/e2fsprogs/sbin/debugfs",
            "/usr/local/opt/e2fsprogs/sbin/debugfs"
        ])
        let e2fsckURL = resolveOptionalTool(candidates: [
            "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck",
            "/usr/local/opt/e2fsprogs/sbin/e2fsck",
            sdkRoot.appendingPathComponent("emulator/bin64/e2fsck").path
        ])
        let resize2fsURL = resolveOptionalTool(candidates: [
            "/opt/homebrew/opt/e2fsprogs/sbin/resize2fs",
            "/usr/local/opt/e2fsprogs/sbin/resize2fs",
            sdkRoot.appendingPathComponent("emulator/bin64/resize2fs").path
        ])
        let mke2fsURL = resolveOptionalTool(candidates: [
            "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs",
            "/usr/local/opt/e2fsprogs/sbin/mke2fs",
            sdkRoot.appendingPathComponent("emulator/bin64/mke2fs").path
        ])
        let ffmpegURL = resolveOptionalTool(candidates: [
            "/opt/homebrew/bin/ffmpeg",
            "/usr/local/bin/ffmpeg"
        ])

        return HostEnvironment(
            androidSDKRoot: sdkRoot,
            emulatorExecutable: emulatorURL,
            adbExecutable: adbURL,
            qemuImgExecutable: qemuImgURL,
            qemuSystemAarch64Executable: qemuSystemURL,
            dtcExecutable: dtcURL,
            lz4Executable: lz4URL,
            gzipExecutable: gzipURL,
            xzExecutable: xzURL,
            cpioExecutable: cpioURL,
            ndkRoot: ndkRoot,
            guestNativeBinariesDirectory: guestNativeDir,
            storageRoot: storageRoot,
            debugfsExecutable: debugfsURL,
            e2fsckExecutable: e2fsckURL,
            resize2fsExecutable: resize2fsURL,
            mke2fsExecutable: mke2fsURL,
            ffmpegExecutable: ffmpegURL
        )
    }

    private func resolveOptionalTool(candidates: [String]) -> URL? {
        for candidate in candidates {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return URL(fileURLWithPath: candidate)
            }
        }
        return nil
    }

    private func resolveRequiredTool(name: String, candidates: [String]) throws -> URL {
        for candidate in candidates {
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return URL(fileURLWithPath: candidate)
            }
        }
        throw MadDroidError.missingRequiredBinary(
            binaryName: name,
            searchedPath: candidates.joined(separator: ", ")
        )
    }

    private func requireDirectory(_ url: URL, name: String) throws {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
              isDirectory.boolValue else {
            throw MadDroidError.missingRequiredDirectory(directoryName: name, expectedPath: url.path)
        }
    }

    private func requireExecutable(_ url: URL, name: String) throws {
        guard FileManager.default.isExecutableFile(atPath: url.path) else {
            throw MadDroidError.missingRequiredBinary(binaryName: name, searchedPath: url.path)
        }
    }
}
