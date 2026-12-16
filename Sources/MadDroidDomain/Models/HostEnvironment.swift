import Foundation

public struct HostEnvironment: Sendable, Equatable, Hashable {
    public let androidSDKRoot: URL
    public let emulatorExecutable: URL
    public let adbExecutable: URL
    public let qemuImgExecutable: URL
    public let qemuSystemAarch64Executable: URL
    public let dtcExecutable: URL
    public let lz4Executable: URL
    public let gzipExecutable: URL
    public let xzExecutable: URL
    public let cpioExecutable: URL
    public let ndkRoot: URL
    public let guestNativeBinariesDirectory: URL
    public let storageRoot: URL
    public let debugfsExecutable: URL?
    public let e2fsckExecutable: URL?
    public let resize2fsExecutable: URL?
    public let mke2fsExecutable: URL?
    public let ffmpegExecutable: URL?

    public init(
        androidSDKRoot: URL,
        emulatorExecutable: URL,
        adbExecutable: URL,
        qemuImgExecutable: URL,
        qemuSystemAarch64Executable: URL,
        dtcExecutable: URL,
        lz4Executable: URL,
        gzipExecutable: URL,
        xzExecutable: URL,
        cpioExecutable: URL,
        ndkRoot: URL,
        guestNativeBinariesDirectory: URL,
        storageRoot: URL,
        debugfsExecutable: URL? = nil,
        e2fsckExecutable: URL? = nil,
        resize2fsExecutable: URL? = nil,
        mke2fsExecutable: URL? = nil,
        ffmpegExecutable: URL? = nil
    ) {
        self.androidSDKRoot = androidSDKRoot
        self.emulatorExecutable = emulatorExecutable
        self.adbExecutable = adbExecutable
        self.qemuImgExecutable = qemuImgExecutable
        self.qemuSystemAarch64Executable = qemuSystemAarch64Executable
        self.dtcExecutable = dtcExecutable
        self.lz4Executable = lz4Executable
        self.gzipExecutable = gzipExecutable
        self.xzExecutable = xzExecutable
        self.cpioExecutable = cpioExecutable
        self.ndkRoot = ndkRoot
        self.guestNativeBinariesDirectory = guestNativeBinariesDirectory
        self.storageRoot = storageRoot
        self.debugfsExecutable = debugfsExecutable
        self.e2fsckExecutable = e2fsckExecutable
        self.resize2fsExecutable = resize2fsExecutable
        self.mke2fsExecutable = mke2fsExecutable
        self.ffmpegExecutable = ffmpegExecutable
    }

    public func systemImageDirectory(for apiLevel: AndroidAPILevel) -> URL {
        androidSDKRoot.appendingPathComponent(apiLevel.systemImageRelativePath, isDirectory: true)
    }
}
