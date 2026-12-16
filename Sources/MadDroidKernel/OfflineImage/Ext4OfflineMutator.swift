import Foundation
import MadDroidDomain

public struct Ext4DirectoryEntry: Sendable, Equatable {
    public let name: String
    public let modeOctal: String
    public let uid: Int
    public let gid: Int

    public var isDirectory: Bool { modeOctal.hasPrefix("04") || modeOctal.hasPrefix("4") }
    public var isRegularFile: Bool { modeOctal.hasPrefix("10") }
    public var isSymlink: Bool { modeOctal.hasPrefix("12") }
}

public enum Ext4BatchOperation: Sendable {
    case mkdir(path: String, uid: Int, gid: Int, modeOctal: String, selinuxContext: String)
    case writeFile(hostURL: URL, ext4Path: String, uid: Int, gid: Int, modeOctal: String, selinuxContext: String)
    case symlink(target: String, ext4Path: String, selinuxContext: String)
    case setPermissions(path: String, uid: Int, gid: Int, modeOctal: String, isDirectory: Bool)
    case removeFile(path: String)
    case removeDirectory(path: String)
}

/// Offline ext4 image mutator backed by Homebrew `e2fsprogs` (`e2fsck`, `resize2fs`, `debugfs`).
/// Sets exact UID/GID/mode, AOSP canonical timestamps (`2009-01-01 00:00:00 UTC`), and `security.selinux` xattrs.
public struct Ext4OfflineMutator: Sendable {
    private static let aospCanonicalTimestamp = "20090101000000"

    private let debugfsExecutable: URL
    private let e2fsckExecutable: URL
    private let resize2fsExecutable: URL
    private let executor: ProcessExecuting

    public init(
        debugfsExecutable: URL,
        e2fsckExecutable: URL,
        resize2fsExecutable: URL,
        executor: ProcessExecuting
    ) {
        self.debugfsExecutable = debugfsExecutable
        self.e2fsckExecutable = e2fsckExecutable
        self.resize2fsExecutable = resize2fsExecutable
        self.executor = executor
    }

    /// Grows image first so deduplicated shared blocks have free allocation space,
    /// then unshares `EXT4_FEATURE_RO_COMPAT_SHARED_BLOCKS` via `e2fsck -E unshare_blocks`.
    public func prepareWritable(imageURL: URL, extraMegabytes: Int) async throws {
        let growMB = max(16, extraMegabytes)
        let attrs = try FileManager.default.attributesOfItem(atPath: imageURL.path)
        guard let curSize = attrs[.size] as? NSNumber else {
            throw MadDroidError.ioFailure(
                path: imageURL.path,
                operation: "stat_ext4_for_resize",
                reason: "Unable to read ext4 image size"
            )
        }
        let newSize = curSize.uint64Value + UInt64(growMB) * 1_048_576
        let handle = try FileHandle(forUpdating: imageURL)
        try handle.truncate(atOffset: newSize)
        try handle.close()

        let resizeArgs = ["-f", imageURL.path]
        let resizeRes = try await executor.run(
            executableURL: resize2fsExecutable,
            arguments: resizeArgs,
            environment: [:],
            workingDirectory: nil
        )
        guard resizeRes.exitCode == 0 else {
            throw MadDroidError.processExecutionFailed(
                executable: resize2fsExecutable.path,
                arguments: resizeArgs,
                exitCode: resizeRes.exitCode,
                stderr: resizeRes.stderr
            )
        }

        try await runE2fsck(imageURL: imageURL, unshareBlocks: true)
    }

    /// Verifies and repairs ext4 checksums/inodes after offline mutations.
    public func finalizeAndVerify(imageURL: URL) async throws {
        try await runE2fsck(imageURL: imageURL, unshareBlocks: false)
    }

    public func listDirectory(imageURL: URL, path: String) async throws -> [Ext4DirectoryEntry] {
        let normalized = normalizeExt4Path(path)
        let res: ProcessExecutionResult
        do {
            res = try await executor.run(
                executableURL: debugfsExecutable,
                arguments: ["-R", "ls -p \"\(normalized)\"", imageURL.path],
                environment: [:],
                workingDirectory: nil
            )
        } catch MadDroidError.processExecutionFailed {
            return []
        }
        guard res.exitCode == 0 else {
            return []
        }
        var entries: [Ext4DirectoryEntry] = []
        for rawLine in res.stdout.split(separator: "\n") {
            let line = String(rawLine)
            guard line.hasPrefix("/") else { continue }
            let parts = line.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count >= 6 else { continue }
            let mode = String(parts[2])
            let uid = Int(parts[3])
            let gid = Int(parts[4])
            let name = String(parts[5])
            if name.isEmpty || name == "." || name == ".." {
                continue
            }
            if let resolvedUid = uid, let resolvedGid = gid {
                entries.append(
                    Ext4DirectoryEntry(name: name, modeOctal: mode, uid: resolvedUid, gid: resolvedGid)
                )
            }
        }
        return entries
    }

    public func fileExists(imageURL: URL, ext4Path: String) async throws -> Bool {
        let normalized = normalizeExt4Path(ext4Path)
        let res: ProcessExecutionResult
        do {
            res = try await executor.run(
                executableURL: debugfsExecutable,
                arguments: ["-R", "stat \"\(normalized)\"", imageURL.path],
                environment: [:],
                workingDirectory: nil
            )
        } catch MadDroidError.processExecutionFailed {
            return false
        }
        return res.exitCode == 0 && res.stdout.contains("Inode:")
    }

    public func dumpFile(imageURL: URL, ext4Path: String, toHostURL hostURL: URL) async throws -> Bool {
        let normalized = normalizeExt4Path(ext4Path)
        if FileManager.default.fileExists(atPath: hostURL.path) {
            try FileManager.default.removeItem(at: hostURL)
        }
        let res: ProcessExecutionResult
        do {
            res = try await executor.run(
                executableURL: debugfsExecutable,
                arguments: ["-R", "dump \"\(normalized)\" \"\(hostURL.path)\"", imageURL.path],
                environment: [:],
                workingDirectory: nil
            )
        } catch MadDroidError.processExecutionFailed {
            return false
        }
        return res.exitCode == 0 && FileManager.default.fileExists(atPath: hostURL.path)
    }

    public func readSELinuxContext(imageURL: URL, ext4Path: String) async throws -> String? {
        let normalized = normalizeExt4Path(ext4Path)
        let res: ProcessExecutionResult
        do {
            res = try await executor.run(
                executableURL: debugfsExecutable,
                arguments: ["-R", "ea_get \"\(normalized)\" security.selinux", imageURL.path],
                environment: [:],
                workingDirectory: nil
            )
        } catch MadDroidError.processExecutionFailed {
            return nil
        }
        guard res.exitCode == 0 else {
            return nil
        }
        guard let firstQuote = res.stdout.firstIndex(of: "\""),
              let lastQuote = res.stdout.lastIndex(of: "\""),
              firstQuote < lastQuote else {
            return nil
        }
        var ctx = String(res.stdout[res.stdout.index(after: firstQuote)..<lastQuote])
        while ctx.hasSuffix("\\000") {
            ctx = String(ctx.dropLast(4))
        }
        while ctx.hasSuffix("\0") {
            ctx = String(ctx.dropLast())
        }
        return ctx.isEmpty ? nil : ctx
    }

    /// Recursively collects delete operations for an entire directory subtree inside ext4.
    public func collectRecursiveDeleteOperations(
        imageURL: URL,
        directoryPath: String
    ) async throws -> [Ext4BatchOperation] {
        let normalized = normalizeExt4Path(directoryPath)
        let children = try await listDirectory(imageURL: imageURL, path: normalized)
        var ops: [Ext4BatchOperation] = []
        for child in children {
            let childPath = normalized == "/" ? "/\(child.name)" : "\(normalized)/\(child.name)"
            if child.isDirectory {
                let nested = try await collectRecursiveDeleteOperations(
                    imageURL: imageURL,
                    directoryPath: childPath
                )
                ops.append(contentsOf: nested)
            } else {
                ops.append(.removeFile(path: childPath))
            }
        }
        ops.append(.removeDirectory(path: normalized))
        return ops
    }

    /// Applies an ordered list of ext4 mutations in a single `debugfs -w -f` invocation.
    public func applyBatch(imageURL: URL, operations: [Ext4BatchOperation]) async throws {
        guard !operations.isEmpty else {
            return
        }
        var scriptLines: [String] = []
        for op in operations {
            switch op {
            case let .mkdir(path, uid, gid, modeOctal, selinuxContext):
                let p = normalizeExt4Path(path)
                scriptLines.append("mkdir \"\(p)\"")
                scriptLines.append("set_inode_field \"\(p)\" uid \(uid)")
                scriptLines.append("set_inode_field \"\(p)\" gid \(gid)")
                scriptLines.append("set_inode_field \"\(p)\" mode 04\(modeOctal)")
                scriptLines.append("set_inode_field \"\(p)\" mtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" ctime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" atime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" crtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("ea_set \"\(p)\" security.selinux \"\(selinuxContext)\\000\"")

            case let .writeFile(hostURL, ext4Path, uid, gid, modeOctal, selinuxContext):
                let p = normalizeExt4Path(ext4Path)
                scriptLines.append("rm \"\(p)\"")
                scriptLines.append("write \"\(hostURL.path)\" \"\(p)\"")
                scriptLines.append("set_inode_field \"\(p)\" uid \(uid)")
                scriptLines.append("set_inode_field \"\(p)\" gid \(gid)")
                scriptLines.append("set_inode_field \"\(p)\" mode 010\(modeOctal)")
                scriptLines.append("set_inode_field \"\(p)\" mtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" ctime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" atime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" crtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("ea_set \"\(p)\" security.selinux \"\(selinuxContext)\\000\"")

            case let .symlink(target, ext4Path, selinuxContext):
                let p = normalizeExt4Path(ext4Path)
                scriptLines.append("rm \"\(p)\"")
                scriptLines.append("symlink \"\(p)\" \"\(target)\"")
                scriptLines.append("set_inode_field \"\(p)\" uid 0")
                scriptLines.append("set_inode_field \"\(p)\" gid 0")
                scriptLines.append("set_inode_field \"\(p)\" mtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" ctime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" atime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("set_inode_field \"\(p)\" crtime \(Self.aospCanonicalTimestamp)")
                scriptLines.append("ea_set \"\(p)\" security.selinux \"\(selinuxContext)\\000\"")

            case let .setPermissions(path, uid, gid, modeOctal, isDirectory):
                let p = normalizeExt4Path(path)
                let typePrefix = isDirectory ? "04" : "010"
                scriptLines.append("set_inode_field \"\(p)\" uid \(uid)")
                scriptLines.append("set_inode_field \"\(p)\" gid \(gid)")
                scriptLines.append("set_inode_field \"\(p)\" mode \(typePrefix)\(modeOctal)")

            case let .removeFile(path):
                scriptLines.append("rm \"\(normalizeExt4Path(path))\"")

            case let .removeDirectory(path):
                scriptLines.append("rmdir \"\(normalizeExt4Path(path))\"")
            }
        }

        let scriptURL = imageURL.deletingLastPathComponent()
            .appendingPathComponent("debugfs_\(UUID().uuidString).cmd")
        try Data((scriptLines.joined(separator: "\n") + "\n").utf8).write(to: scriptURL, options: .atomic)
        defer { try? FileManager.default.removeItem(at: scriptURL) }

        let args = ["-w", "-f", scriptURL.path, imageURL.path]
        let res = try await executor.run(
            executableURL: debugfsExecutable,
            arguments: args,
            environment: [:],
            workingDirectory: nil
        )
        guard res.exitCode == 0 else {
            throw MadDroidError.processExecutionFailed(
                executable: debugfsExecutable.path,
                arguments: args,
                exitCode: res.exitCode,
                stderr: res.stderr
            )
        }
    }

    private func runE2fsck(imageURL: URL, unshareBlocks: Bool) async throws {
        var args: [String] = []
        if unshareBlocks {
            args.append(contentsOf: ["-E", "unshare_blocks"])
        }
        args.append(contentsOf: ["-f", "-y", imageURL.path])

        do {
            let res = try await executor.run(
                executableURL: e2fsckExecutable,
                arguments: args,
                environment: [:],
                workingDirectory: nil
            )
            // e2fsck exit code 0 = clean, 1 = filesystem errors/unshare fixed cleanly; >=2 is failure.
            guard res.exitCode == 0 || res.exitCode == 1 else {
                throw MadDroidError.processExecutionFailed(
                    executable: e2fsckExecutable.path,
                    arguments: args,
                    exitCode: res.exitCode,
                    stderr: res.stderr
                )
            }
        } catch let MadDroidError.processExecutionFailed(_, _, exitCode, _) where exitCode == 1 {
            return
        }
    }

    private func normalizeExt4Path(_ path: String) -> String {
        if path.hasPrefix("/") {
            return path
        }
        return "/\(path)"
    }
}
