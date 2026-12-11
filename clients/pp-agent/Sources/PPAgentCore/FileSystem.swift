// SPDX-License-Identifier: BUSL-1.1
import Darwin
import Foundation

/// The file operations `Installer` and `Status` need, so tests can use a fake.
public protocol FileSystem: AnyObject {
    /// Creates one directory with exactly `mode` (the umask does not apply).
    func createDirectory(_ path: String, mode: mode_t) throws
    /// Writes `data` to a temporary file in the same directory with exactly `mode`, then renames it over
    /// `path`, so a reader sees the old file or the new one, never a partial one.
    func writeAtomically(_ path: String, data: Data, mode: mode_t) throws
    /// Removes a file; `false` if it was absent.
    func remove(_ path: String) throws -> Bool
    /// Whether anything exists at `path` (a symbolic link is not followed).
    func exists(_ path: String) -> Bool
}

/// A POSIX call failed with this `errno`.
public struct POSIXFailure: Error, Equatable {
    public let errno: Int32
}

/// The real file system, through POSIX calls.
public final class LocalFileSystem: FileSystem {
    public init() {}

    public func createDirectory(_ path: String, mode: mode_t) throws {
        guard mkdir(path, mode) == 0 else { throw POSIXFailure(errno: errno) }
        guard chmod(path, mode) == 0 else { throw POSIXFailure(errno: errno) }
    }

    public func writeAtomically(_ path: String, data: Data, mode: mode_t) throws {
        let url = URL(fileURLWithPath: path)
        let temp = url.deletingLastPathComponent()
            .appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp").path
        let fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
        guard fd >= 0 else { throw POSIXFailure(errno: errno) }
        var ok = false
        defer {
            if !ok { unlink(temp) }
        }
        do {
            defer { close(fd) }
            guard fchmod(fd, mode) == 0 else { throw POSIXFailure(errno: errno) }
            try data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
                var offset = 0
                while offset < buf.count {
                    let n = write(fd, buf.baseAddress.map { $0 + offset }, buf.count - offset)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw POSIXFailure(errno: errno)
                    }
                    offset += n
                }
            }
            guard fsync(fd) == 0 else { throw POSIXFailure(errno: errno) }
        }
        guard rename(temp, path) == 0 else { throw POSIXFailure(errno: errno) }
        ok = true
    }

    public func remove(_ path: String) throws -> Bool {
        if unlink(path) == 0 { return true }
        if errno == ENOENT { return false }
        throw POSIXFailure(errno: errno)
    }

    public func exists(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
    }
}
