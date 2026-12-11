// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore

/// An in-memory `FileSystem` that records each mutating call.
public final class FakeFileSystem: FileSystem {
    public enum Operation: Equatable {
        case createDirectory(String, mode: mode_t)
        case writeAtomically(String, mode: mode_t)
        case remove(String)
    }

    public struct Failure: Error {}

    public var files: [String: (data: Data, mode: mode_t)] = [:]
    public var directories: [String: mode_t] = [:]
    public private(set) var operations: [Operation] = []
    public var failCreateDirectory = false
    public var failWrite = false
    public var failRemove = false

    public init() {}

    public func createDirectory(_ path: String, mode: mode_t) throws {
        operations.append(.createDirectory(path, mode: mode))
        if failCreateDirectory { throw Failure() }
        directories[path] = mode
    }

    public func writeAtomically(_ path: String, data: Data, mode: mode_t) throws {
        operations.append(.writeAtomically(path, mode: mode))
        if failWrite { throw Failure() }
        files[path] = (data, mode)
    }

    public func remove(_ path: String) throws -> Bool {
        operations.append(.remove(path))
        if failRemove { throw Failure() }
        return files.removeValue(forKey: path) != nil
    }

    public func exists(_ path: String) -> Bool {
        files[path] != nil || directories[path] != nil
    }
}
