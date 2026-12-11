// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Runs one command and returns its exit status, so tests can use a fake (the agent runs only
/// `/bin/launchctl`).
public protocol CommandRunner: AnyObject {
    /// `argv[0]` is the absolute executable path. `-1` when nothing could be run.
    func run(_ argv: [String]) -> Int32
}

/// The real runner, through Foundation `Process`. The child gets an empty environment, so nothing inherited
/// (`DYLD_*` included) reaches it. Output is discarded: the agent prints only its own fixed lines.
public final class ProcessRunner: CommandRunner {
    public init() {}

    public func run(_ argv: [String]) -> Int32 {
        guard let exe = argv.first, exe.hasPrefix("/") else { return -1 }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = Array(argv.dropFirst())
        p.environment = [:]
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return -1 }
        p.waitUntilExit()
        return p.terminationStatus
    }
}
