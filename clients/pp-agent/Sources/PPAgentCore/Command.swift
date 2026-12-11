// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// A usage error: the shell prints `Command.usage` on stderr and exits 2 (§2.6, D31).
public struct UsageError: Error, Equatable {
    public init() {}
}

/// The `pp-agent` subcommands of plan §2.6. No other argument is accepted.
public enum Command: Equatable {
    case serve, install, uninstall, status, selfTest, deleteKey, help

    /// The arguments after the program name.
    public static func parse(_ args: [String]) -> Result<Command, UsageError> {
        switch args {
        case ["serve"]: return .success(.serve)
        case ["install"]: return .success(.install)
        case ["uninstall"]: return .success(.uninstall)
        case ["status"]: return .success(.status)
        case ["self-test"]: return .success(.selfTest)
        case ["delete-key", "--yes"]: return .success(.deleteKey)
        case ["help"], ["--help"]: return .success(.help)
        default: return .failure(UsageError())
        }
    }

    public static let usage = """
        usage: pp-agent <command>

          serve              run the XPC service (launchd starts it on demand)
          install            write and load the per-user launch agent
          uninstall          unload and remove the launch agent; the device key is kept
          status             show the agent, its launch agent and its device key
          self-test          sign a test base with the existing device key and verify it
          delete-key --yes   delete the device key
          help, --help       show this text

        """
}
