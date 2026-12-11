// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Why a launch agent plist was not built.
public enum LaunchAgentError: Error, Equatable {
    /// The executable path is not an absolute path to `<name>.app/Contents/MacOS/pp-agent` (§2.6, D26).
    case badExecutablePath
}

/// The per-user LaunchAgent plist of plan §2.7 (D9).
public enum LaunchAgent {
    /// An XML plist with exactly `Label`, `ProgramArguments = [exe, "serve"]` and `MachServices = {service:
    /// true}`; launched on demand, so no `RunAtLoad` or `KeepAlive`.
    public static func plist(identity: AgentIdentity, executablePath: String) throws -> Data {
        guard isAppExecutablePath(executablePath) else { throw LaunchAgentError.badExecutablePath }
        let plist: [String: Any] = [
            "Label": identity.launchdLabel,
            "ProgramArguments": [executablePath, "serve"],
            "MachServices": [identity.machService: true],
        ]
        return try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    /// Absolute, free of NUL and other control characters, with no empty, `.` or `..` component, and
    /// ending `<name>.app/Contents/MacOS/pp-agent` with a non-empty name.
    static func isAppExecutablePath(_ path: String) -> Bool {
        guard path.hasPrefix("/"),
              !path.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F })
        else { return false }
        let parts = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 4, !parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else {
            return false
        }
        let tail = parts.suffix(4)
        let app = tail[tail.startIndex]
        return app.hasSuffix(".app") && app.count > ".app".count
            && Array(tail.dropFirst()) == ["Contents", "MacOS", "pp-agent"]
    }
}
