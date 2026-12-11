// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// `pp-agent status` (plan §2.6): read-only, four lines.
public enum Status {
    /// Throws `InstallerError.badHome` (its fixed line) for a home that is not absolute or holds a control
    /// character, before any file or key lookup.
    public static func lines(identity: AgentIdentity, store: KeyStore, fileSystem: FileSystem, home: String)
        throws -> [String]
    {
        guard LaunchAgentPaths.isValidHome(home) else { throw InstallerError.badHome }
        let plist = identity.plistPath(home: home)
        let installed = fileSystem.exists(plist) ? "installed" : "not installed"
        return [
            "pp-agent \(identity.bundleID)",
            "mach service \(identity.machService)",
            "launch agent \(installed) \(plist)",
            keyLine(store),
        ]
    }

    /// `device key absent`, `device key present <deviceId> <fingerprint>`, or `device key unreadable` for a
    /// store error or a stored point that is not on P-256 (no detail: K5).
    static func keyLine(_ store: KeyStore) -> String {
        switch AgentService.storedKey(in: store) {
        case .absent: return "device key absent"
        case .unusable: return "device key unreadable"
        case let .point(p): return "device key present \(DeviceID.deviceID(of: p)) \(DeviceID.fingerprint(of: p))"
        }
    }
}
