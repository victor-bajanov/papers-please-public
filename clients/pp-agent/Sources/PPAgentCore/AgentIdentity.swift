// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// The agent's names (plan §2.1, D2). Exactly two bundle ids are accepted, and every other name derives from
/// the bundle id, so nothing but the signed bundle id chooses the access group, key tag or Mach service (K9).
public struct AgentIdentity: Equatable {
    /// The Apple team that signs the agent and `pp`.
    public static let teamID = "U8Q784665S"

    static let realBundleID = "dev.papers-please.pp-agent"
    static let testBundleID = "dev.papers-please.pp-agent.test"

    /// `dev.papers-please.pp-agent` or `dev.papers-please.pp-agent.test`.
    public let bundleID: String

    /// `nil` for any bundle id other than the two of §2.1 (exact match: no prefix, case or whitespace slack).
    public init?(bundleID: String) {
        guard bundleID == Self.realBundleID || bundleID == Self.testBundleID else { return nil }
        self.bundleID = bundleID
    }

    /// `true` for `PPAgentTest.app`.
    public var isTest: Bool { bundleID == Self.testBundleID }

    /// The keychain access group: the team id, a dot, the bundle id.
    public var accessGroup: String { "\(Self.teamID).\(bundleID)" }

    /// The key's application tag: the bundle id followed by `.device-key.v1`, as UTF-8.
    public var keyTag: Data { Data("\(bundleID).device-key.v1".utf8) }

    /// The Mach service the agent listens on: the team id, the bundle id, `.xpc`.
    public var machService: String { "\(Self.teamID).\(bundleID).xpc" }

    /// The launchd label, equal to the bundle id.
    public var launchdLabel: String { bundleID }

    /// `<home>/Library/LaunchAgents/<label>.plist`.
    public func plistPath(home: String) -> String {
        "\(LaunchAgentPaths.directory(home: home))/\(launchdLabel).plist"
    }
}

/// The per-user LaunchAgents directory.
enum LaunchAgentPaths {
    /// Absolute, and free of NUL, other characters below 0x20, and 0x7F.
    static func isValidHome(_ home: String) -> Bool {
        home.hasPrefix("/") && !home.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    }

    static func directory(home: String) -> String {
        var home = home
        while home.count > 1 && home.hasSuffix("/") { home.removeLast() }
        return home == "/" ? "/Library/LaunchAgents" : "\(home)/Library/LaunchAgents"
    }
}
