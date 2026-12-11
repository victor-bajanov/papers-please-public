// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// How the agent itself was signed, chosen at compile time by the app shell (plan D22).
public enum SigningMode {
    /// Apple Development (`PPAGENT_DEVELOPMENT`, the Debug configuration).
    case development
    /// Developer ID and notarised (`PPAGENT_DEVELOPER_ID`, the Release configuration).
    case developerID
}

/// The code-signing requirements of plan §2.2 (D4, D15), built from fixed parts only (K9).
public enum Requirements {
    static let callerIdentifier = "dev.papers-please.pp"
    /// The test agent's only caller, the test probe (security review S2): no test artefact signed with this
    /// identifier satisfies the real agent, and the test agent accepts no real `pp`.
    static let testCallerIdentifier = "dev.papers-please.pp.test"

    /// A hardened binary carrying any of these can have foreign code loaded into it (D15a).
    static let refusedEntitlements = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.disable-library-validation",
    ]

    static var refusals: String {
        refusedEntitlements.map { #" and ! entitlement["\#($0)"] exists"# }.joined()
    }

    static var team: String { #"certificate leaf[subject.OU] = "\#(AgentIdentity.teamID)""# }

    /// The requirement the agent sets on every incoming connection: the caller must be the genuine `pp`
    /// (`dev.papers-please.pp`), or for the test identity the test probe (`dev.papers-please.pp.test`).
    public static func caller(_ mode: SigningMode, for identity: AgentIdentity) -> String {
        let identifier = identity.isTest ? testCallerIdentifier : callerIdentifier
        let anchor = #"anchor apple generic and identifier "\#(identifier)""#
        switch mode {
        case .development:
            return "\(anchor) and \(team)\(refusals)"
        case .developerID:
            return "\(anchor) and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
                + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
                + " and \(team) and notarized\(refusals)"
        }
    }

    /// The requirement `pp` sets on its connection to the agent with this signing identifier (D15b: one form
    /// for both agent signing modes). `nil` for anything but the two §2.1 bundle ids, so no caller string
    /// reaches the requirement text.
    public static func agent(identifier: String) -> String? {
        guard let identity = AgentIdentity(bundleID: identifier) else { return nil }
        return #"anchor apple generic and identifier "\#(identity.bundleID)" and \#(team)\#(refusals)"#
    }
}
