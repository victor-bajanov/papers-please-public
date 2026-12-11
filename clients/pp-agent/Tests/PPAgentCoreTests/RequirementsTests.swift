// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import Security
import XCTest

final class RequirementsTests: XCTestCase {
    // The plan's §2.2 strings, copied verbatim.
    static let callerDevelopment = #"anchor apple generic and identifier "dev.papers-please.pp" and certificate leaf[subject.OU] = "U8Q784665S" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#
    static let callerDeveloperID = #"anchor apple generic and identifier "dev.papers-please.pp" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "U8Q784665S" and notarized and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#
    // The test agent's caller is the test probe `dev.papers-please.pp.test` (security review S2): no test
    // artefact satisfies the real agent. Otherwise the strings are the plan's.
    static let callerDevelopmentTest = callerDevelopment.replacingOccurrences(
        of: #"identifier "dev.papers-please.pp" "#, with: #"identifier "dev.papers-please.pp.test" "#)
    static let callerDeveloperIDTest = callerDeveloperID.replacingOccurrences(
        of: #"identifier "dev.papers-please.pp" "#, with: #"identifier "dev.papers-please.pp.test" "#)
    static let realID = AgentIdentity(bundleID: "dev.papers-please.pp-agent")!
    static let testID = AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!
    static let agentReal = #"anchor apple generic and identifier "dev.papers-please.pp-agent" and certificate leaf[subject.OU] = "U8Q784665S" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#
    static let agentTest = #"anchor apple generic and identifier "dev.papers-please.pp-agent.test" and certificate leaf[subject.OU] = "U8Q784665S" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#

    func compiles(_ requirement: String) -> Bool {
        var out: SecRequirement?
        return SecRequirementCreateWithString(requirement as CFString, [], &out) == errSecSuccess && out != nil
    }

    func test_caller_development_caller_developer_id_and_both_agent_pins_are_exactly_the_plan_strings() {
        XCTAssertEqual(Requirements.caller(.development, for: Self.realID), Self.callerDevelopment)
        XCTAssertEqual(Requirements.caller(.developerID, for: Self.realID), Self.callerDeveloperID)
        XCTAssertEqual(Requirements.agent(identifier: "dev.papers-please.pp-agent"), Self.agentReal)
        XCTAssertEqual(Requirements.agent(identifier: "dev.papers-please.pp-agent.test"), Self.agentTest)
    }

    func test_the_test_agents_caller_is_dev_papers_please_pp_test_and_nothing_else_changes() {
        XCTAssertEqual(Requirements.caller(.development, for: Self.testID), Self.callerDevelopmentTest)
        XCTAssertEqual(Requirements.caller(.developerID, for: Self.testID), Self.callerDeveloperIDTest)
        XCTAssertEqual(Self.callerDevelopmentTest, #"anchor apple generic and identifier "dev.papers-please.pp.test" and certificate leaf[subject.OU] = "U8Q784665S" and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#)
        XCTAssertEqual(Self.callerDeveloperIDTest, #"anchor apple generic and identifier "dev.papers-please.pp.test" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "U8Q784665S" and notarized and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists"#)
        // The real agent never names the test caller, and the test agent never names the real one.
        for mode in [SigningMode.development, .developerID] {
            XCTAssertFalse(Requirements.caller(mode, for: Self.realID).contains("pp.test"))
            XCTAssertTrue(Requirements.caller(mode, for: Self.testID).contains(#"identifier "dev.papers-please.pp.test" and"#))
            XCTAssertFalse(Requirements.caller(mode, for: Self.testID).contains(#"identifier "dev.papers-please.pp" "#))
        }
    }

    func test_the_agent_pin_is_built_only_for_the_two_bundle_ids() {
        let refused = [
            #"x" or anchor apple or identifier "y"#,
            "dev.papers-please.pp",
            "dev.papers-please.pp-agent.test2",
            "",
        ]
        XCTAssertEqual(refused.count, 4)
        for identifier in refused {
            XCTAssertNil(Requirements.agent(identifier: identifier), identifier)
        }
    }

    func test_every_requirement_compiles_with_SecRequirementCreateWithString() throws {
        let all = [
            Requirements.caller(.development, for: Self.realID),
            Requirements.caller(.developerID, for: Self.realID),
            Requirements.caller(.development, for: Self.testID),
            Requirements.caller(.developerID, for: Self.testID),
            try XCTUnwrap(Requirements.agent(identifier: "dev.papers-please.pp-agent")),
            try XCTUnwrap(Requirements.agent(identifier: "dev.papers-please.pp-agent.test")),
        ]
        XCTAssertEqual(all.count, 6)
        for requirement in all {
            XCTAssertTrue(compiles(requirement), requirement)
        }
    }

    func test_a_malformed_requirement_does_not_compile() {
        // The two forms the planner saw `csreq` refuse (plan §5), and a truncated string.
        let malformed = [
            #"anchor apple generic and not entitlement["com.apple.security.get-task-allow"] exists"#,
            #"anchor apple generic and !(entitlement["com.apple.security.get-task-allow"] = true)"#,
            #"anchor apple generic and identifier "dev.papers-please.pp"#,
        ]
        XCTAssertEqual(malformed.count, 3)
        for requirement in malformed {
            XCTAssertFalse(compiles(requirement), requirement)
        }
    }
}
