// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import XCTest

final class AgentIdentityTests: XCTestCase {
    func test_the_real_bundle_id_derives_the_plan_names() throws {
        let id = try XCTUnwrap(AgentIdentity(bundleID: "dev.papers-please.pp-agent"))
        XCTAssertEqual(AgentIdentity.teamID, "U8Q784665S")
        XCTAssertEqual(id.bundleID, "dev.papers-please.pp-agent")
        XCTAssertEqual(id.launchdLabel, "dev.papers-please.pp-agent")
        XCTAssertEqual(id.accessGroup, "U8Q784665S.dev.papers-please.pp-agent")
        XCTAssertEqual(id.keyTag, Data("dev.papers-please.pp-agent.device-key.v1".utf8))
        XCTAssertEqual(id.machService, "U8Q784665S.dev.papers-please.pp-agent.xpc")
        XCTAssertFalse(id.isTest)
        XCTAssertEqual(
            id.plistPath(home: "/home/someone"),
            "/home/someone/Library/LaunchAgents/dev.papers-please.pp-agent.plist"
        )
    }

    func test_the_test_bundle_id_derives_names_that_each_contain_dot_test() throws {
        let id = try XCTUnwrap(AgentIdentity(bundleID: "dev.papers-please.pp-agent.test"))
        XCTAssertEqual(id.bundleID, "dev.papers-please.pp-agent.test")
        XCTAssertEqual(id.launchdLabel, "dev.papers-please.pp-agent.test")
        XCTAssertEqual(id.accessGroup, "U8Q784665S.dev.papers-please.pp-agent.test")
        XCTAssertEqual(id.keyTag, Data("dev.papers-please.pp-agent.test.device-key.v1".utf8))
        XCTAssertEqual(id.machService, "U8Q784665S.dev.papers-please.pp-agent.test.xpc")
        XCTAssertTrue(id.isTest)
        let plist = id.plistPath(home: "/home/someone")
        XCTAssertEqual(plist, "/home/someone/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist")
        let tag = try XCTUnwrap(String(data: id.keyTag, encoding: .utf8))
        for name in [id.bundleID, id.launchdLabel, id.accessGroup, tag, id.machService, plist] {
            XCTAssertTrue(name.contains(".test"), name)
        }
    }

    func test_any_other_bundle_id_the_empty_string_and_a_prefix_match_are_refused() {
        let refused = [
            "",
            "dev.papers-please.pp-agen",
            "dev.papers-please.pp",
            "dev.papers-please.pp-agent.",
            "dev.papers-please.pp-agent.tes",
            "dev.papers-please.pp-agent.test2",
            "dev.papers-please.pp-agent.testx",
            "dev.papers-please.pp-agent.test.evil",
            "dev.papers-please.pp-agent.evil",
            "DEV.papers-please.pp-agent",
            " dev.papers-please.pp-agent",
            "dev.papers-please.pp-agent\n",
            "dev.papers-please.pp-agent\u{0}",
        ]
        XCTAssertEqual(refused.count, 13)
        for bundleID in refused {
            XCTAssertNil(AgentIdentity(bundleID: bundleID), bundleID.debugDescription)
        }
    }
}
