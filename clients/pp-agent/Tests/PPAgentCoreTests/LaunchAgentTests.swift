// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import XCTest

final class LaunchAgentTests: XCTestCase {
    let exe = "/home/someone/Applications/PPAgentTest.app/Contents/MacOS/pp-agent"

    func test_the_plist_has_exactly_Label_ProgramArguments_exe_serve_and_MachServices_service_true() throws {
        for bundleID in ["dev.papers-please.pp-agent", "dev.papers-please.pp-agent.test"] {
            let id = try XCTUnwrap(AgentIdentity(bundleID: bundleID))
            let data = try LaunchAgent.plist(identity: id, executablePath: exe)
            XCTAssertTrue(String(decoding: data, as: UTF8.self).hasPrefix("<?xml"))
            var format = PropertyListSerialization.PropertyListFormat.binary
            let plist = try XCTUnwrap(
                PropertyListSerialization.propertyList(from: data, options: [], format: &format) as? NSDictionary
            )
            XCTAssertEqual(format, .xml)
            let expected: NSDictionary = [
                "Label": id.launchdLabel,
                "ProgramArguments": [exe, "serve"],
                "MachServices": [id.machService: true],
            ]
            XCTAssertEqual(plist, expected)
            XCTAssertEqual(plist.count, 3)
            // `true` is a boolean, not the number 1.
            let services = try XCTUnwrap(plist["MachServices"] as? NSDictionary)
            XCTAssertTrue(CFGetTypeID(services[id.machService] as CFTypeRef) == CFBooleanGetTypeID())
        }
    }

    func test_a_relative_path_a_NUL_or_a_path_outside_an_app_bundles_MacOS_pp_agent_is_refused() throws {
        let id = try XCTUnwrap(AgentIdentity(bundleID: "dev.papers-please.pp-agent"))
        let refused = [
            "",
            "pp-agent",
            "PPAgent.app/Contents/MacOS/pp-agent",
            "./PPAgent.app/Contents/MacOS/pp-agent",
            "/Applications/PPAgent.app/Contents/MacOS/pp-agent\u{0}",
            "/Applications/PPAg\u{0}ent.app/Contents/MacOS/pp-agent",
            "/usr/local/bin/pp-agent",
            "/Applications/PPAgent.app/Contents/MacOS/pp-agent2",
            "/Applications/PPAgent.app/Contents/MacOS/other",
            "/Applications/PPAgent/Contents/MacOS/pp-agent",
            "/Applications/PPAgent.app/Contents/MacOS/pp-agent/",
            "/Applications/PPAgent.app/Contents/Resources/pp-agent",
            "/.app/Contents/MacOS/pp-agent",
            "/Applications/../tmp/PPAgent.app/Contents/MacOS/pp-agent",
            "/Applications/./PPAgent.app/Contents/MacOS/pp-agent",
            "/Applications//PPAgent.app/Contents/MacOS/pp-agent",
            "/Applications/PP\nAgent.app/Contents/MacOS/pp-agent",
        ]
        XCTAssertEqual(refused.count, 17)
        for path in refused {
            XCTAssertThrowsError(try LaunchAgent.plist(identity: id, executablePath: path), path.debugDescription) {
                XCTAssertEqual($0 as? LaunchAgentError, .badExecutablePath)
            }
        }
        let accepted = [
            "/Applications/PPAgent.app/Contents/MacOS/pp-agent",
            "/home/some one/Applications/PPAgent.app/Contents/MacOS/pp-agent",
        ]
        for path in accepted {
            XCTAssertNoThrow(try LaunchAgent.plist(identity: id, executablePath: path), path)
        }
    }

    func test_the_plist_path_is_home_Library_LaunchAgents_label_plist() throws {
        let real = try XCTUnwrap(AgentIdentity(bundleID: "dev.papers-please.pp-agent"))
        let test = try XCTUnwrap(AgentIdentity(bundleID: "dev.papers-please.pp-agent.test"))
        XCTAssertEqual(real.plistPath(home: "/home/v"), "/home/v/Library/LaunchAgents/dev.papers-please.pp-agent.plist")
        XCTAssertEqual(real.plistPath(home: "/home/v/"), "/home/v/Library/LaunchAgents/dev.papers-please.pp-agent.plist")
        XCTAssertEqual(
            test.plistPath(home: "/home/v"), "/home/v/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist"
        )
    }
}
