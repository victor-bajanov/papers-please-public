// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore
import XCTest

/// The real `FileSystem` and `CommandRunner`, in a temporary directory and with harmless commands only.
final class LocalSystemTests: XCTestCase {
    var dir: String = ""

    override func setUpWithError() throws {
        dir = NSTemporaryDirectory() + "pp-agent-tests-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: false)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(atPath: dir)
    }

    func mode(_ path: String) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: path)
        return try XCTUnwrap(attrs[.posixPermissions] as? Int)
    }

    func test_writeAtomically_writes_the_data_with_the_mode_and_replaces_an_existing_file() throws {
        let fs = LocalFileSystem()
        let path = dir + "/a.plist"
        let old = umask(0o077)
        defer { umask(old) }
        try fs.writeAtomically(path, data: Data("one".utf8), mode: 0o644)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), Data("one".utf8))
        XCTAssertEqual(try mode(path), 0o644)
        try fs.writeAtomically(path, data: Data("two".utf8), mode: 0o644)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), Data("two".utf8))
        // Nothing but the target is left behind.
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir), ["a.plist"])
    }

    func test_writeAtomically_into_a_missing_directory_throws() {
        XCTAssertThrowsError(try LocalFileSystem().writeAtomically(dir + "/no/a.plist", data: Data(), mode: 0o644))
    }

    func test_createDirectory_uses_the_mode_and_exists_and_remove_report_presence() throws {
        let fs = LocalFileSystem()
        let sub = dir + "/LaunchAgents"
        let old = umask(0o077)
        defer { umask(old) }
        XCTAssertFalse(fs.exists(sub))
        try fs.createDirectory(sub, mode: 0o755)
        XCTAssertTrue(fs.exists(sub))
        XCTAssertEqual(try mode(sub), 0o755)
        let file = sub + "/x"
        try fs.writeAtomically(file, data: Data(), mode: 0o644)
        XCTAssertTrue(fs.exists(file))
        XCTAssertTrue(try fs.remove(file))
        XCTAssertFalse(fs.exists(file))
        XCTAssertFalse(try fs.remove(file))
    }

    func test_ProcessRunner_returns_the_exit_status_and_minus_one_when_nothing_ran() {
        let r = ProcessRunner()
        XCTAssertEqual(r.run(["/usr/bin/true"]), 0)
        XCTAssertEqual(r.run(["/usr/bin/false"]), 1)
        XCTAssertEqual(r.run(["/bin/sh", "-c", "exit 3"]), 3)
        XCTAssertEqual(r.run(["/nonexistent/launchctl"]), -1)
        XCTAssertEqual(r.run([]), -1)
    }

    func test_ProcessRunner_gives_the_child_an_empty_environment() {
        setenv("PP_AGENT_TEST_SENTINEL", "1", 1)
        defer { unsetenv("PP_AGENT_TEST_SENTINEL") }
        // The sentinel and HOME are set here; the child must see neither.
        let check = #"[ -z "${PP_AGENT_TEST_SENTINEL+x}" ] && [ -z "${HOME+x}" ] && [ -z "${DYLD_INSERT_LIBRARIES+x}" ]"#
        XCTAssertEqual(ProcessRunner().run(["/bin/sh", "-c", check]), 0)
        // Control: the same check fails when the variable is set inside the child.
        XCTAssertEqual(ProcessRunner().run(["/bin/sh", "-c", "PP_AGENT_TEST_SENTINEL=1; export PP_AGENT_TEST_SENTINEL; " + check]), 1)
    }
}
