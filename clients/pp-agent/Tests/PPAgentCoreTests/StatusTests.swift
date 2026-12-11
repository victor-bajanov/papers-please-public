// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class StatusTests: XCTestCase {
    let id = AgentIdentity(bundleID: "dev.papers-please.pp-agent")!
    let plist = "/home/v/Library/LaunchAgents/dev.papers-please.pp-agent.plist"

    func test_status_prints_the_four_lines_for_an_absent_key_and_for_a_present_key_with_its_device_id_and_fingerprint() throws {
        let fs = FakeFileSystem()
        XCTAssertEqual(try Status.lines(identity: id, store: InMemoryKeyStore(), fileSystem: fs, home: "/home/v"), [
            "pp-agent dev.papers-please.pp-agent",
            "mach service U8Q784665S.dev.papers-please.pp-agent.xpc",
            "launch agent not installed \(plist)",
            "device key absent",
        ])

        fs.files[plist] = (Data(), 0o644)
        let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        let point = try XCTUnwrap(store.storedPoint)
        XCTAssertEqual(try Status.lines(identity: id, store: store, fileSystem: fs, home: "/home/v"), [
            "pp-agent dev.papers-please.pp-agent",
            "mach service U8Q784665S.dev.papers-please.pp-agent.xpc",
            "launch agent installed \(plist)",
            "device key present \(DeviceID.deviceID(of: point)) \(DeviceID.fingerprint(of: point))",
        ])
        XCTAssertEqual(fs.operations, [])
        XCTAssertEqual(store.signDERCount, 0)
        XCTAssertEqual(store.createCount, 0)
    }

    func test_status_refuses_a_home_that_is_not_absolute_or_holds_a_control_character() {
        for home in ["", "rel", "/a\nb"] {
            let fs = FakeFileSystem()
            let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
            XCTAssertThrowsError(try Status.lines(identity: id, store: store, fileSystem: fs, home: home)) {
                XCTAssertEqual($0 as? InstallerError, .badHome, home.debugDescription)
            }
            XCTAssertEqual(fs.operations, [])
        }
    }

    func test_status_reports_an_unreadable_key_without_detail() throws {
        let fs = FakeFileSystem()
        let ambiguous = InMemoryKeyStore()
        ambiguous.publicKeyError = .ambiguous
        let badPoint = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        badPoint.pointOverride = Data([0x04]) + Data(count: 64)
        for store in [ambiguous, badPoint] {
            let lines = try Status.lines(identity: id, store: store, fileSystem: fs, home: "/home/v")
            XCTAssertEqual(lines.count, 4)
            XCTAssertEqual(lines.last, "device key unreadable")
        }
    }
}
