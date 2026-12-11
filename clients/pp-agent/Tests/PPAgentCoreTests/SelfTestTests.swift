// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class SelfTestTests: XCTestCase {
    let id = AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!
    let now: Int64 = 1_795_510_800
    let nonce = Data((0..<16).map { UInt8($0 * 7) })

    func service(_ store: InMemoryKeyStore, _ log: RecordingSignLog) -> AgentService {
        let now = self.now
        return AgentService(store: store, identity: id, now: { now }, log: log)
    }

    /// Only the served agent's `createKey`, under `AgentService`'s lock, creates a key; a self-test run in a
    /// terminal racing it could otherwise leave two (code review 1).
    func test_self_test_with_no_key_exits_1_with_the_noKey_line_and_creates_nothing() {
        let store = InMemoryKeyStore()
        let log = RecordingSignLog()
        let result = SelfTest.run(service: service(store, log), identity: id, now: now, nonce: nonce)
        XCTAssertEqual(result.exit, 1)
        XCTAssertEqual(result.line, "pp-agent: self-test failed (noKey)")
        XCTAssertNil(store.storedPoint)
        XCTAssertEqual(store.createCount, 0)
        XCTAssertEqual(store.signDERCount, 0)
        XCTAssertEqual(log.events, [])
        // A store that would refuse to create changes nothing: creation is never attempted.
        let noCreate = InMemoryKeyStore()
        noCreate.createError = .os(-34018)
        let again = SelfTest.run(service: service(noCreate, RecordingSignLog()), identity: id, now: now, nonce: nonce)
        XCTAssertEqual(again.exit, 1)
        XCTAssertEqual(again.line, "pp-agent: self-test failed (noKey)")
        XCTAssertEqual(noCreate.createCount, 0)
    }

    func test_self_test_with_a_key_signs_the_self_test_invalid_base_verifies_and_prints_one_ok_line() throws {
        let store = InMemoryKeyStore()
        let log = RecordingSignLog()
        XCTAssertEqual(service(store, log).createKey().code, .ok)
        let result = SelfTest.run(service: service(store, log), identity: id, now: now, nonce: nonce)
        let point = try XCTUnwrap(store.storedPoint)
        XCTAssertEqual(result.exit, 0)
        XCTAssertEqual(result.line, "pp-agent: self-test ok \(DeviceID.deviceID(of: point))")
        XCTAssertFalse(result.line.contains("\n"))
        XCTAssertEqual(store.createCount, 1)
        XCTAssertEqual(store.signDERCount, 1)
        XCTAssertEqual(log.events, [.signed(path: "/device/v1/approvals", authority: "self-test.invalid")])
        let expected = SignatureBase.build(
            authority: "self-test.invalid", path: "/device/v1/approvals",
            contentDigest: SignatureBase.contentDigest(of: Data("{}".utf8)), created: now,
            nonce: "AAcOFRwjKjE4P0ZNVFtiaQ", keyID: DeviceID.deviceID(of: point)
        )
        XCTAssertEqual(store.lastSignedMessage, Data(expected.utf8))

        // A second run reuses the key and creates nothing.
        let again = SelfTest.run(service: service(store, log), identity: id, now: now, nonce: nonce)
        XCTAssertEqual(again.exit, 0)
        XCTAssertEqual(store.createCount, 1)
    }

    func test_a_failing_store_gives_exit_1_and_the_failed_line() {
        let throwing = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        throwing.signMode = .throwing
        let otherKey = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        otherKey.signMode = .otherKey
        let ambiguous = InMemoryKeyStore()
        ambiguous.publicKeyError = .ambiguous
        let stores = [throwing, otherKey, ambiguous]
        XCTAssertEqual(stores.count, 3)
        for store in stores {
            let result = SelfTest.run(service: service(store, RecordingSignLog()), identity: id, now: now, nonce: nonce)
            XCTAssertEqual(result.exit, 1)
            XCTAssertEqual(result.line, "pp-agent: self-test failed (failed)")
        }
        let short = SelfTest.run(service: service(InMemoryKeyStore(key: P256.Signing.PrivateKey()), RecordingSignLog()),
                                 identity: id, now: now,
                                 nonce: Data(count: 15))
        XCTAssertEqual(short.exit, 1)
        XCTAssertEqual(short.line, "pp-agent: self-test failed (failed)")
    }

    func test_the_output_never_contains_the_signature_in_raw_base64_base64url_or_hex() throws {
        for _ in 0..<8 {
            let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
            let result = SelfTest.run(service: service(store, RecordingSignLog()), identity: id, now: now, nonce: nonce)
            XCTAssertEqual(result.exit, 0)
            let raw = try ECDSA.rawLowS(der: try XCTUnwrap(store.lastSignature))
            let b64 = raw.base64EncodedString()
            let b64url = b64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            let hex = raw.map { String(format: "%02x", $0) }.joined()
            let forms = [b64, b64url, hex, hex.uppercased(), String(decoding: raw, as: UTF8.self),
                         String(b64.prefix(16)), String(hex.prefix(16))]
            for form in forms {
                XCTAssertFalse(result.line.contains(form), form)
            }
            let line = Data(result.line.utf8)
            XCTAssertNil(line.range(of: raw.prefix(8)))
        }
    }
}
