// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class AgentServiceTests: XCTestCase {
    let now: Int64 = 1_795_510_800
    let identity = AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!

    func service(_ store: InMemoryKeyStore, _ log: RecordingSignLog = RecordingSignLog()) -> AgentService {
        let now = self.now
        return AgentService(store: store, identity: identity, now: { now }, log: log)
    }

    func base(for point: Data, authority: String = "approve-test.invalid", path: String = "/device/v1/approvals",
              created: Int64? = nil) -> Data {
        Data(SignatureBase.build(
            authority: authority, path: path, contentDigest: SignatureBase.contentDigest(of: Data("{}".utf8)),
            created: created ?? now, nonce: "AAAAAAAAAAAAAAAAAAAAAA", keyID: DeviceID.deviceID(of: point)
        ).utf8)
    }

    func test_publicKey_with_no_key_answers_noKey_and_no_data() {
        XCTAssertEqual(service(InMemoryKeyStore()).publicKey(), AgentReply(data: nil, code: .noKey))
    }

    func test_publicKey_answers_failed_for_a_store_error_or_a_bad_stored_point() throws {
        let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        let point = store.storedPoint!
        XCTAssertEqual(service(store).publicKey(), AgentReply(data: point, code: .ok))
        var bad = point
        bad[64] ^= 1
        let overrides = [point.dropLast(), Data([0x05]) + point.dropFirst(), bad, Data()]
        XCTAssertEqual(overrides.count, 4)
        for o in overrides {
            store.pointOverride = o
            XCTAssertEqual(service(store).publicKey(), AgentReply(data: nil, code: .failed))
        }
        store.pointOverride = nil
        for error in [KeyStoreError.ambiguous, .os(-25300), .noKey, .badPoint] {
            store.publicKeyError = error
            XCTAssertEqual(service(store).publicKey(), AgentReply(data: nil, code: .failed))
        }
    }

    func test_createKey_returns_the_65_byte_point_and_a_second_createKey_answers_keyExists() throws {
        let store = InMemoryKeyStore()
        let s = service(store)
        let first = s.createKey()
        XCTAssertEqual(first.code, .ok)
        let point = try XCTUnwrap(first.data)
        XCTAssertEqual(point.count, 65)
        XCTAssertEqual(point.first, 0x04)
        XCTAssertEqual(point, store.storedPoint)
        XCTAssertEqual(s.publicKey(), AgentReply(data: point, code: .ok))
        XCTAssertEqual(s.createKey(), AgentReply(data: nil, code: .keyExists))
        XCTAssertEqual(store.createCount, 1)
    }

    func test_createKey_maps_store_errors() {
        let store = InMemoryKeyStore()
        store.createError = .exists
        XCTAssertEqual(service(store).createKey(), AgentReply(data: nil, code: .keyExists))
        store.createError = .os(-34018)
        XCTAssertEqual(service(store).createKey(), AgentReply(data: nil, code: .failed))
        store.createError = nil
        store.publicKeyError = .ambiguous
        XCTAssertEqual(service(store).createKey(), AgentReply(data: nil, code: .failed))
        XCTAssertEqual(store.createCount, 0)
    }

    func test_sign_with_no_key_answers_noKey() {
        let store = InMemoryKeyStore()
        let log = RecordingSignLog()
        let point = P256.Signing.PrivateKey().publicKey.x963Representation
        XCTAssertEqual(service(store, log).sign(base: base(for: point)), AgentReply(data: nil, code: .noKey))
        XCTAssertEqual(store.signDERCount, 0)
    }

    func test_sign_of_a_valid_base_returns_64_low_S_bytes_that_verify_under_the_public_key() throws {
        for mode in [InMemoryKeyStore.SignMode.normal, .highS] {
            let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
            store.signMode = mode
            let point = store.storedPoint!
            let b = base(for: point)
            let reply = service(store).sign(base: b)
            XCTAssertEqual(reply.code, .ok, "\(mode)")
            let raw = try XCTUnwrap(reply.data)
            XCTAssertEqual(raw.count, 64)
            XCTAssertTrue(ECDSA.isLowS(raw))
            XCTAssertTrue(ECDSA.verify(raw: raw, message: b, publicKey: point))
            XCTAssertEqual(store.signDERCount, 1)
        }
    }

    func test_a_refused_base_answers_refused_and_never_reaches_the_stores_signDER() {
        let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        let log = RecordingSignLog()
        let point = store.storedPoint!
        let other = P256.Signing.PrivateKey().publicKey.x963Representation
        let refused: [(Data, BaseRefusal)] = [
            (Data(), .empty),
            (base(for: other), .keyID),
            (base(for: point, path: "/device/v1/hello"), .path),
            (base(for: point, created: now - 61), .stale),
            (Data("hello".utf8), .lineCount),
        ]
        XCTAssertEqual(refused.count, 5)
        for (b, _) in refused {
            XCTAssertEqual(service(store, log).sign(base: b), AgentReply(data: nil, code: .refused))
        }
        XCTAssertEqual(store.signDERCount, 0)
        XCTAssertEqual(log.events, refused.map { .refused($0.1) })
    }

    func test_a_store_signature_that_does_not_verify_answers_failed_with_no_data() {
        let cases: [(InMemoryKeyStore.SignMode, SignFailureStage)] = [(.otherKey, .verify), (.garbage, .der)]
        for (mode, stage) in cases {
            let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
            store.signMode = mode
            let log = RecordingSignLog()
            let reply = service(store, log).sign(base: base(for: store.storedPoint!))
            XCTAssertEqual(reply, AgentReply(data: nil, code: .failed), "\(mode)")
            XCTAssertEqual(log.events, [.failed(stage)], "\(mode)")
        }
    }

    func test_a_store_that_throws_answers_failed() {
        let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        let log = RecordingSignLog()
        let b = base(for: store.storedPoint!)
        store.signMode = .throwing
        XCTAssertEqual(service(store, log).sign(base: b), AgentReply(data: nil, code: .failed))
        store.signMode = .normal
        store.publicKeyError = .ambiguous
        XCTAssertEqual(service(store, log).sign(base: b), AgentReply(data: nil, code: .failed))
        store.publicKeyError = nil
        store.pointOverride = Data([0x04]) + Data(count: 64)
        XCTAssertEqual(service(store, log).sign(base: b), AgentReply(data: nil, code: .failed))
        XCTAssertEqual(store.signDERCount, 1)
        XCTAssertEqual(log.events, [.failed(.keyStore), .failed(.keyStore), .failed(.keyStore)])
    }

    func test_the_log_of_an_accepted_sign_holds_the_path_and_authority_and_no_other_part_of_the_base() throws {
        let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
        let log = RecordingSignLog()
        let point = store.storedPoint!
        let b = base(for: point, authority: "127.0.0.1:8787", path: "/device/v1/release")
        XCTAssertEqual(service(store, log).sign(base: b).code, .ok)
        XCTAssertEqual(log.events, [.signed(path: "/device/v1/release", authority: "127.0.0.1:8787")])
        let text = String(describing: log.events)
        let digest = SignatureBase.contentDigest(of: Data("{}".utf8))
        for secretish in [DeviceID.deviceID(of: point), "AAAAAAAAAAAAAAAAAAAAAA", digest, String(now), "POST", "@"] {
            XCTAssertFalse(text.contains(secretish), secretish)
        }
    }

    func test_sign_signs_approvals_sign_and_sign_and_logs_only_path_and_authority() throws {
        let paths = ["/device/v1/approvals/sign", "/device/v1/sign"]
        for path in paths {
            let store = InMemoryKeyStore(key: P256.Signing.PrivateKey())
            let log = RecordingSignLog()
            let point = store.storedPoint!
            let b = base(for: point, path: path)
            let reply = service(store, log).sign(base: b)
            XCTAssertEqual(reply.code, .ok, path)
            let raw = try XCTUnwrap(reply.data, path)
            XCTAssertTrue(ECDSA.verify(raw: raw, message: b, publicKey: point), path)
            XCTAssertEqual(log.events, [.signed(path: path, authority: "approve-test.invalid")], path)
        }
    }

    func test_eight_concurrent_createKey_calls_create_exactly_one_key() {
        let store = InMemoryKeyStore()
        store.createDelay = 0.02
        let s = service(store)
        let lock = NSLock()
        var codes: [AgentCode] = []
        DispatchQueue.concurrentPerform(iterations: 8) { _ in
            let code = s.createKey().code
            lock.lock()
            codes.append(code)
            lock.unlock()
        }
        XCTAssertEqual(codes.count, 8)
        XCTAssertEqual(codes.filter { $0 == .ok }.count, 1)
        XCTAssertEqual(codes.filter { $0 == .keyExists }.count, 7)
        XCTAssertEqual(store.createCount, 1)
    }
}
