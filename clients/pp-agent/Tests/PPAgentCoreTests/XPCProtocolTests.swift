// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class XPCProtocolTests: XCTestCase {
    func test_the_protocol_is_named_PPAgentXPC_and_its_selectors_are_the_plan_selectors() {
        XCTAssertEqual(NSStringFromProtocol(PPAgentXPC.self), "PPAgentXPC")
        XCTAssertEqual(NSStringFromSelector(#selector(PPAgentXPC.publicKey(reply:))), "publicKeyWithReply:")
        XCTAssertEqual(NSStringFromSelector(#selector(PPAgentXPC.createKey(reply:))), "createKeyWithReply:")
        XCTAssertEqual(NSStringFromSelector(#selector(PPAgentXPC.sign(base:reply:))), "signBase:withReply:")
        XCTAssertTrue(AgentXPCEndpoint.self.conforms(to: PPAgentXPC.self))
    }

    func test_AgentCode_raw_values_are_0_to_4() {
        let codes: [(AgentCode, Int)] = [(.ok, 0), (.noKey, 1), (.keyExists, 2), (.refused, 3), (.failed, 4)]
        XCTAssertEqual(codes.count, 5)
        for (code, raw) in codes {
            XCTAssertEqual(code.rawValue, raw)
            XCTAssertEqual(AgentCode(rawValue: raw), code)
        }
        XCTAssertNil(AgentCode(rawValue: 5))
        XCTAssertNil(AgentCode(rawValue: -1))
        XCTAssertEqual(codes.map { $0.0.name }, ["ok", "noKey", "keyExists", "refused", "failed"])
    }

    func test_the_endpoint_replies_with_the_service_reply_and_its_raw_code() throws {
        let store = InMemoryKeyStore()
        let service = AgentService(store: store, identity: AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!,
                                   now: { 0 }, log: RecordingSignLog())
        let endpoint = AgentXPCEndpoint(service: service)
        var got: [(Data?, Int)] = []
        endpoint.publicKey { got.append(($0, $1)) }
        endpoint.createKey { got.append(($0, $1)) }
        endpoint.sign(base: Data("x".utf8)) { got.append(($0, $1)) }
        XCTAssertEqual(got.count, 3)
        XCTAssertNil(got[0].0)
        XCTAssertEqual(got[0].1, 1)
        XCTAssertEqual(got[1].0, store.storedPoint)
        XCTAssertEqual(got[1].1, 0)
        XCTAssertNil(got[2].0)
        XCTAssertEqual(got[2].1, 3)
    }

    /// A test-only delegate with no code-signing requirement (D32): it proves the interface encodes the
    /// `Data`/`Int` replies, not the caller check (A2 and I1 cover that).
    final class OpenDelegate: NSObject, NSXPCListenerDelegate {
        let endpoint: AgentXPCEndpoint
        init(endpoint: AgentXPCEndpoint) { self.endpoint = endpoint }
        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            c.exportedInterface = NSXPCInterface(with: PPAgentXPC.self)
            c.exportedObject = endpoint
            c.resume()
            return true
        }
    }

    func call(_ proxy: PPAgentXPC, _ body: (PPAgentXPC, @escaping (Data?, Int) -> Void) -> Void) -> (Data?, Int)? {
        let done = expectation(description: "reply")
        var result: (Data?, Int)?
        body(proxy) { data, code in
            result = (data, code)
            done.fulfill()
        }
        wait(for: [done], timeout: 5)
        return result
    }

    func test_an_in_process_round_trip_over_an_anonymous_listener_returns_each_endpoint_reply_unchanged() throws {
        let store = InMemoryKeyStore()
        let now: Int64 = 1_795_510_800
        let service = AgentService(store: store, identity: AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!,
                                   now: { now }, log: RecordingSignLog())
        let delegate = OpenDelegate(endpoint: AgentXPCEndpoint(service: service))
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate() }

        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: PPAgentXPC.self)
        connection.resume()
        defer { connection.invalidate() }
        let failed = expectation(description: "no connection error")
        failed.isInverted = true
        let proxy = try XCTUnwrap(connection.remoteObjectProxyWithErrorHandler { _ in failed.fulfill() } as? PPAgentXPC)

        let noKey = try XCTUnwrap(call(proxy) { $0.publicKey(reply: $1) })
        XCTAssertNil(noKey.0)
        XCTAssertEqual(noKey.1, AgentCode.noKey.rawValue)

        let created = try XCTUnwrap(call(proxy) { $0.createKey(reply: $1) })
        XCTAssertEqual(created.1, AgentCode.ok.rawValue)
        let point = try XCTUnwrap(created.0)
        XCTAssertEqual(point, store.storedPoint)

        let exists = try XCTUnwrap(call(proxy) { $0.createKey(reply: $1) })
        XCTAssertNil(exists.0)
        XCTAssertEqual(exists.1, AgentCode.keyExists.rawValue)

        let base = Data(SignatureBase.build(
            authority: "approve-test.invalid", path: "/device/v1/approvals",
            contentDigest: SignatureBase.contentDigest(of: Data("{}".utf8)), created: now,
            nonce: "AAAAAAAAAAAAAAAAAAAAAA", keyID: DeviceID.deviceID(of: point)
        ).utf8)
        let signed = try XCTUnwrap(call(proxy) { $0.sign(base: base, reply: $1) })
        XCTAssertEqual(signed.1, AgentCode.ok.rawValue)
        let raw = try XCTUnwrap(signed.0)
        XCTAssertEqual(raw.count, 64)
        XCTAssertTrue(ECDSA.verify(raw: raw, message: base, publicKey: point))

        let refused = try XCTUnwrap(call(proxy) { $0.sign(base: Data("nope".utf8), reply: $1) })
        XCTAssertNil(refused.0)
        XCTAssertEqual(refused.1, AgentCode.refused.rawValue)

        wait(for: [failed], timeout: 0.1)
    }
}
