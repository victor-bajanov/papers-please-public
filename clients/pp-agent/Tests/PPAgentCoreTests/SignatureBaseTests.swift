// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import XCTest

final class SignatureBaseTests: XCTestCase {
    func validate(_ base: String, _ ownDeviceID: String, _ now: Int64) -> Result<BaseSummary, BaseRefusal> {
        SignatureBase.validate(Data(base.utf8), ownDeviceID: ownDeviceID, now: now)
    }

    func test_each_signature_json_signing_vectors_base_is_accepted_at_its_created_time_for_its_keys_device_id() throws {
        let cases = try Vectors.signingCases()
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            let result = validate(c.signatureBase, c.deviceID, c.created)
            XCTAssertEqual(result, .success(BaseSummary(path: c.path, authority: c.authority)), c.name)
        }
    }

    func test_build_reproduces_each_vectors_signatureBase_byte_for_byte() throws {
        let cases = try Vectors.signingCases()
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            XCTAssertEqual(SignatureBase.contentDigest(of: c.body), c.contentDigest, c.name)
            let built = SignatureBase.build(
                authority: c.authority, path: c.path, contentDigest: SignatureBase.contentDigest(of: c.body),
                created: c.created, nonce: c.nonce, keyID: c.deviceID
            )
            XCTAssertEqual(Data(built.utf8), Data(c.signatureBase.utf8), c.name)
        }
    }

    func test_created_at_exactly_now_minus_60_and_now_plus_60_is_accepted() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let ok = Result<BaseSummary, BaseRefusal>.success(BaseSummary(path: c.path, authority: c.authority))
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, c.created + 60), ok)
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, c.created - 60), ok)
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, c.created + 61), .failure(.stale))
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, c.created - 61), .failure(.stale))
    }

    func test_each_rule_refuses_its_own_mutation_with_its_reason() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let base = c.signatureBase
        let other = "ppd_iALQrboSgVbhVDwXPGk6ETpeXP4q2uGd_nb5re5rs5A"
        XCTAssertNotEqual(other, c.deviceID)
        let digest = c.contentDigest
        let mutations: [(String, String, Int64, BaseRefusal)] = [
            ("empty", "", c.created, .empty),
            ("4097 bytes", String(repeating: "a", count: 4097), c.created, .tooLarge),
            ("non-ASCII", base.replacingOccurrences(of: "approve-test", with: "apprové-test"), c.created, .notASCII),
            ("CR", base.replacingOccurrences(of: "POST\n", with: "POST\r\n"), c.created, .notASCII),
            ("4 lines", base.components(separatedBy: "\n").prefix(4).joined(separator: "\n"), c.created, .lineCount),
            ("6 lines", base + "\n", c.created, .lineCount),
            ("GET", base.replacingOccurrences(of: ": POST", with: ": GET"), c.created, .method),
            ("upper-case host", base.replacingOccurrences(of: "approve-test.invalid", with: "Approve-test.invalid"), c.created, .authority),
            (":443", base.replacingOccurrences(of: "approve-test.invalid", with: "approve-test.invalid:443"), c.created, .authority),
            ("[::1]", base.replacingOccurrences(of: "approve-test.invalid", with: "[::1]"), c.created, .authority),
            ("hello", base.replacingOccurrences(of: "/device/v1/approvals/get", with: "/device/v1/hello"), c.created, .path),
            ("digest short", base.replacingOccurrences(of: digest, with: digest.replacingOccurrences(of: "kn", with: "k")), c.created, .contentDigest),
            ("alg swapped", base.replacingOccurrences(of: "ecdsa-p256-sha256", with: "ecdsa-p384-sha384"), c.created, .params),
            ("another device id", base.replacingOccurrences(of: c.deviceID, with: other), c.created, .keyID),
            ("created now + 61", base, c.created - 61, .stale),
        ]
        XCTAssertEqual(mutations.count, 15)
        for (name, mutated, now, reason) in mutations {
            if name != "created now + 61" { XCTAssertNotEqual(mutated, base, name) }
            XCTAssertEqual(validate(mutated, c.deviceID, now), .failure(reason), name)
        }
    }

    func test_more_mutations_are_refused_by_the_rule_they_break() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let base = c.signatureBase
        func host(_ h: String) -> String { base.replacingOccurrences(of: "approve-test.invalid", with: h) }
        let label63 = String(repeating: "a", count: 63)
        let host253 = [label63, label63, label63, String(repeating: "b", count: 61)].joined(separator: ".")
        XCTAssertEqual(host253.count, 253)
        let accepted = [
            host("127.0.0.1:8787"), host("a"), host("x-1.example"), host("approve-test.invalid:1"),
            host("approve-test.invalid:65535"), host(host253), host(label63 + ".x"),
        ]
        XCTAssertEqual(accepted.count, 7)
        for b in accepted {
            guard case .success = validate(b, c.deviceID, c.created) else {
                XCTFail("refused: \(b.prefix(80))")
                continue
            }
        }
        let refused: [(String, BaseRefusal)] = [
            (base.replacingOccurrences(of: "POST", with: "POST\u{0}"), .notASCII),
            (base.replacingOccurrences(of: "POST", with: "POST\t"), .notASCII),
            (base.replacingOccurrences(of: "\"@method\": POST", with: "\"@method\":  POST"), .method),
            (base.replacingOccurrences(of: "\"@method\": POST", with: "\"@method\": post"), .method),
            (host("approve-test.invalid:80"), .authority),
            (host("approve-test.invalid:0"), .authority),
            (host("approve-test.invalid:08787"), .authority),
            (host("approve-test.invalid:65536"), .authority),
            (host("approve-test.invalid:123456"), .authority),
            (host("approve-test.invalid:"), .authority),
            (host("approve-test.invalid:1:2"), .authority),
            (host("approve-test.invalid."), .authority),
            (host("approve-test..invalid"), .authority),
            (host("-approve.invalid"), .authority),
            (host("approve-.invalid"), .authority),
            (host("approve_test.invalid"), .authority),
            (host(label63 + "a.x"), .authority),
            (host(host253 + "b"), .authority),
            (host(""), .authority),
            (host("user@approve-test.invalid"), .authority),
            (host("[::1]:8787"), .authority),
            (base.replacingOccurrences(of: "\"@authority\": ", with: "\"@authority\":"), .authority),
            (base.replacingOccurrences(of: "/device/v1/approvals/get", with: "/device/v1/approvals/get/"), .path),
            (base.replacingOccurrences(of: "/device/v1/approvals/get", with: "/device/v1/approvals/get?x=1"), .path),
            (base.replacingOccurrences(of: "/device/v1/approvals/get", with: "/Device/v1/approvals/get"), .path),
            (base.replacingOccurrences(of: "=:\n", with: ":\n"), .contentDigest),
            (base.replacingOccurrences(of: "sha-256=:kn", with: "sha-512=:kn"), .contentDigest),
            (base.replacingOccurrences(of: "BOA=:", with: "BOB=:"), .contentDigest),
            (base.replacingOccurrences(of: "\"content-digest\": ", with: "\"Content-Digest\": "), .contentDigest),
            (base.replacingOccurrences(of: "created=1795510800", with: "created=01795510800"), .params),
            (base.replacingOccurrences(of: "created=1795510800", with: "created=-1795510800"), .params),
            (base.replacingOccurrences(of: "created=1795510800", with: "created=1795510800000000"), .params),
            (base.replacingOccurrences(of: "5JFzlB3uGmXnN4tfaoZR7A", with: "5JFzlB3uGmXnN4tfaoZR7B"), .params),
            (base.replacingOccurrences(of: "5JFzlB3uGmXnN4tfaoZR7A", with: "5JFzlB3uGmXnN4tfaoZR7"), .params),
            (base.replacingOccurrences(of: "5JFzlB3uGmXnN4tfaoZR7A", with: "5JFzlB3uGmXnN4tfaoZ+7A"), .params),
            (base.replacingOccurrences(of: c.deviceID, with: c.deviceID + "A"), .params),
            (base.replacingOccurrences(of: "ppd_", with: "ppx_"), .params),
            (base.replacingOccurrences(of: "tag=\"papers-please-device-v1\"", with: "tag=\"papers-please-device-v1\";x=1"), .params),
            (base.replacingOccurrences(of: "\"content-digest\");", with: "\"content-digest\" \"x\");"), .params),
            (base.replacingOccurrences(of: ";nonce=", with: "; nonce="), .params),
        ]
        XCTAssertEqual(refused.count, 40)
        for (b, reason) in refused {
            XCTAssertNotEqual(b, base)
            XCTAssertEqual(validate(b, c.deviceID, c.created), .failure(reason), b)
        }
    }

    func pathBase(_ c: Vectors.SigningCase, _ path: String) -> String {
        SignatureBase.build(
            authority: c.authority, path: path, contentDigest: c.contentDigest, created: c.created, nonce: c.nonce,
            keyID: c.deviceID
        )
    }

    func test_each_of_the_eight_signed_targets_is_accepted_and_hello_is_refused() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let signed = [
            "/device/v1/enrol",
            "/device/v1/enrol/status",
            "/device/v1/approvals",
            "/device/v1/approvals/get",
            "/device/v1/approvals/cancel",
            "/device/v1/approvals/sign",
            "/device/v1/release",
            "/device/v1/sign",
        ]
        XCTAssertEqual(signed.count, 8)
        for path in signed {
            XCTAssertEqual(
                validate(pathBase(c, path), c.deviceID, c.created),
                .success(BaseSummary(path: path, authority: c.authority)), path
            )
        }
        XCTAssertEqual(validate(pathBase(c, "/device/v1/hello"), c.deviceID, c.created), .failure(.path))
    }

    func test_the_approvals_sign_and_sign_wire_vectors_rebuild_to_bases_the_agent_accepts() throws {
        let vectors = try ["approvals-sign", "sign"].map(Vectors.wireRequest)
        XCTAssertEqual(vectors.map(\.path), ["/device/v1/approvals/sign", "/device/v1/sign"])
        for v in vectors {
            XCTAssertEqual(v.keyID, DeviceID.deviceID(of: v.publicKey), v.name)
            XCTAssertEqual(SignatureBase.contentDigest(of: v.body), v.contentDigest, v.name)
            let base = SignatureBase.build(
                authority: v.authority, path: v.path, contentDigest: v.contentDigest, created: v.created,
                nonce: v.nonce, keyID: v.keyID
            )
            XCTAssertEqual(
                validate(base, v.keyID, v.now), .success(BaseSummary(path: v.path, authority: v.authority)), v.name
            )
            XCTAssertEqual(v.signature.count, 64, v.name)
            XCTAssertTrue(ECDSA.verify(raw: v.signature, message: Data(base.utf8), publicKey: v.publicKey), v.name)
        }
    }

    func test_decorated_forms_of_the_new_targets_are_refused_by_the_path_rule() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let decorated = [
            "/device/v1/sign/",
            "/device/v1/sign?",
            "/device/v1/approvals/sign?x",
            "/device/v1/approvals/sign/",
            "/device/v1//sign",
            "//device/v1/sign",
            "/device/v1/approvals//sign",
            "/device/v1/SIGN",
            "/device/v1/Sign",
            "/device/v1/approvals/SIGN",
            "/Device/v1/approvals/sign",
            "/device/v1/%73ign",
            "/device/v1/approvals/%73ign",
            "/device/v1/approvals%2Fsign",
            "/device/v1/sign ",
            " /device/v1/sign",
            "/device/v1/approvals/sign ",
            "/device/v1/signs",
            "/device/v1/sig",
            "/device/v1/approval/sign",
            "/device/v1/sign/../release",
            "/device/v1/approvals/sign#f",
        ]
        XCTAssertEqual(decorated.count, 22)
        XCTAssertEqual(Set(decorated).count, 22)
        for path in decorated {
            XCTAssertEqual(validate(pathBase(c, path), c.deviceID, c.created), .failure(.path), "[\(path)]")
        }
    }

    func test_extreme_clocks_are_stale_without_trapping() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, Int64.min), .failure(.stale))
        XCTAssertEqual(validate(c.signatureBase, c.deviceID, Int64.max), .failure(.stale))
    }
}
