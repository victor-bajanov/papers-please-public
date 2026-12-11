// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class ECDSATests: XCTestCase {
    func der(_ raw: Data) throws -> Data {
        try P256.Signing.ECDSASignature(rawRepresentation: raw).derRepresentation
    }

    func test_a_CryptoKit_DER_signature_converts_to_its_raw_representation() throws {
        let cases = try Vectors.signingCases()
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            // The vector signatures are low-S already (PROTOCOL §9.1).
            XCTAssertTrue(ECDSA.isLowS(c.signature), c.name)
            XCTAssertEqual(try ECDSA.rawLowS(der: try der(c.signature)), c.signature, c.name)
        }
        // And a fresh CryptoKit signature.
        let key = P256.Signing.PrivateKey()
        let message = Data("papers-please".utf8)
        let sig = try key.signature(for: message)
        let raw = try ECDSA.rawLowS(der: sig.derRepresentation)
        XCTAssertEqual(raw.count, 64)
        XCTAssertEqual(raw.prefix(32), sig.rawRepresentation.prefix(32))
        XCTAssertTrue(ECDSA.isLowS(raw))
        XCTAssertTrue(ECDSA.verify(raw: raw, message: message, publicKey: key.publicKey.x963Representation))
    }

    func test_a_high_S_DER_signature_becomes_n_minus_s_and_still_verifies() throws {
        let cases = try Vectors.signingCases()
        XCTAssertEqual(cases.count, 3)
        for c in cases {
            let high = TestCurve.flipS(c.signature)
            XCTAssertFalse(ECDSA.isLowS(high), c.name)
            // CryptoKit accepts either form; the agent must not reply with the high one.
            XCTAssertTrue(ECDSA.verify(raw: high, message: Data(c.signatureBase.utf8), publicKey: c.publicKey))
            let normalised = try ECDSA.rawLowS(der: try der(high))
            XCTAssertEqual(normalised, c.signature, c.name)
            XCTAssertTrue(ECDSA.verify(raw: normalised, message: Data(c.signatureBase.utf8), publicKey: c.publicKey))
        }
    }

    func test_a_low_S_signature_is_unchanged() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        XCTAssertEqual(try ECDSA.rawLowS(der: try der(c.signature)), c.signature)
        // s = (n − 1) / 2 is the largest low s; s = (n + 1) / 2 is the smallest high one.
        let r = c.signature.prefix(32)
        XCTAssertTrue(ECDSA.isLowS(r + TestCurve.halfN))
        XCTAssertFalse(ECDSA.isLowS(r + TestCurve.halfNPlusOne))
        XCTAssertEqual(try ECDSA.rawLowS(der: try der(r + TestCurve.halfN)), r + TestCurve.halfN)
        XCTAssertEqual(try ECDSA.rawLowS(der: try der(r + TestCurve.halfNPlusOne)), r + TestCurve.halfN)
    }

    func test_isLowS_also_requires_r_and_s_in_range() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let r = c.signature.prefix(32)
        let s = c.signature.suffix(32)
        let zero = Data(count: 32)
        let outOfRange: [(String, Data)] = [
            ("s = 0", r + zero),
            ("r = 0", zero + s),
            ("r = n", TestCurve.n + s),
            ("r = 0xff..ff", Data(repeating: 0xFF, count: 32) + s),
        ]
        XCTAssertEqual(outOfRange.count, 4)
        for (name, raw) in outOfRange {
            XCTAssertFalse(ECDSA.isLowS(raw), name)
        }
        XCTAssertTrue(ECDSA.isLowS(c.signature))
        XCTAssertTrue(ECDSA.isLowS(r + TestCurve.halfN))
    }

    func test_DER_with_trailing_bytes_or_r_zero_throws() throws {
        let c = try XCTUnwrap(Vectors.signingCases().first)
        let good = try der(c.signature)
        var rZero = Data([0x30, 0x25, 0x02, 0x01, 0x00, 0x02, 0x20])
        rZero.append(c.signature.suffix(32))
        // s with its top bit set would need a leading zero; the vector's s does not.
        XCTAssertLessThan(c.signature[32], 0x80)
        // CryptoKit itself accepts r = 0 (seen under a reverted mutation of the range check); it refuses s = n.
        XCTAssertLessThan(c.signature[0], 0x80)
        var sN = Data([0x30, 0x46, 0x02, 0x20])
        sN.append(c.signature.prefix(32))
        sN.append(contentsOf: [0x02, 0x21, 0x00])
        sN.append(TestCurve.n)
        let malformed: [(String, Data)] = [
            ("trailing byte", good + Data([0x00])),
            ("trailing bytes", good + Data([0x30, 0x00])),
            ("r = 0", rZero),
            ("s = n", sN),
            ("empty", Data()),
            ("raw instead of DER", c.signature),
            ("truncated", good.dropLast()),
        ]
        XCTAssertEqual(malformed.count, 7)
        for (name, bytes) in malformed {
            XCTAssertThrowsError(try ECDSA.rawLowS(der: bytes), name)
        }
    }

    func test_verify_refuses_another_key_and_another_message() throws {
        let cases = try Vectors.signingCases()
        let c = cases[0]
        let message = Data(c.signatureBase.utf8)
        XCTAssertTrue(ECDSA.verify(raw: c.signature, message: message, publicKey: c.publicKey))
        XCTAssertFalse(ECDSA.verify(raw: c.signature, message: message, publicKey: cases[2].publicKey))
        XCTAssertFalse(ECDSA.verify(raw: c.signature, message: message + Data([0x20]), publicKey: c.publicKey))
        XCTAssertFalse(ECDSA.verify(raw: c.signature.dropLast(), message: message, publicKey: c.publicKey))
        XCTAssertFalse(ECDSA.verify(raw: c.signature, message: message, publicKey: c.publicKey.dropLast()))
        XCTAssertFalse(ECDSA.verify(raw: Data(count: 64), message: message, publicKey: c.publicKey))
    }
}
