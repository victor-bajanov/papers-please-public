// SPDX-License-Identifier: BUSL-1.1
import Foundation
import XCTest

/// The shared `clients/pp/testdata` vectors, read relative to this file.
enum Vectors {
    static var testdata: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("../../../pp/testdata")
            .standardizedFileURL
    }

    static func json(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: testdata.appendingPathComponent(name))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    static func hex(_ s: String) throws -> Data {
        var out = Data()
        var chars = Array(s.utf8)
        guard chars.count % 2 == 0 else { throw VectorError.badHex }
        while !chars.isEmpty {
            guard let b = UInt8(String(decoding: chars.prefix(2), as: UTF8.self), radix: 16) else {
                throw VectorError.badHex
            }
            out.append(b)
            chars.removeFirst(2)
        }
        return out
    }

    /// The signing cases of `signature.json`, each joined with its key.
    struct SigningCase {
        let name: String
        let authority: String
        let path: String
        let body: Data
        let created: Int64
        let nonce: String
        let contentDigest: String
        let signatureBase: String
        /// The raw 64-byte r‖s of the `Signature` header.
        let signature: Data
        let privateKey: Data
        let publicKey: Data
        let deviceID: String
    }

    static func signingCases() throws -> [SigningCase] {
        let root = try json("signature.json")
        let keys = try XCTUnwrap(root["keys"] as? [[String: Any]])
        let cases = try XCTUnwrap(root["signing"] as? [[String: Any]])
        return try cases.map { c in
            let input = try XCTUnwrap(c["input"] as? [String: Any])
            let expect = try XCTUnwrap(c["expect"] as? [String: Any])
            let keyName = try XCTUnwrap(c["key"] as? String)
            let key = try XCTUnwrap(keys.first { $0["id"] as? String == keyName })
            let sigHeader = try XCTUnwrap(expect["signature"] as? String)
            let b64 = String(sigHeader.dropFirst("pp=:".count).dropLast(1))
            return SigningCase(
                name: try XCTUnwrap(c["name"] as? String),
                authority: try XCTUnwrap(input["authority"] as? String),
                path: try XCTUnwrap(input["path"] as? String),
                body: Data(try XCTUnwrap(input["bodyText"] as? String).utf8),
                created: try XCTUnwrap((input["created"] as? NSNumber)?.int64Value),
                nonce: try XCTUnwrap(input["nonce"] as? String),
                contentDigest: try XCTUnwrap(expect["contentDigest"] as? String),
                signatureBase: try XCTUnwrap(expect["signatureBase"] as? String),
                signature: try XCTUnwrap(Data(base64Encoded: b64)),
                privateKey: try hex(try XCTUnwrap(key["d"] as? String)),
                publicKey: try hex(try XCTUnwrap(key["publicKey"] as? String)),
                deviceID: try XCTUnwrap(key["deviceId"] as? String)
            )
        }
    }
}

enum VectorError: Error { case badHex }
