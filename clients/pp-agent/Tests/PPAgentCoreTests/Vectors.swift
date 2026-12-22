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

    /// The signed request of a `wire/<name>.json` vector: what `pp-sign` put in the base, and the `Signature` it
    /// sent, with the signing key's public point.
    struct WireRequest {
        let name: String
        let authority: String
        let path: String
        let body: Data
        let contentDigest: String
        let created: Int64
        let nonce: String
        let keyID: String
        let now: Int64
        /// The raw 64-byte r‖s of the `signature` header.
        let signature: Data
        let publicKey: Data
    }

    /// The text between `open` and the next `close` after it in `s`.
    static func between(_ s: String, _ open: String, _ close: String) throws -> String {
        let start = try XCTUnwrap(s.range(of: open), "no \(open)").upperBound
        let end = try XCTUnwrap(s.range(of: close, range: start..<s.endIndex), "no \(close)").lowerBound
        return String(s[start..<end])
    }

    static func wireRequest(_ name: String) throws -> WireRequest {
        let root = try json("wire/\(name).json")
        let request = try XCTUnwrap(root["request"] as? [String: Any])
        let headers = try XCTUnwrap(request["headers"] as? [String: Any])
        let url = try XCTUnwrap(URLComponents(string: try XCTUnwrap(request["url"] as? String)))
        let host = try XCTUnwrap(url.host)
        let input = try XCTUnwrap(headers["signature-input"] as? String)
        let sigHeader = try XCTUnwrap(headers["signature"] as? String)
        let keyName = try XCTUnwrap(root["signedBy"] as? String)
        let keys = try XCTUnwrap(try json("signature.json")["keys"] as? [[String: Any]])
        let key = try XCTUnwrap(keys.first { $0["id"] as? String == keyName })
        return WireRequest(
            name: name,
            authority: url.port.map { "\(host):\($0)" } ?? host,
            path: url.percentEncodedPath,
            body: Data(try XCTUnwrap(request["bodyText"] as? String).utf8),
            contentDigest: try XCTUnwrap(headers["content-digest"] as? String),
            created: try XCTUnwrap(Int64(try between(input, ";created=", ";"))),
            nonce: try between(input, ";nonce=\"", "\""),
            keyID: try between(input, ";keyid=\"", "\""),
            now: try XCTUnwrap((root["now"] as? NSNumber)?.int64Value),
            signature: try XCTUnwrap(Data(base64Encoded: try between(sigHeader, "pp=:", ":"))),
            publicKey: try hex(try XCTUnwrap(key["publicKey"] as? String))
        )
    }
}

enum VectorError: Error { case badHex }
