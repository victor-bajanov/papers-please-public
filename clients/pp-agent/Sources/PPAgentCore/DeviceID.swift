// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation

/// The device id and fingerprint of PROTOCOL §5, over the 65-byte X9.63 point.
public enum DeviceID {
    /// `ppd_` followed by base64url, without padding, of SHA-256(point).
    public static func deviceID(of point: Data) -> String {
        "ppd_" + base64URL(Data(SHA256.hash(data: point)))
    }

    /// The first 10 bytes of SHA-256(point), upper-case hex, five groups of four joined by `-`.
    public static func fingerprint(of point: Data) -> String {
        let hex = SHA256.hash(data: point).prefix(10).map { String(format: "%02X", $0) }.joined()
        var groups: [String] = []
        var rest = Substring(hex)
        while !rest.isEmpty {
            groups.append(String(rest.prefix(4)))
            rest = rest.dropFirst(4)
        }
        return groups.joined(separator: "-")
    }
}

/// Base64url without padding (RFC 4648 §5).
func base64URL(_ data: Data) -> String {
    var s = data.base64EncodedString()
    s = s.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    while s.hasSuffix("=") { s.removeLast() }
    return s
}
