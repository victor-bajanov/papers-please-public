// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation

/// What an accepted base may be logged with (plan D6, K5): nothing else from the base.
public struct BaseSummary: Equatable {
    public let path: String
    public let authority: String

    public init(path: String, authority: String) {
        self.path = path
        self.authority = authority
    }
}

/// Why a base was refused: the first §2.4 rule that failed. Logged by name; the caller sees only `refused`.
public enum BaseRefusal: String, Error, Equatable, CaseIterable {
    case empty, tooLarge, notASCII, lineCount, method, authority, path, contentDigest, params, keyID, stale
}

/// The PROTOCOL §9.2 signature base, built (as `pp-sign`'s `signature_base` and `signature_params` do) and
/// validated against plan §2.4, so the agent signs only a base it has checked itself (K3).
public enum SignatureBase {
    /// The longest base accepted (D18).
    public static let maxBytes = 4096
    /// `|now − created|` may not exceed this.
    public static let windowSeconds: Int64 = 60

    /// The eight signed targets: every PROTOCOL §13.1 target but `hello` (D16: `hello` is never signed).
    static let paths: Set<String> = [
        "/device/v1/enrol",
        "/device/v1/enrol/status",
        "/device/v1/approvals",
        "/device/v1/approvals/get",
        "/device/v1/approvals/cancel",
        "/device/v1/approvals/sign",
        "/device/v1/release",
        "/device/v1/sign",
    ]

    static let components = #"("@method" "@authority" "@path" "content-digest")"#
    static let methodLine = #""@method": POST"#
    static let authorityPrefix = #""@authority": "#
    static let pathPrefix = #""@path": "#
    static let digestPrefix = #""content-digest": sha-256=:"#
    static let paramsPrefix = #""@signature-params": "# + components + ";created="
    static let paramsSuffix = #"";alg="ecdsa-p256-sha256";tag="papers-please-device-v1""#

    /// `sha-256=:<base64(SHA-256(body))>:` (RFC 9530).
    public static func contentDigest(of body: Data) -> String {
        "sha-256=:\(Data(SHA256.hash(data: body)).base64EncodedString()):"
    }

    /// The five-line base, LF-separated with no trailing LF, byte for byte as `pp-sign` builds it.
    public static func build(
        authority: String, path: String, contentDigest: String, created: Int64, nonce: String, keyID: String
    ) -> String {
        [
            methodLine,
            authorityPrefix + authority,
            pathPrefix + path,
            #""content-digest": "# + contentDigest,
            paramsPrefix + "\(created);nonce=\"\(nonce)\";keyid=\"\(keyID)" + paramsSuffix,
        ].joined(separator: "\n")
    }

    /// Plan §2.4, every rule in order; the first that fails is the refusal.
    public static func validate(_ base: Data, ownDeviceID: String, now: Int64) -> Result<BaseSummary, BaseRefusal> {
        // 1. Size.
        if base.isEmpty { return .failure(.empty) }
        if base.count > maxBytes { return .failure(.tooLarge) }
        // 2. LF and printable ASCII only.
        if !base.allSatisfy({ $0 == 0x0A || (0x20...0x7E).contains($0) }) { return .failure(.notASCII) }
        let text = String(decoding: base, as: UTF8.self)
        // 3. Exactly five lines (a trailing LF makes six).
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        if lines.count != 5 { return .failure(.lineCount) }
        // 4. Method.
        if lines[0] != methodLine { return .failure(.method) }
        // 5. Authority.
        guard lines[1].hasPrefix(authorityPrefix) else { return .failure(.authority) }
        let authority = String(lines[1].dropFirst(authorityPrefix.count))
        if !isCanonicalAuthority(authority) { return .failure(.authority) }
        // 6. Path.
        guard lines[2].hasPrefix(pathPrefix) else { return .failure(.path) }
        let path = String(lines[2].dropFirst(pathPrefix.count))
        if !paths.contains(path) { return .failure(.path) }
        // 7. Content digest.
        if !isContentDigestLine(lines[3]) { return .failure(.contentDigest) }
        // 8. Signature parameters.
        guard let (created, keyID) = parseParams(lines[4]) else { return .failure(.params) }
        // 9. Our own key.
        if keyID != ownDeviceID { return .failure(.keyID) }
        // 10. Fresh.
        let (delta, overflow) = now.subtractingReportingOverflow(created)
        if overflow || delta > windowSeconds || delta < -windowSeconds { return .failure(.stale) }
        return .success(BaseSummary(path: path, authority: authority))
    }

    // MARK: - Rules

    static let lowerDNS = Set("abcdefghijklmnopqrstuvwxyz0123456789-")
    static let digits = Set("0123456789")
    static let base64 = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    static let base64URL = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    /// The last character of base64 of 32 bytes: its low two bits are zero.
    static let last32 = Set("AEIMQUYcgkosw048")
    /// The last character of base64url of 16 bytes: its low four bits are zero.
    static let last16 = Set("AQgw")

    /// A lower-case DNS host (dotted IPv4 fits), with an optional port 1–65535 other than 443 and 80, without
    /// leading zeros. A bracketed IPv6 literal is refused (D17).
    static func isCanonicalAuthority(_ a: String) -> Bool {
        let parts = a.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return false }
        let host = parts[0]
        guard !host.isEmpty, host.count <= 253 else { return false }
        for label in host.split(separator: ".", omittingEmptySubsequences: false) {
            guard (1...63).contains(label.count),
                  label.allSatisfy({ lowerDNS.contains($0) }),
                  label.first != "-", label.last != "-"
            else { return false }
        }
        guard parts.count == 2 else { return true }
        let port = parts[1]
        guard (1...5).contains(port.count), port.allSatisfy({ digits.contains($0) }), port.first != "0",
              let value = Int(port), (1...65535).contains(value), value != 443, value != 80
        else { return false }
        return true
    }

    /// `"content-digest": sha-256=:` + 43 base64 characters (the last with two zero bits) + `=:`.
    static func isContentDigestLine(_ line: String) -> Bool {
        guard line.hasPrefix(digestPrefix), line.hasSuffix("=:") else { return false }
        let b64 = Array(line.dropFirst(digestPrefix.count).dropLast(2))
        guard b64.count == 43, let last = b64.last else { return false }
        return b64.dropLast().allSatisfy { base64.contains($0) } && last32.contains(last)
    }

    /// Rule 8: `created` and `keyid` from the one accepted shape, or `nil`.
    static func parseParams(_ line: String) -> (Int64, String)? {
        guard line.hasPrefix(paramsPrefix), line.hasSuffix(paramsSuffix) else { return nil }
        var rest = Substring(line.dropFirst(paramsPrefix.count).dropLast(paramsSuffix.count))
        // created=(0|[1-9][0-9]{0,14})
        let createdText = rest.prefix { digits.contains($0) }
        guard (1...15).contains(createdText.count),
              createdText == "0" || createdText.first != "0",
              let created = Int64(createdText)
        else { return nil }
        rest = rest.dropFirst(createdText.count)
        // ;nonce="[A-Za-z0-9_-]{21}[AQgw]"
        let noncePrefix = #";nonce=""#
        guard rest.hasPrefix(noncePrefix) else { return nil }
        rest = rest.dropFirst(noncePrefix.count)
        let nonce = Array(rest.prefix(22))
        guard nonce.count == 22, nonce.dropLast().allSatisfy({ base64URL.contains($0) }),
              let nonceLast = nonce.last, last16.contains(nonceLast)
        else { return nil }
        rest = rest.dropFirst(22)
        // ";keyid="ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]
        let keyPrefix = #"";keyid=""#
        guard rest.hasPrefix(keyPrefix) else { return nil }
        let keyID = rest.dropFirst(keyPrefix.count)
        guard keyID.hasPrefix("ppd_") else { return nil }
        let id = Array(keyID.dropFirst(4))
        guard id.count == 43, id.dropLast().allSatisfy({ base64URL.contains($0) }),
              let idLast = id.last, last32.contains(idLast)
        else { return nil }
        return (created, String(keyID))
    }
}
