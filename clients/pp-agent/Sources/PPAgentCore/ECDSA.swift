// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation

/// Why a DER signature could not be converted.
public enum ECDSAError: Error, Equatable {
    case malformedDER
}

/// P-256 ECDSA helpers (PROTOCOL §9.1, plan D6): SecKey's X9.62 DER to raw r‖s, normalised to low-S.
public enum ECDSA {
    /// The P-256 group order n (`seprobe.swift:26-29`).
    static let n: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]
    /// (n − 1) / 2: a signature is low-S when s ≤ this (`seprobe.swift:30-33`).
    static let halfN: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
    ]

    /// The raw 64-byte r‖s of a DER signature, with s replaced by n − s when s > (n − 1) / 2. Throws on DER
    /// that is not exactly CryptoKit's canonical encoding (trailing bytes included), or an r or s of zero or
    /// not below n.
    public static func rawLowS(der: Data) throws -> Data {
        guard let sig = try? P256.Signing.ECDSASignature(derRepresentation: der),
              sig.derRepresentation == der
        else { throw ECDSAError.malformedDER }
        let raw = sig.rawRepresentation
        guard raw.count == 64 else { throw ECDSAError.malformedDER }
        let r = [UInt8](raw.prefix(32))
        let s = [UInt8](raw.suffix(32))
        guard inRange(r), inRange(s) else { throw ECDSAError.malformedDER }
        if isLowS(raw) { return raw }
        return Data(r) + Data(subtract(n, s))
    }

    /// `true` when `raw` is 64 bytes with 1 ≤ r < n and 1 ≤ s ≤ (n − 1) / 2.
    public static func isLowS(_ raw: Data) -> Bool {
        guard raw.count == 64 else { return false }
        let r = [UInt8](raw.prefix(32))
        let s = [UInt8](raw.suffix(32))
        return inRange(r) && inRange(s) && compare(s, halfN) <= 0
    }

    /// Verifies a raw r‖s signature over SHA-256(message) with a 65-byte X9.63 public key.
    public static func verify(raw: Data, message: Data, publicKey: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: raw)
        else { return false }
        return key.isValidSignature(sig, for: message)
    }

    // MARK: - 256-bit big-endian arithmetic

    /// 1 ≤ x < n.
    static func inRange(_ x: [UInt8]) -> Bool {
        x.contains { $0 != 0 } && compare(x, n) < 0
    }

    static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        for i in 0..<32 where a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        return 0
    }

    /// a − b for a ≥ b (`seprobe.swift:42-55`).
    static func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for i in stride(from: 31, through: 0, by: -1) {
            var d = Int(a[i]) - Int(b[i]) - borrow
            borrow = d < 0 ? 1 : 0
            if d < 0 { d += 256 }
            out[i] = UInt8(d)
        }
        return out
    }
}
