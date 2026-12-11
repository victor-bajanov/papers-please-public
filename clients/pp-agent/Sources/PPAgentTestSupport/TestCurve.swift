// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Test-only P-256 constants and the s → n − s flip, written independently of `PPAgentCore.ECDSA` so a
/// mistake there does not hide here.
public enum TestCurve {
    /// The group order n (SEC 2 §2.4.2).
    public static let n = Data([
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ])

    /// (n − 1) / 2, the largest low s.
    public static var halfN: Data { shiftRight(minusOne(n)) }

    /// (n + 1) / 2, the smallest high s.
    public static var halfNPlusOne: Data { plusOne(halfN) }

    /// r‖s with s replaced by n − s.
    public static func flipS(_ raw: Data) -> Data {
        precondition(raw.count == 64)
        let s = [UInt8](raw.suffix(32))
        let nBytes = [UInt8](n)
        var out = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for i in (0..<32).reversed() {
            let d = Int(nBytes[i]) - Int(s[i]) - borrow
            out[i] = UInt8((d + 256) % 256)
            borrow = d < 0 ? 1 : 0
        }
        return raw.prefix(32) + Data(out)
    }

    static func minusOne(_ x: Data) -> Data {
        var b = [UInt8](x)
        var i = b.count - 1
        while b[i] == 0 { b[i] = 0xFF; i -= 1 }
        b[i] -= 1
        return Data(b)
    }

    static func plusOne(_ x: Data) -> Data {
        var b = [UInt8](x)
        var i = b.count - 1
        while b[i] == 0xFF { b[i] = 0; i -= 1 }
        b[i] += 1
        return Data(b)
    }

    static func shiftRight(_ x: Data) -> Data {
        var out = [UInt8](repeating: 0, count: x.count)
        var carry: UInt8 = 0
        for (i, byte) in x.enumerated() {
            out[i] = (byte >> 1) | (carry << 7)
            carry = byte & 1
        }
        return Data(out)
    }
}
