// SPDX-License-Identifier: BUSL-1.1
import CryptoKit
import Foundation
import PPAgentCore

/// A software `KeyStore` for tests (D30): never part of the `PPAgentCore` product. It is deliberately not
/// thread-safe, so `AgentService`'s lock is what keeps concurrent calls correct.
public final class InMemoryKeyStore: KeyStore {
    /// What `signDER` returns.
    public enum SignMode {
        /// CryptoKit's DER signature.
        case normal
        /// The same signature with s replaced by n − s whenever s is low.
        case highS
        /// A valid signature by another key.
        case otherKey
        /// Bytes that are not DER.
        case garbage
        /// Throws `.os(-25293)`.
        case throwing
    }

    public private(set) var key: P256.Signing.PrivateKey?
    public var signMode: SignMode = .normal
    /// Thrown by `publicKey()` when set.
    public var publicKeyError: KeyStoreError?
    /// Thrown by `createKey()` when set.
    public var createError: KeyStoreError?
    /// Returned by `publicKey()` instead of the real point when set.
    public var pointOverride: Data?
    /// Seconds `createKey()` sleeps between its check and its write, to widen races.
    public var createDelay: TimeInterval = 0
    public private(set) var createCount = 0
    public private(set) var signDERCount = 0
    public private(set) var deleteCount = 0
    /// The message of the last `signDER` call, and the DER it returned.
    public private(set) var lastSignedMessage: Data?
    public private(set) var lastSignature: Data?

    public init(key: P256.Signing.PrivateKey? = nil) {
        self.key = key
    }

    /// The real key's point, ignoring `pointOverride`.
    public var storedPoint: Data? { key?.publicKey.x963Representation }

    public func publicKey() throws -> Data? {
        if let publicKeyError { throw publicKeyError }
        if let pointOverride { return pointOverride }
        return storedPoint
    }

    public func createKey() throws -> Data {
        if let createError { throw createError }
        let present = key != nil
        if createDelay > 0 { Thread.sleep(forTimeInterval: createDelay) }
        if present { throw KeyStoreError.exists }
        let new = P256.Signing.PrivateKey()
        key = new
        createCount += 1
        return new.publicKey.x963Representation
    }

    public func signDER(_ message: Data) throws -> Data {
        signDERCount += 1
        lastSignedMessage = message
        let der = try makeDER(message)
        lastSignature = der
        return der
    }

    func makeDER(_ message: Data) throws -> Data {
        guard let key else { throw KeyStoreError.noKey }
        switch signMode {
        case .normal:
            return try key.signature(for: message).derRepresentation
        case .highS:
            let raw = try key.signature(for: message).rawRepresentation
            let high = raw.suffix(32).lexicographicallyPrecedes(TestCurve.halfNPlusOne) ? TestCurve.flipS(raw) : raw
            return try P256.Signing.ECDSASignature(rawRepresentation: high).derRepresentation
        case .otherKey:
            return try P256.Signing.PrivateKey().signature(for: message).derRepresentation
        case .garbage:
            return Data("not a signature".utf8)
        case .throwing:
            throw KeyStoreError.os(-25293)
        }
    }

    public func deleteKey() throws -> Bool {
        deleteCount += 1
        defer { key = nil }
        return key != nil
    }
}
