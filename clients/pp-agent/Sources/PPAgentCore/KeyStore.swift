// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Why a key store call failed.
public enum KeyStoreError: Error, Equatable {
    /// `createKey` found a key already present.
    case exists
    /// No key.
    case noKey
    /// More than one key matched (D36): a store never picks one.
    case ambiguous
    /// The keychain or the Enclave answered this status.
    case os(OSStatus)
    /// The stored key's public point could not be read as X9.63.
    case badPoint
}

/// The device key (D7). The app's implementation is the Secure Enclave keychain store; tests use an
/// in-memory fake. Only `AgentService.sign`, after validation, may call `signDER` (K3).
public protocol KeyStore: AnyObject {
    /// The 65-byte X9.63 point, or `nil` when there is no key.
    func publicKey() throws -> Data?
    /// Creates the key and returns its point; `.exists` if one is present.
    func createKey() throws -> Data
    /// An X9.62 DER ECDSA signature over SHA-256(message).
    func signDER(_ message: Data) throws -> Data
    /// Deletes the key; `false` if there was none.
    func deleteKey() throws -> Bool
}
