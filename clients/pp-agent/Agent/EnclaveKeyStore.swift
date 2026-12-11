// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore
import Security

/// The device key in the Secure Enclave, in the identity's keychain access group (plan D7, D36, U1). The only
/// code in the agent that calls the keychain. It works only inside the signed app, so it is covered by the
/// static `ShellSourceTests` and by the signed integration run (I1 checks 5-9), not by `swift test`.
final class EnclaveKeyStore: KeyStore {
    let identity: AgentIdentity

    init(identity: AgentIdentity) {
        self.identity = identity
    }

    func publicKey() throws -> Data? {
        guard let key = try lookup() else { return nil }
        return try point(of: key)
    }

    /// After first unlock, this device only, `.privateKeyUsage` only (U1): no user presence, no biometry.
    func createKey() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error
        ) else { throw Self.failure(error) }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccessGroup: identity.accessGroup,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: identity.keyTag,
                kSecAttrAccessControl: access,
            ] as [CFString: Any],
        ]
        guard try lookup() == nil else { throw KeyStoreError.exists }
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw Self.failure(error) }
        return try point(of: key)
    }

    /// Called only by `AgentService.sign`, after the base validated (K3).
    func signDER(_ message: Data) throws -> Data {
        guard let key = try lookup() else { throw KeyStoreError.noKey }
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error
        ) else { throw Self.failure(error) }
        return der as Data
    }

    func deleteKey() throws -> Bool {
        let status = SecItemDelete(scoped([:]))
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw KeyStoreError.os(status)
        }
    }

    // MARK: -

    /// Every keychain query (D7): the key class, the data-protection keychain, the identity's access group and
    /// its tag. They are written last, so no entry a caller passes can widen the query.
    private func scoped(_ query: [CFString: Any]) -> CFDictionary {
        var query = query
        query[kSecClass] = kSecClassKey
        query[kSecUseDataProtectionKeychain] = true
        query[kSecAttrAccessGroup] = identity.accessGroup
        query[kSecAttrApplicationTag] = identity.keyTag
        return query as CFDictionary
    }

    /// The Enclave private key, `nil` when there is none, `.ambiguous` when more than one matches (D36).
    private func lookup() throws -> SecKey? {
        var result: CFTypeRef?
        let status = SecItemCopyMatching(scoped([
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecMatchLimit: kSecMatchLimitAll,
            kSecReturnRef: true,
        ]), &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeyStoreError.os(status) }
        guard let keys = result as? [SecKey] else { throw KeyStoreError.os(errSecInternalError) }
        guard keys.count <= 1 else { throw KeyStoreError.ambiguous }
        return keys.first
    }

    /// The 65-byte X9.63 public point.
    private func point(of key: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw KeyStoreError.badPoint }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?, data.count == 65 else {
            error?.release()
            throw KeyStoreError.badPoint
        }
        return data
    }

    /// The `CFError`'s code as an `OSStatus` (no message: K5).
    private static func failure(_ error: Unmanaged<CFError>?) -> KeyStoreError {
        guard let error else { return .os(errSecInternalError) }
        return .os(OSStatus(truncatingIfNeeded: CFErrorGetCode(error.takeRetainedValue())))
    }
}
