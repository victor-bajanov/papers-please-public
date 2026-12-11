// SPDX-License-Identifier: BUSL-1.1
//
// Integration check 9 (plan card I1; review §2.2, spike finding 5): an unentitled binary asks the keychain
// for the TEST agent's device key. Built by `swiftc` only (linker-signed ad hoc, no entitlement, no access
// group), so both queries must fail: by tag alone (the spike's form) with -25300 (errSecItemNotFound), and by
// tag plus the test access group with some non-zero status (the group is not this binary's to name).
//
// Prints exactly two lines, `tag-only <status>` and `with-group <status>`, and exits 0. It never prints a key,
// a reference or an attribute, and it changes nothing.
import Foundation
import Security

let tag = Data("dev.papers-please.pp-agent.test.device-key.v1".utf8)

func lookup(accessGroup: String?) -> OSStatus {
    var query: [CFString: Any] = [
        kSecClass: kSecClassKey,
        kSecAttrApplicationTag: tag,
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecUseDataProtectionKeychain: true,
        kSecReturnRef: true,
    ]
    if let accessGroup { query[kSecAttrAccessGroup] = accessGroup }
    var item: CFTypeRef?
    return SecItemCopyMatching(query as CFDictionary, &item)
}

print("tag-only \(lookup(accessGroup: nil))")
print("with-group \(lookup(accessGroup: "U8Q784665S.dev.papers-please.pp-agent.test"))")
