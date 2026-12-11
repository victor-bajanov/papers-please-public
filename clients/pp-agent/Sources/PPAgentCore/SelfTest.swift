// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// `pp-agent self-test` (plan §2.6; D25 as amended by code review 1): signs a base for `self-test.invalid`
/// (which no verifier serves) with the existing key through `AgentService.sign`, and verifies the reply. It
/// never creates a key: only the served agent's `createKey`, under `AgentService`'s lock, does, so a self-test
/// in a terminal cannot race it into two keys. With no key it fails with `noKey`. The signature is never part
/// of the output (K5).
public enum SelfTest {
    static let authority = "self-test.invalid"
    static let path = "/device/v1/approvals"

    /// `exit` 0 with the stdout line, or 1 with the stderr line. `nonce` is 16 random bytes.
    public static func run(service: AgentService, identity: AgentIdentity, now: Int64, nonce: Data)
        -> (exit: Int32, line: String)
    {
        guard nonce.count == 16 else { return failed(.failed) }
        let key = service.publicKey()
        guard key.code == .ok, let point = key.data else { return failed(key.code) }
        let deviceID = DeviceID.deviceID(of: point)
        let base = Data(SignatureBase.build(
            authority: authority, path: path, contentDigest: SignatureBase.contentDigest(of: Data("{}".utf8)),
            created: now, nonce: base64URL(nonce), keyID: deviceID
        ).utf8)
        let signed = service.sign(base: base)
        guard signed.code == .ok, let raw = signed.data else { return failed(signed.code) }
        guard ECDSA.verify(raw: raw, message: base, publicKey: point) else { return failed(.failed) }
        return (0, "pp-agent: self-test ok \(deviceID)")
    }

    /// A non-`ok` code names itself; `ok` without the expected data counts as `failed`.
    static func failed(_ code: AgentCode) -> (exit: Int32, line: String) {
        (1, "pp-agent: self-test failed (\((code == .ok ? AgentCode.failed : code).name))")
    }
}
