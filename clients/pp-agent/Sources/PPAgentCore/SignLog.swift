// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Where signing failed after a base was accepted.
public enum SignFailureStage: String, Equatable, CaseIterable {
    case keyStore, der, lowS, verify
}

/// The signing log (D6, K5): the accepted path and authority, the refusal reason or the failure stage, and
/// nothing else from the base. The app logs through `os_log`; tests record.
public protocol SignLog: AnyObject {
    func signed(path: String, authority: String)
    func refused(_ reason: BaseRefusal)
    func failed(_ stage: SignFailureStage)
}
