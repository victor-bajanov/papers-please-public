// SPDX-License-Identifier: BUSL-1.1
import Foundation
import os
import PPAgentCore

/// The signing log through `os_log` (plan D6, K5): the accepted path and authority, the refusal reason or the
/// failure stage, and nothing else from the base.
final class OSSignLog: SignLog {
    let logger: Logger

    init(identity: AgentIdentity) {
        logger = Logger(subsystem: identity.bundleID, category: "sign")
    }

    func signed(path: String, authority: String) {
        logger.notice("sign ok path=\(path, privacy: .public) authority=\(authority, privacy: .public)")
    }

    func refused(_ reason: BaseRefusal) {
        logger.notice("sign refused reason=\(reason.rawValue, privacy: .public)")
    }

    func failed(_ stage: SignFailureStage) {
        logger.notice("sign failed stage=\(stage.rawValue, privacy: .public)")
    }
}
