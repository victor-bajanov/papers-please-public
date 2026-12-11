// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore

/// A `SignLog` that records every event, for tests.
public final class RecordingSignLog: SignLog {
    public enum Event: Equatable {
        case signed(path: String, authority: String)
        case refused(BaseRefusal)
        case failed(SignFailureStage)
    }

    let lock = NSLock()
    var recorded: [Event] = []

    public init() {}

    public var events: [Event] {
        lock.lock()
        defer { lock.unlock() }
        return recorded
    }

    public func signed(path: String, authority: String) { append(.signed(path: path, authority: authority)) }
    public func refused(_ reason: BaseRefusal) { append(.refused(reason)) }
    public func failed(_ stage: SignFailureStage) { append(.failed(stage)) }

    func append(_ e: Event) {
        lock.lock()
        recorded.append(e)
        lock.unlock()
    }
}
