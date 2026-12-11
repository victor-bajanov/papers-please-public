// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore

/// A `CommandRunner` that records each argv and answers scripted statuses (0 once they run out).
public final class FakeRunner: CommandRunner {
    public private(set) var calls: [[String]] = []
    var statuses: [Int32]
    /// Called with each argv before it is answered.
    public var onRun: (([String]) -> Void)?

    public init(statuses: [Int32] = []) {
        self.statuses = statuses
    }

    public func run(_ argv: [String]) -> Int32 {
        calls.append(argv)
        onRun?(argv)
        return statuses.isEmpty ? 0 : statuses.removeFirst()
    }
}
