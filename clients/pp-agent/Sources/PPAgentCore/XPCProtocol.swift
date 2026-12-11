// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// XPC interface v1 (plan §2.3, D5, D19). The protocol name and the selectors are pinned so the Objective-C
/// shim in `pp` and this side agree; R2's `agent_interface.rs` compares them.
@objc(PPAgentXPC) public protocol PPAgentXPC {
    @objc(publicKeyWithReply:) func publicKey(reply: @escaping (Data?, Int) -> Void)
    @objc(createKeyWithReply:) func createKey(reply: @escaping (Data?, Int) -> Void)
    @objc(signBase:withReply:) func sign(base: Data, reply: @escaping (Data?, Int) -> Void)
}

/// The `code` of every reply. `ok` carries data; every other code carries `nil`.
public enum AgentCode: Int {
    case ok = 0, noKey = 1, keyExists = 2, refused = 3, failed = 4

    /// The case name, as `self-test` prints it.
    public var name: String {
        switch self {
        case .ok: return "ok"
        case .noKey: return "noKey"
        case .keyExists: return "keyExists"
        case .refused: return "refused"
        case .failed: return "failed"
        }
    }
}

/// One answer of `AgentService`.
public struct AgentReply: Equatable {
    public let data: Data?
    public let code: AgentCode

    public init(data: Data?, code: AgentCode) {
        self.data = data
        self.code = code
    }
}

/// The exported object: forwards each call to `AgentService` and replies `(data, code)`. The listener
/// delegate that sets the caller requirement lives in the app shell (D32).
public final class AgentXPCEndpoint: NSObject, PPAgentXPC {
    let service: AgentService

    public init(service: AgentService) {
        self.service = service
    }

    public func publicKey(reply: @escaping (Data?, Int) -> Void) {
        Self.send(service.publicKey(), reply)
    }

    public func createKey(reply: @escaping (Data?, Int) -> Void) {
        Self.send(service.createKey(), reply)
    }

    public func sign(base: Data, reply: @escaping (Data?, Int) -> Void) {
        Self.send(service.sign(base: base), reply)
    }

    static func send(_ r: AgentReply, _ reply: (Data?, Int) -> Void) {
        reply(r.code == .ok ? r.data : nil, r.code.rawValue)
    }
}
