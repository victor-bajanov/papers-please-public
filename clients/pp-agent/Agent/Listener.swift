// SPDX-License-Identifier: BUSL-1.1
import Foundation
import PPAgentCore

/// The XPC listener delegate (plan §2.6, D32): every connection gets the caller requirement before it is
/// resumed, so no message from a caller that is not the genuine `pp` reaches the endpoint (I1 checks 2-4).
final class Listener: NSObject, NSXPCListenerDelegate {
    let identity: AgentIdentity
    let mode: SigningMode
    let endpoint: AgentXPCEndpoint

    init(identity: AgentIdentity, mode: SigningMode, endpoint: AgentXPCEndpoint) {
        self.identity = identity
        self.mode = mode
        self.endpoint = endpoint
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(Requirements.caller(mode, for: identity))
        connection.exportedInterface = NSXPCInterface(with: PPAgentXPC.self)
        connection.exportedObject = endpoint
        connection.resume()
        return true
    }

    /// `pp-agent serve`: listens on the identity's Mach service until launchd stops the process.
    static func serve(identity: AgentIdentity, mode: SigningMode, service: AgentService) -> Never {
        let delegate = Listener(identity: identity, mode: mode, endpoint: AgentXPCEndpoint(service: service))
        let listener = NSXPCListener(machServiceName: identity.machService)
        listener.delegate = delegate
        listener.resume()
        // The listener holds its delegate weakly: keep both alive for the life of the run loop.
        withExtendedLifetime((listener, delegate)) { RunLoop.main.run() }
        exit(1)
    }
}
