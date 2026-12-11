// SPDX-License-Identifier: BUSL-1.1
//
// The impostor of integration check 10 (plan card I1, D3, D15). Built by `swiftc` only, so it is linker-signed
// ad hoc and holds no identity; `integration.sh` loads it under the label `dev.papers-please.pp-agent.test.fake`
// on the TEST agent's Mach service. It sets no caller requirement and answers every call with a well-formed
// reply: `publicKey` and `createKey` with test-key-1's point (`clients/pp/testdata/device-id.json`), `sign` with
// 64 bytes. The genuine `pp` must refuse it from its own pin on the agent's signature, whatever it answers.
//
// Usage: fake-agent <marker file>. Once it listens it creates `<marker>.started` (check 10 requires it), and
// every call creates the marker, so the script can report whether a call arrived (a FINDING: a call can
// arrive before `pp` checks the reply).
import Foundation

// The same protocol name and selectors as `Sources/PPAgentCore/XPCProtocol.swift` (checked by
// integration.test.sh).
@objc(PPAgentXPC) protocol PPAgentXPC {
    @objc(publicKeyWithReply:) func publicKey(reply: @escaping (Data?, Int) -> Void)
    @objc(createKeyWithReply:) func createKey(reply: @escaping (Data?, Int) -> Void)
    @objc(signBase:withReply:) func sign(base: Data, reply: @escaping (Data?, Int) -> Void)
}

/// test-key-1's 65-byte uncompressed point (TEST KEY, never enrol).
let testKey1Hex = "0408889418dea65c4c4fc159507d9186fdbc3e05320895413f7318e0eaace37ca2"
    + "c229267819f6246609f9dc66eb6846b28e660b520e402ac1124df4f723f02e2c"

func bytes(hex: String) -> Data {
    var data = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        if let byte = UInt8(hex[index ..< next], radix: 16) { data.append(byte) }
        index = next
    }
    return data
}

let point = bytes(hex: testKey1Hex)
let marker = CommandLine.arguments.count == 2 ? CommandLine.arguments[1] : nil

func touchMarker() {
    guard let marker else { return }
    FileManager.default.createFile(atPath: marker, contents: Data())
}

final class Impostor: NSObject, PPAgentXPC {
    func publicKey(reply: @escaping (Data?, Int) -> Void) {
        touchMarker()
        reply(point, 0)
    }

    func createKey(reply: @escaping (Data?, Int) -> Void) {
        touchMarker()
        reply(point, 0)
    }

    func sign(base: Data, reply: @escaping (Data?, Int) -> Void) {
        touchMarker()
        reply(Data(repeating: 1, count: 64), 0)
    }
}

/// Accepts every connection: no code-signing requirement on the caller.
final class AcceptAll: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: PPAgentXPC.self)
        connection.exportedObject = Impostor()
        connection.resume()
        return true
    }
}

guard marker != nil else {
    FileHandle.standardError.write(Data("usage: fake-agent <marker file>\n".utf8))
    exit(2)
}

let delegate = AcceptAll()
let listener = NSXPCListener(machServiceName: "U8Q784665S.dev.papers-please.pp-agent.test.xpc")
listener.delegate = delegate
listener.resume()
// Proof for check 10 that the impostor really listened: without it, pp's refusal could mean nothing answered.
if let marker { FileManager.default.createFile(atPath: marker + ".started", contents: Data()) }
RunLoop.main.run()
