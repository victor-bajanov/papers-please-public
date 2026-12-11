// SPDX-License-Identifier: BUSL-1.1
import Darwin
import Foundation
import PPAgentCore
import Security

// `pp-agent` (plan §2.6): wiring only. Every decision and every printed line comes from PPAgentCore, except the
// unknown-bundle-id line and the delete-key lines of §2.6, which have no core type.

#if PPAGENT_DEVELOPMENT && PPAGENT_DEVELOPER_ID
#error("set only one of PPAGENT_DEVELOPMENT and PPAGENT_DEVELOPER_ID")
#elseif PPAGENT_DEVELOPMENT
let mode = SigningMode.development
#elseif PPAGENT_DEVELOPER_ID
let mode = SigningMode.developerID
#else
#error("set PPAGENT_DEVELOPMENT or PPAGENT_DEVELOPER_ID")
#endif

/// Never raises: a closed stdout or stderr loses the line instead of crashing the agent.
func write(_ text: String, to handle: FileHandle) {
    try? handle.write(contentsOf: Data(text.utf8))
}

func succeed(_ lines: [String]) -> Never {
    for line in lines { write(line + "\n", to: .standardOutput) }
    exit(0)
}

func fail(_ line: String) -> Never {
    write(line + "\n", to: .standardError)
    exit(1)
}

/// Integer Unix seconds (floor), the agent's clock for `created` (§2.4 rule 10).
func now() -> Int64 {
    Int64(time(nil))
}

/// 16 random bytes for the self-test nonce; empty if the generator fails, which `SelfTest.run` refuses.
func nonce() -> Data {
    var bytes = [UInt8](repeating: 0, count: 16)
    guard SecRandomCopyBytes(kSecRandomDefault, 16, &bytes) == errSecSuccess else { return Data() }
    return Data(bytes)
}

/// The user's home directory from the password database, never from the environment (K9). Empty when there
/// is none, which the core refuses with its fixed line.
func home() -> String {
    guard let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir else { return "" }
    return String(cString: dir)
}

// `help` and usage errors need no identity, so they work on an unsigned build too.
let command: Command
switch Command.parse(Array(CommandLine.arguments.dropFirst())) {
case .failure:
    write(Command.usage, to: .standardError)
    exit(2)
case .success(.help):
    write(Command.usage, to: .standardOutput)
    exit(0)
case let .success(parsed):
    command = parsed
}

// Every name derives from the process's own signing identifier (D2, K9), never from the main bundle.
guard let signingID = SelfIdentity.signingIdentifier(), let identity = AgentIdentity(bundleID: signingID) else {
    fail("pp-agent: unknown bundle identifier")
}

let store = EnclaveKeyStore(identity: identity)
let fileSystem = LocalFileSystem()
let service = AgentService(store: store, identity: identity, now: now, log: OSSignLog(identity: identity))
let installer = Installer(fileSystem: fileSystem, runner: ProcessRunner())

switch command {
case .help:
    exit(0)
case .serve:
    Listener.serve(identity: identity, mode: mode, service: service)
case .install:
    do {
        try succeed([installer.install(identity: identity, executablePath: SelfIdentity.executablePath(), uid: getuid(), home: home())])
    } catch let error as InstallerError { fail(error.message) } catch { fail("pp-agent: install failed") }
case .uninstall:
    do {
        try succeed([installer.uninstall(identity: identity, uid: getuid(), home: home())])
    } catch let error as InstallerError { fail(error.message) } catch { fail("pp-agent: uninstall failed") }
case .status:
    do {
        try succeed(Status.lines(identity: identity, store: store, fileSystem: fileSystem, home: home()))
    } catch let error as InstallerError { fail(error.message) } catch { fail("pp-agent: status failed") }
case .selfTest:
    let result = SelfTest.run(service: service, identity: identity, now: now(), nonce: nonce())
    if result.exit == 0 { succeed([result.line]) } else { fail(result.line) }
case .deleteKey:
    do {
        try succeed([store.deleteKey() ? "pp-agent: device key deleted" : "pp-agent: no device key"])
    } catch { fail("pp-agent: could not delete the device key") }
}
