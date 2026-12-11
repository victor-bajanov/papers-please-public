// SPDX-License-Identifier: BUSL-1.1
import Foundation

/// Why `install` or `uninstall` failed. Each has one fixed line; nothing from the input is echoed (K5).
public enum InstallerError: Error, Equatable {
    case badExecutablePath, badHome, directory, write, bootstrap, remove

    /// The stderr line.
    public var message: String {
        switch self {
        case .badExecutablePath:
            return "pp-agent: install refused: run it as <name>.app/Contents/MacOS/pp-agent from an absolute path"
        case .badHome: return "pp-agent: the home directory is not an absolute path"
        case .directory: return "pp-agent: could not create ~/Library/LaunchAgents"
        case .write: return "pp-agent: could not write the launch agent plist"
        case .bootstrap: return "pp-agent: launchctl bootstrap failed"
        case .remove: return "pp-agent: could not remove the launch agent plist"
        }
    }
}

/// `pp-agent install` and `uninstall` (plan §2.6, D9, D26). Neither touches the key.
public struct Installer {
    static let launchctl = "/bin/launchctl"
    /// Seconds between a failed `bootstrap` and its one retry: launchd may still be tearing down the job that
    /// `bootout` just removed (code review 2).
    public static let retryPause: UInt32 = 1

    let fileSystem: FileSystem
    let runner: CommandRunner
    let pause: () -> Void

    /// `pause` waits `retryPause` seconds; tests inject one that does not sleep.
    public init(fileSystem: FileSystem, runner: CommandRunner, pause: @escaping () -> Void = { sleep(Installer.retryPause) }) {
        self.fileSystem = fileSystem
        self.runner = runner
        self.pause = pause
    }

    /// Writes the plist (0644, atomically; `~/Library/LaunchAgents` 0755 if missing), then runs `bootout`
    /// (status ignored) and `bootstrap`; a non-zero `bootstrap` is retried once after `pause`, and a second
    /// non-zero is an error. Returns the stdout line.
    public func install(identity: AgentIdentity, executablePath: String, uid: uid_t, home: String) throws -> String {
        guard LaunchAgentPaths.isValidHome(home) else { throw InstallerError.badHome }
        guard let data = try? LaunchAgent.plist(identity: identity, executablePath: executablePath) else {
            throw InstallerError.badExecutablePath
        }
        let directory = LaunchAgentPaths.directory(home: home)
        let plist = identity.plistPath(home: home)
        if !fileSystem.exists(directory) {
            do { try fileSystem.createDirectory(directory, mode: 0o755) } catch { throw InstallerError.directory }
        }
        do { try fileSystem.writeAtomically(plist, data: data, mode: 0o644) } catch { throw InstallerError.write }
        _ = runner.run(bootout(identity, uid))
        let bootstrap = [Self.launchctl, "bootstrap", "gui/\(uid)", plist]
        if runner.run(bootstrap) != 0 {
            pause()
            guard runner.run(bootstrap) == 0 else { throw InstallerError.bootstrap }
        }
        return "pp-agent: installed \(identity.launchdLabel) (\(plist))"
    }

    /// Runs `bootout` (status ignored) and removes the plist (absent is fine). Returns the stdout line.
    public func uninstall(identity: AgentIdentity, uid: uid_t, home: String) throws -> String {
        guard LaunchAgentPaths.isValidHome(home) else { throw InstallerError.badHome }
        _ = runner.run(bootout(identity, uid))
        do { _ = try fileSystem.remove(identity.plistPath(home: home)) } catch { throw InstallerError.remove }
        return "pp-agent: uninstalled \(identity.launchdLabel); the device key was kept"
            + " (pp-agent delete-key --yes removes it)"
    }

    func bootout(_ identity: AgentIdentity, _ uid: uid_t) -> [String] {
        [Self.launchctl, "bootout", "gui/\(uid)/\(identity.launchdLabel)"]
    }
}
