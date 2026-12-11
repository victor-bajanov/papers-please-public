// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import PPAgentTestSupport
import XCTest

final class InstallerTests: XCTestCase {
    let id = AgentIdentity(bundleID: "dev.papers-please.pp-agent.test")!
    let exe = "/home/v/Applications/PPAgentTest.app/Contents/MacOS/pp-agent"
    let home = "/home/v"
    let plist = "/home/v/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist"
    let bootout = ["/bin/launchctl", "bootout", "gui/501/dev.papers-please.pp-agent.test"]
    var bootstrap: [String] {
        ["/bin/launchctl", "bootstrap", "gui/501", plist]
    }

    func test_install_writes_the_plist_0644_atomically_then_runs_bootout_and_bootstrap_in_that_order() throws {
        let fs = FakeFileSystem()
        let runner = FakeRunner()
        var plistPresentAtEachRun: [Bool] = []
        runner.onRun = { _ in plistPresentAtEachRun.append(fs.files[self.plist] != nil) }
        let line = try Installer(fileSystem: fs, runner: runner)
            .install(identity: id, executablePath: exe, uid: 501, home: home)
        XCTAssertEqual(line, "pp-agent: installed dev.papers-please.pp-agent.test (\(plist))")
        XCTAssertEqual(fs.operations, [
            .createDirectory("/home/v/Library/LaunchAgents", mode: 0o755),
            .writeAtomically(plist, mode: 0o644),
        ])
        XCTAssertEqual(fs.files[plist]?.data, try LaunchAgent.plist(identity: id, executablePath: exe))
        XCTAssertEqual(runner.calls, [bootout, bootstrap])
        XCTAssertEqual(plistPresentAtEachRun, [true, true])
    }

    func test_install_keeps_an_existing_LaunchAgents_directory() throws {
        let fs = FakeFileSystem()
        fs.directories["/home/v/Library/LaunchAgents"] = 0o700
        _ = try Installer(fileSystem: fs, runner: FakeRunner())
            .install(identity: id, executablePath: exe, uid: 501, home: home)
        XCTAssertEqual(fs.operations, [.writeAtomically(plist, mode: 0o644)])
    }

    func test_a_failed_bootout_is_ignored_and_a_bootstrap_that_fails_twice_is_an_error() throws {
        var pauses = 0
        let ignored = FakeRunner(statuses: [113, 0])
        XCTAssertNoThrow(try Installer(fileSystem: FakeFileSystem(), runner: ignored, pause: { pauses += 1 })
            .install(identity: id, executablePath: exe, uid: 501, home: home))
        XCTAssertEqual(ignored.calls, [bootout, bootstrap])
        XCTAssertEqual(pauses, 0)

        let failing = FakeRunner(statuses: [0, 5, 5])
        XCTAssertThrowsError(try Installer(fileSystem: FakeFileSystem(), runner: failing, pause: { pauses += 1 })
            .install(identity: id, executablePath: exe, uid: 501, home: home)) {
            XCTAssertEqual($0 as? InstallerError, .bootstrap)
            XCTAssertEqual(($0 as? InstallerError)?.message, "pp-agent: launchctl bootstrap failed")
        }
        XCTAssertEqual(failing.calls, [bootout, bootstrap, bootstrap])
        XCTAssertEqual(pauses, 1)
    }

    /// launchd can still be tearing down the booted-out job (code review 2): one retry after a pause.
    func test_a_bootstrap_that_fails_once_is_retried_once_after_the_pause_and_installs() throws {
        var events: [String] = []
        let runner = FakeRunner(statuses: [0, 5, 0])
        runner.onRun = { events.append($0[1]) }
        let line = try Installer(fileSystem: FakeFileSystem(), runner: runner, pause: { events.append("pause") })
            .install(identity: id, executablePath: exe, uid: 501, home: home)
        XCTAssertEqual(line, "pp-agent: installed dev.papers-please.pp-agent.test (\(plist))")
        XCTAssertEqual(runner.calls, [bootout, bootstrap, bootstrap])
        XCTAssertEqual(events, ["bootout", "bootstrap", "pause", "bootstrap"])
    }

    func test_the_default_pause_is_one_second() {
        XCTAssertEqual(Installer.retryPause, 1)
    }

    func test_a_failed_write_runs_nothing() {
        let fs = FakeFileSystem()
        fs.failWrite = true
        let runner = FakeRunner()
        XCTAssertThrowsError(try Installer(fileSystem: fs, runner: runner)
            .install(identity: id, executablePath: exe, uid: 501, home: home)) {
            XCTAssertEqual($0 as? InstallerError, .write)
        }
        XCTAssertEqual(runner.calls, [])
    }

    func test_uninstall_boots_out_and_removes_the_plist() throws {
        let fs = FakeFileSystem()
        fs.files[plist] = (Data("x".utf8), 0o644)
        let runner = FakeRunner(statuses: [3])
        let line = try Installer(fileSystem: fs, runner: runner).uninstall(identity: id, uid: 501, home: home)
        XCTAssertEqual(
            line,
            "pp-agent: uninstalled dev.papers-please.pp-agent.test; the device key was kept (pp-agent delete-key --yes removes it)"
        )
        XCTAssertEqual(runner.calls, [bootout])
        XCTAssertEqual(fs.operations, [.remove(plist)])
        XCTAssertNil(fs.files[plist])
        // Absent is fine.
        XCTAssertNoThrow(try Installer(fileSystem: fs, runner: runner).uninstall(identity: id, uid: 501, home: home))
        fs.failRemove = true
        XCTAssertThrowsError(try Installer(fileSystem: fs, runner: runner).uninstall(identity: id, uid: 501, home: home)) {
            XCTAssertEqual($0 as? InstallerError, .remove)
        }
    }

    func test_a_refused_executable_path_runs_nothing_and_writes_nothing() {
        for path in ["relative/PPAgentTest.app/Contents/MacOS/pp-agent", "/usr/local/bin/pp-agent", "/x.app/Contents/MacOS/pp-agent\u{0}"] {
            let fs = FakeFileSystem()
            let runner = FakeRunner()
            XCTAssertThrowsError(try Installer(fileSystem: fs, runner: runner)
                .install(identity: id, executablePath: path, uid: 501, home: home)) {
                XCTAssertEqual($0 as? InstallerError, .badExecutablePath)
                // Fixed text: the path is never echoed.
                XCTAssertFalse(($0 as? InstallerError)?.message.contains(path) ?? true)
            }
            XCTAssertEqual(fs.operations, [])
            XCTAssertEqual(runner.calls, [])
        }
    }

    func test_a_home_that_is_not_absolute_or_holds_a_control_character_is_refused_before_anything_runs() {
        let homes = ["", "rel", "/a\nb", "/a\u{0}b", "/a\u{7F}b", "Users/v"]
        XCTAssertEqual(homes.count, 6)
        for home in homes {
            let fs = FakeFileSystem()
            let runner = FakeRunner()
            let installer = Installer(fileSystem: fs, runner: runner)
            XCTAssertThrowsError(try installer.install(identity: id, executablePath: exe, uid: 501, home: home)) {
                XCTAssertEqual($0 as? InstallerError, .badHome, home.debugDescription)
            }
            XCTAssertThrowsError(try installer.uninstall(identity: id, uid: 501, home: home)) {
                XCTAssertEqual($0 as? InstallerError, .badHome, home.debugDescription)
            }
            XCTAssertEqual(fs.operations, [], home.debugDescription)
            XCTAssertEqual(runner.calls, [], home.debugDescription)
        }
        XCTAssertEqual(InstallerError.badHome.message, "pp-agent: the home directory is not an absolute path")
    }

    func test_every_installer_error_has_one_fixed_line_starting_pp_agent() {
        let all: [InstallerError] = [.badExecutablePath, .badHome, .directory, .write, .bootstrap, .remove]
        XCTAssertEqual(all.count, 6)
        for e in all {
            XCTAssertTrue(e.message.hasPrefix("pp-agent: "), e.message)
            XCTAssertFalse(e.message.contains("\n"))
        }
        XCTAssertEqual(Set(all.map(\.message)).count, 6)
    }
}
