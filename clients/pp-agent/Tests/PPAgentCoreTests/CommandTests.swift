// SPDX-License-Identifier: BUSL-1.1
import PPAgentCore
import XCTest

final class CommandTests: XCTestCase {
    func test_each_of_serve_install_uninstall_status_self_test_and_delete_key_yes_parses() {
        let cases: [([String], Command)] = [
            (["serve"], .serve),
            (["install"], .install),
            (["uninstall"], .uninstall),
            (["status"], .status),
            (["self-test"], .selfTest),
            (["delete-key", "--yes"], .deleteKey),
        ]
        XCTAssertEqual(cases.count, 6)
        for (args, command) in cases {
            XCTAssertEqual(Command.parse(args), .success(command), "\(args)")
        }
    }

    func test_delete_key_without_yes_an_unknown_word_an_extra_argument_and_no_argument_are_usage_errors() {
        let refused: [[String]] = [
            ["delete-key"],
            ["delete-key", "--YES"],
            ["delete-key", "-y"],
            ["delete-key", "--yes", "--yes"],
            ["--yes", "delete-key"],
            ["sign"],
            ["Serve"],
            ["serve "],
            ["self_test"],
            ["serve", "x"],
            ["status", "--verbose"],
            ["help", "serve"],
            ["--help", "--help"],
            [],
            [""],
        ]
        XCTAssertEqual(refused.count, 15)
        for args in refused {
            XCTAssertEqual(Command.parse(args), .failure(UsageError()), "\(args)")
        }
    }

    func test_help_and_dash_dash_help_give_the_usage_text() {
        XCTAssertEqual(Command.parse(["help"]), .success(.help))
        XCTAssertEqual(Command.parse(["--help"]), .success(.help))
        XCTAssertTrue(Command.usage.hasPrefix("usage: pp-agent "))
        for word in ["serve", "install", "uninstall", "status", "self-test", "delete-key --yes", "help", "--help"] {
            XCTAssertTrue(Command.usage.contains(word), word)
        }
    }

    func test_the_usage_says_self_test_uses_the_existing_key_and_never_that_it_creates_one() {
        let lines = Command.usage.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.filter { $0.hasPrefix("  self-test ") },
                       ["  self-test          sign a test base with the existing device key and verify it"])
        XCTAssertFalse(Command.usage.contains("create"))
    }
}
