// SPDX-License-Identifier: BUSL-1.1
import Foundation
import XCTest

/// Static checks over the package's own sources (plan §6, D30, K3, K5; card A1 acceptance).
final class SourcePolicyTests: XCTestCase {
    static let spdx = "// SPDX-License-Identifier: BUSL-1.1"

    static var package: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../..").standardizedFileURL
    }

    /// Every `.swift` file under `dir`, relative path and text, sorted.
    static func swiftFiles(_ dir: String) throws -> [(String, String)] {
        let root = package.appendingPathComponent(dir)
        let walker = try XCTUnwrap(FileManager.default.enumerator(atPath: root.path))
        var out: [(String, String)] = []
        for case let rel as String in walker where rel.hasSuffix(".swift") {
            let text = try String(contentsOf: root.appendingPathComponent(rel), encoding: .utf8)
            out.append(("\(dir)/\(rel)", text))
        }
        return out.sorted { $0.0 < $1.0 }
    }

    // MARK: - Detectors

    static func startsWithSPDX(_ text: String) -> Bool {
        text.hasPrefix(spdx + "\n")
    }

    static func mentionsTestSupport(_ text: String) -> Bool {
        text.contains("PPAgentTestSupport")
    }

    static let outputOrEnvironment = [
        #"\b(print|debugPrint|dump|NSLog|putchar|puts|printf|fputs)\s*\("#,
        #"\bProcessInfo\b"#,
        #"\b(getenv|setenv|unsetenv|environ)\b"#,
        #"\bFileHandle\s*\.\s*standard(Output|Error)\b"#,
        // Process inputs the shell owns and passes in as parameters (K9).
        #"\b(CommandLine|UserDefaults|NSHomeDirectory)\b"#,
        #"\bBundle\s*\.\s*main\b"#,
    ]

    static let keychain = [
        #"\bSecItem[A-Za-z]*\b"#,
        #"\bSecKeyCreateRandomKey\b"#,
    ]

    static func matches(_ text: String, _ patterns: [String]) -> [String] {
        patterns.compactMap { p in
            text.range(of: p, options: .regularExpression).map { String(text[$0]) }
        }
    }

    /// Calls (`.signDER(`), not the protocol declaration.
    static func signDERCalls(_ text: String) -> Int {
        text.components(separatedBy: ".signDER").dropFirst().filter { $0.drop { $0 == " " }.hasPrefix("(") }.count
    }

    /// `.library(`, `.executable(` and `.plugin(` entries.
    static func products(_ text: String) -> Int {
        let pattern = try! NSRegularExpression(pattern: #"\.(library|executable|plugin)\s*\("#)
        return pattern.numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    // MARK: - Controls

    func test_the_detectors_flag_planted_samples_and_pass_clean_ones() {
        XCTAssertTrue(Self.startsWithSPDX(Self.spdx + "\nimport Foundation\n"))
        XCTAssertFalse(Self.startsWithSPDX("import Foundation\n" + Self.spdx + "\n"))
        XCTAssertFalse(Self.startsWithSPDX("// SPDX-License-Identifier: MIT\n"))
        XCTAssertTrue(Self.mentionsTestSupport("@testable import PPAgentTestSupport\n"))
        XCTAssertTrue(Self.mentionsTestSupport("import struct PPAgentTestSupport.FakeRunner\n"))
        XCTAssertFalse(Self.mentionsTestSupport("import PPAgentCore\n"))
        let dirty = [
            "print(x)", "Swift.print (x)", "debugPrint(x)", "NSLog(\"%@\", x)", "dump(x)",
            "let e = ProcessInfo.processInfo.environment", "ProcessInfo .processInfo", "getenv(\"HOME\")",
            "FileHandle.standardError.write(d)",
            "CommandLine.arguments", "UserDefaults.standard", "NSHomeDirectory()", "Bundle.main.executablePath",
            "Bundle .main",
        ]
        XCTAssertEqual(dirty.count, 14)
        for sample in dirty {
            XCTAssertFalse(Self.matches(sample, Self.outputOrEnvironment).isEmpty, sample)
        }
        for clean in ["let fingerprint = 1", "func printable()", "reprint", "environmental", "Bundle(path: p)",
                      "mainBundle", "commandLine"] {
            XCTAssertTrue(Self.matches(clean, Self.outputOrEnvironment).isEmpty, clean)
        }
        for sample in ["SecItemCopyMatching(q, &out)", "SecItemDelete(q)", "SecItemAdd", "SecKeyCreateRandomKey(a, &e)"] {
            XCTAssertFalse(Self.matches(sample, Self.keychain).isEmpty, sample)
        }
        XCTAssertTrue(Self.matches("SecKeyCreateSignature SecRequirementCreateWithString", Self.keychain).isEmpty)
        XCTAssertEqual(Self.signDERCalls("guard let der = try? store.signDER(base) else"), 1)
        XCTAssertEqual(Self.signDERCalls("x.signDER (m); y?.signDER(m)"), 2)
        XCTAssertEqual(Self.signDERCalls("func signDER(_ message: Data) throws -> Data"), 0)
        XCTAssertEqual(Self.products(#"products: [ .library(name: "A", targets: ["A"]), .executable(name: "B", targets: ["B"]) ],"#), 2)
    }

    // MARK: - Policies

    func test_every_swift_file_under_Sources_and_Tests_starts_with_the_BUSL_SPDX_line() throws {
        let files = try Self.swiftFiles("Sources") + Self.swiftFiles("Tests")
        XCTAssertGreaterThanOrEqual(files.count, 30)
        for (path, text) in files {
            XCTAssertTrue(Self.startsWithSPDX(text), path)
        }
    }

    func test_no_PPAgentCore_source_imports_PPAgentTestSupport() throws {
        let files = try Self.swiftFiles("Sources/PPAgentCore")
        XCTAssertGreaterThanOrEqual(files.count, 14)
        for (path, text) in files {
            XCTAssertFalse(Self.mentionsTestSupport(text), path)
        }
    }

    func test_no_PPAgentCore_source_calls_print_or_reads_ProcessInfo_processInfo_environment() throws {
        let files = try Self.swiftFiles("Sources/PPAgentCore")
        XCTAssertGreaterThanOrEqual(files.count, 14)
        for (path, text) in files {
            XCTAssertEqual(Self.matches(text, Self.outputOrEnvironment), [], path)
        }
    }

    func test_signDER_is_called_only_in_AgentService_swift() throws {
        let files = try Self.swiftFiles("Sources/PPAgentCore")
        XCTAssertGreaterThanOrEqual(files.count, 14)
        for (path, text) in files {
            let expected = path == "Sources/PPAgentCore/AgentService.swift" ? 1 : 0
            XCTAssertEqual(Self.signDERCalls(text), expected, path)
        }
    }

    func test_Package_swift_declares_exactly_one_product_PPAgentCore() throws {
        let text = try String(contentsOf: Self.package.appendingPathComponent("Package.swift"), encoding: .utf8)
        XCTAssertEqual(Self.products(text), 1)
        XCTAssertTrue(text.contains(#".library(name: "PPAgentCore", targets: ["PPAgentCore"])"#))
    }

    func test_no_source_calls_SecItem_or_SecKeyCreateRandomKey() throws {
        let files = try Self.swiftFiles("Sources")
        XCTAssertGreaterThanOrEqual(files.count, 19)
        for (path, text) in files {
            XCTAssertEqual(Self.matches(text, Self.keychain), [], path)
        }
    }
}
