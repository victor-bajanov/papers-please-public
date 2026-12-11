// SPDX-License-Identifier: BUSL-1.1
import Foundation
import XCTest

/// Static checks over the app shell (`Agent/`, `project.yml`, the entitlements; plan card A2, D7, D21, D22,
/// D32, D36, U1, K3, K9). The shell's keychain calls and XPC listener cannot run unsigned, so these tests read
/// the sources; the shell's behaviour is proven by the signed integration run (I1 checks 1-11). Every check on a
/// Swift source runs on its text with `//` comments removed, so a comment can never satisfy a check.
final class ShellSourceTests: XCTestCase {
    static let spdx = "// SPDX-License-Identifier: BUSL-1.1"

    static var package: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../..").standardizedFileURL
    }

    static let swiftFiles = ["EnclaveKeyStore.swift", "Listener.swift", "OSSignLog.swift", "SelfIdentity.swift",
                             "main.swift"]
    static let entitlementsFiles = ["PPAgent.entitlements", "PPAgentTest.entitlements"]

    struct Missing: Error, CustomStringConvertible {
        let path: String
        var description: String { "missing \(path)" }
    }

    static func read(_ relative: String) throws -> String {
        let url = package.appendingPathComponent(relative)
        guard FileManager.default.fileExists(atPath: url.path) else { throw Missing(path: relative) }
        return try String(contentsOf: url, encoding: .utf8)
    }

    /// An `Agent/` file; Swift sources come back with comments stripped.
    static func agent(_ name: String) throws -> String {
        let text = try read("Agent/\(name)")
        return name.hasSuffix(".swift") ? stripComments(text) : text
    }

    /// Every Swift file of the shell, name and comment-free text.
    static func agentSources() throws -> [(String, String)] {
        try swiftFiles.map { ($0, try agent($0)) }
    }

    // MARK: - Detectors

    /// Removes `//` comments (outside string literals) from every line.
    static func stripComments(_ text: String) -> String {
        text.split(separator: "\n", omittingEmptySubsequences: false).map { line -> String in
            var inString = false
            var previous: Character = " "
            var out = ""
            var i = line.startIndex
            while i < line.endIndex {
                let c = line[i]
                if c == "\"" && previous != "\\" { inString.toggle() }
                if !inString && c == "/" {
                    let next = line.index(after: i)
                    if next < line.endIndex && line[next] == "/" { break }
                }
                out.append(c)
                previous = c
                i = line.index(after: i)
            }
            return out
        }.joined(separator: "\n")
    }

    /// The text of the brace-delimited body that follows the first occurrence of `signature`, braces excluded.
    static func body(after signature: String, in text: String) -> String? {
        guard let start = text.range(of: signature), let open = text[start.upperBound...].firstIndex(of: "{")
        else { return nil }
        var depth = 0
        var i = open
        while i < text.endIndex {
            switch text[i] {
            case "{": depth += 1
            case "}":
                depth -= 1
                if depth == 0 { return String(text[text.index(after: open)..<i]) }
            default: break
            }
            i = text.index(after: i)
        }
        return nil
    }

    static func count(_ pattern: String, in text: String) -> Int {
        let re = try! NSRegularExpression(pattern: pattern)
        return re.numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    static func all(_ pattern: String, in text: String) -> [String] {
        let re = try! NSRegularExpression(pattern: pattern)
        return re.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap {
            Range($0.range, in: text).map { String(text[$0]) }
        }
    }

    static func matches(_ text: String, _ patterns: [String]) -> [String] {
        patterns.compactMap { p in text.range(of: p, options: .regularExpression).map { String(text[$0]) } }
    }

    /// Non-blank lines with surrounding whitespace removed.
    static func statements(_ body: String) -> [String] {
        body.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// Every mention of `signDER`: a call, a reference or the declaration (K3).
    static func signDERMentions(_ text: String) -> Int {
        count(#"\bsignDER\b"#, in: text)
    }

    /// The only `SecKey…` functions the shell may name (K3: no other private-key operation).
    static let allowedSecKeyFunctions: Set<String> = [
        "SecKeyCreateRandomKey", "SecKeyCreateSignature", "SecKeyCopyPublicKey", "SecKeyCopyExternalRepresentation",
    ]

    static func secKeyFunctions(_ text: String) -> Set<String> {
        Set(all(#"\bSecKey[A-Z]\w*"#, in: text))
    }

    /// `SecItem*(` calls whose query is not built by `scoped(`.
    static func unscopedSecItemCalls(_ text: String) -> Int {
        count(#"\bSecItem[A-Za-z]+\s*\("#, in: text) - count(#"\bSecItem[A-Za-z]+\s*\(\s*scoped\("#, in: text)
    }

    /// Key classes and access-control flags the device key must never use (U1).
    static let forbiddenKeyClass = [
        #"\bkSecAttrAccessibleWhenUnlocked"#,
        #"\bkSecAttrAccessibleWhenPasscodeSet"#,
        #"\bkSecAttrAccessibleAlways"#,
        #"\bkSecAttrAccessibleAfterFirstUnlock\b"#,
        #"\.userPresence\b"#,
        #"\.biometryAny\b"#,
        #"\.biometryCurrentSet\b"#,
        #"\.devicePasscode\b"#,
        #"\.watch\b"#,
        #"\.applicationPassword\b"#,
    ]

    /// Ways a name or path could come from somewhere other than the process's own code signature (K9). The
    /// main bundle is among them: `CFProcessPath` in the environment redirects it.
    static let redirectors = [
        #"\bProcessInfo\b"#,
        #"\b(getenv|setenv|unsetenv|environ|secure_getenv)\b"#,
        #"\bNSHomeDirectory\b"#,
        #"\bCFFIXED_USER_HOME\b"#,
        #"\bCFProcessPath\b"#,
        #""HOME""#,
        #"\bUserDefaults\b"#,
        #"\bFileManager\b"#,
        // Reading a file (`String(contentsOf:)`, `Data(contentsOfFile:)`, …); `FileHandle.write(contentsOf:)` is output.
        #"\b(String|Data|NSString|NSData|NSDictionary|NSArray|PropertyListSerialization)\b[^\n]*\bcontentsOf(File|URL)?\s*:"#,
        #"\bBundle\b"#,
        #"\bCFBundle\w*"#,
        #"\binfoDictionary\b"#,
        #"\bforInfoDictionaryKey\b"#,
        #"\bgetpwnam\b"#,
        #"\bfopen\b|\bopen\s*\("#,
    ]

    // MARK: - Controls

    func test_the_detectors_flag_planted_samples_and_pass_clean_ones() {
        XCTAssertEqual(Self.body(after: "func f()", in: "func f() -> Int { if x { y } ; z }\nfunc g() {}"),
                       " if x { y } ; z ")
        XCTAssertNil(Self.body(after: "func h()", in: "func f() {}"))
        XCTAssertEqual(Self.stripComments("a // b\n/// doc\nlet s = \"x // y\" // z\nc"), "a \n\nlet s = \"x // y\" \nc")
        XCTAssertEqual(Self.signDERMentions("let f = store.signDER; _ = try f(data)"), 1)
        XCTAssertEqual(Self.signDERMentions("x.signDER (m); signDER(m); func signDER(_ m: Data)"), 3)
        XCTAssertEqual(Self.signDERMentions("signDERx mySignDER"), 0)
        XCTAssertEqual(Self.secKeyFunctions("SecKeyCreateDecryptedData(k, a, d, &e); let k: SecKey; SecKeyRef"),
                       ["SecKeyCreateDecryptedData", "SecKeyRef"])
        XCTAssertFalse(Self.secKeyFunctions("SecKeyCreateDecryptedData(k)").isSubset(of: Self.allowedSecKeyFunctions))
        XCTAssertEqual(Self.unscopedSecItemCalls("SecItemDelete(scoped([:])); SecItemCopyMatching(scoped(q), &r)"), 0)
        XCTAssertEqual(Self.unscopedSecItemCalls("SecItemDelete(q as CFDictionary)"), 1)
        XCTAssertEqual(Self.unscopedSecItemCalls("SecItemAdd( q, nil); SecItemUpdate(scoped(a), b)"), 1)
        for sample in ["kSecAttrAccessibleWhenUnlockedThisDeviceOnly", "kSecAttrAccessibleAlways",
                       "kSecAttrAccessibleAfterFirstUnlock,", "[.privateKeyUsage, .userPresence]", ".biometryAny",
                       ".devicePasscode", "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly"] {
            XCTAssertFalse(Self.matches(sample, Self.forbiddenKeyClass).isEmpty, sample)
        }
        XCTAssertTrue(Self.matches("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage",
                                   Self.forbiddenKeyClass).isEmpty)
        for sample in ["ProcessInfo.processInfo.environment[\"X\"]", "getenv(\"HOME\")", "NSHomeDirectory()",
                       "env[\"HOME\"]", "UserDefaults.standard", "FileManager.default", "String(contentsOf: u)",
                       "Data(contentsOfFile: p)", "Bundle(path: p)", "Bundle.main.bundleIdentifier",
                       "Bundle .main.executablePath", "CFBundleGetMainBundle()", "Bundle.main.infoDictionary",
                       "getpwnam(n)", "open(p, O_RDONLY)", "CFFIXED_USER_HOME", "\"CFProcessPath\""] {
            XCTAssertFalse(Self.matches(sample, Self.redirectors).isEmpty, sample)
        }
        for clean in ["try? handle.write(contentsOf: Data(text.utf8))", "getpwuid(getuid())", "realpath(p, nil)", "_NSGetExecutablePath(&b, &n)",
                      "AgentIdentity(bundleID: id)", "homeDirectory", "bundleID"] {
            XCTAssertTrue(Self.matches(clean, Self.redirectors).isEmpty, clean)
        }
    }

    // MARK: - Layout

    func test_Agent_holds_exactly_the_five_Swift_files_and_the_two_entitlements_files() throws {
        let names = try FileManager.default.contentsOfDirectory(atPath: Self.package.appendingPathComponent("Agent").path)
        XCTAssertEqual(names.filter { !$0.hasPrefix(".") }.sorted(),
                       (Self.swiftFiles + Self.entitlementsFiles).sorted())
    }

    func test_every_Swift_file_in_Agent_starts_with_the_BUSL_SPDX_line() throws {
        for name in Self.swiftFiles {
            XCTAssertTrue(try Self.read("Agent/\(name)").hasPrefix(Self.spdx + "\n"), name)
        }
    }

    // MARK: - EnclaveKeyStore (D7, D36, U1)

    static func storeBody(_ signature: String) throws -> [String] {
        statements(try XCTUnwrap(body(after: signature, in: try agent("EnclaveKeyStore.swift")), signature))
    }

    func test_EnclaveKeyStore_creates_with_kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly_privateKeyUsage_only_the_Secure_Enclave_token_permanent_the_identitys_group_and_tag() throws {
        XCTAssertEqual(try Self.storeBody("func createKey() throws -> Data"), [
            "var error: Unmanaged<CFError>?",
            "guard let access = SecAccessControlCreateWithFlags(",
            "nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error",
            ") else { throw Self.failure(error) }",
            "let attributes: [CFString: Any] = [",
            "kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,",
            "kSecAttrKeySizeInBits: 256,",
            "kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,",
            "kSecUseDataProtectionKeychain: true,",
            "kSecAttrAccessGroup: identity.accessGroup,",
            "kSecPrivateKeyAttrs: [",
            "kSecAttrIsPermanent: true,",
            "kSecAttrApplicationTag: identity.keyTag,",
            "kSecAttrAccessControl: access,",
            "] as [CFString: Any],",
            "]",
            "guard try lookup() == nil else { throw KeyStoreError.exists }",
            "guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw Self.failure(error) }",
            "return try point(of: key)",
        ])
        let text = try Self.agent("EnclaveKeyStore.swift")
        XCTAssertEqual(Self.count(#"SecAccessControlCreateWithFlags"#, in: text), 1)
        XCTAssertEqual(Self.count(#"SecKeyCreateRandomKey"#, in: text), 1)
    }

    func test_EnclaveKeyStore_createKey_rechecks_for_a_key_immediately_before_SecKeyCreateRandomKey() throws {
        let create = try Self.storeBody("func createKey() throws -> Data")
        let i = try XCTUnwrap(create.firstIndex { $0.contains("SecKeyCreateRandomKey") })
        XCTAssertGreaterThan(i, 0)
        XCTAssertEqual(create[i - 1], "guard try lookup() == nil else { throw KeyStoreError.exists }")
    }

    func test_EnclaveKeyStore_lookups_ask_for_all_matches_by_reference_and_more_than_one_is_ambiguous() throws {
        XCTAssertEqual(try Self.storeBody("private func lookup() throws -> SecKey?"), [
            "var result: CFTypeRef?",
            "let status = SecItemCopyMatching(scoped([",
            "kSecAttrKeyClass: kSecAttrKeyClassPrivate,",
            "kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,",
            "kSecMatchLimit: kSecMatchLimitAll,",
            "kSecReturnRef: true,",
            "]), &result)",
            "if status == errSecItemNotFound { return nil }",
            "guard status == errSecSuccess else { throw KeyStoreError.os(status) }",
            "guard let keys = result as? [SecKey] else { throw KeyStoreError.os(errSecInternalError) }",
            "guard keys.count <= 1 else { throw KeyStoreError.ambiguous }",
            "return keys.first",
        ])
        let text = try Self.agent("EnclaveKeyStore.swift")
        XCTAssertFalse(text.contains("kSecMatchLimitOne"))
        XCTAssertEqual(Self.count(#"\bSecItemCopyMatching\b"#, in: text), 1)
    }

    func test_EnclaveKeyStore_reads_the_point_signs_X962_SHA256_and_deletes_with_not_found_as_false() throws {
        XCTAssertEqual(try Self.storeBody("func publicKey() throws -> Data?"), [
            "guard let key = try lookup() else { return nil }",
            "return try point(of: key)",
        ])
        XCTAssertEqual(try Self.storeBody("private func point(of key: SecKey) throws -> Data"), [
            "guard let publicKey = SecKeyCopyPublicKey(key) else { throw KeyStoreError.badPoint }",
            "var error: Unmanaged<CFError>?",
            "guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?, data.count == 65 else {",
            "error?.release()",
            "throw KeyStoreError.badPoint",
            "}",
            "return data",
        ])
        XCTAssertEqual(try Self.storeBody("func signDER(_ message: Data) throws -> Data"), [
            "guard let key = try lookup() else { throw KeyStoreError.noKey }",
            "var error: Unmanaged<CFError>?",
            "guard let der = SecKeyCreateSignature(",
            "key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error",
            ") else { throw Self.failure(error) }",
            "return der as Data",
        ])
        XCTAssertEqual(try Self.storeBody("func deleteKey() throws -> Bool"), [
            "let status = SecItemDelete(scoped([:]))",
            "switch status {",
            "case errSecSuccess: return true",
            "case errSecItemNotFound: return false",
            "default: throw KeyStoreError.os(status)",
            "}",
        ])
        XCTAssertEqual(try Self.storeBody("private static func failure(_ error: Unmanaged<CFError>?) -> KeyStoreError"), [
            "guard let error else { return .os(errSecInternalError) }",
            "return .os(OSStatus(truncatingIfNeeded: CFErrorGetCode(error.takeRetainedValue())))",
        ])
    }

    func test_EnclaveKeyStore_keeps_its_helpers_private_so_no_other_file_can_obtain_the_SecKey() throws {
        let text = try Self.agent("EnclaveKeyStore.swift")
        for helper in ["private func scoped(", "private func lookup(", "private func point(", "private static func failure("] {
            XCTAssertEqual(Self.count(NSRegularExpression.escapedPattern(for: helper), in: text), 1, helper)
        }
        // The class's only non-private members are the init, the identity and the four KeyStore methods.
        let members = Self.all(#"(?m)^    (?!private )[a-z].*$"#, in: text).map { $0.trimmingCharacters(in: .whitespaces) }
        XCTAssertEqual(members, [
            "let identity: AgentIdentity",
            "init(identity: AgentIdentity) {",
            "func publicKey() throws -> Data? {",
            "func createKey() throws -> Data {",
            "func signDER(_ message: Data) throws -> Data {",
            "func deleteKey() throws -> Bool {",
        ])
    }

    func test_every_SecItem_call_in_Agent_is_given_kSecAttrAccessGroup_and_kSecAttrApplicationTag() throws {
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.unscopedSecItemCalls(text), 0, name)
            if name != "EnclaveKeyStore.swift" {
                XCTAssertEqual(Self.count(#"\bSecItem[A-Za-z]*\b|\bSecKeyCreateRandomKey\b"#, in: text), 0, name)
            }
        }
        let text = try Self.agent("EnclaveKeyStore.swift")
        XCTAssertEqual(Self.count(#"\bSecItem[A-Za-z]+\s*\("#, in: text), 2)
        // The scope keys are written last, so no entry a caller passes can widen them.
        XCTAssertEqual(try Self.storeBody("private func scoped(_ query: [CFString: Any]) -> CFDictionary"), [
            "var query = query",
            "query[kSecClass] = kSecClassKey",
            "query[kSecUseDataProtectionKeychain] = true",
            "query[kSecAttrAccessGroup] = identity.accessGroup",
            "query[kSecAttrApplicationTag] = identity.keyTag",
            "return query as CFDictionary",
        ])
    }

    func test_Agent_never_names_kSecAttrAccessibleWhenUnlocked_kSecAttrAccessibleAlways_userPresence_biometryAny_or_devicePasscode() throws {
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.matches(text, Self.forbiddenKeyClass), [], name)
        }
    }

    // MARK: - K3

    func test_signDER_is_only_declared_in_EnclaveKeyStore_and_never_named_elsewhere_in_Agent() throws {
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.signDERMentions(text), name == "EnclaveKeyStore.swift" ? 1 : 0, name)
        }
        let text = try Self.agent("EnclaveKeyStore.swift")
        XCTAssertEqual(Self.count(#"\bfunc signDER\("#, in: text), 1)
    }

    func test_the_only_SecKey_functions_in_Agent_are_create_random_key_create_signature_copy_public_key_and_external_representation() throws {
        for (name, text) in try Self.agentSources() {
            let used = Self.secKeyFunctions(text)
            XCTAssertTrue(used.isSubset(of: Self.allowedSecKeyFunctions), "\(name): \(used.subtracting(Self.allowedSecKeyFunctions))")
            if name != "EnclaveKeyStore.swift" { XCTAssertEqual(used, [], name) }
        }
        let text = try Self.agent("EnclaveKeyStore.swift")
        XCTAssertEqual(Self.count(#"\bSecKeyCreateSignature\b"#, in: text), 1)
        let sign = try XCTUnwrap(Self.body(after: "func signDER(_ message: Data) throws -> Data", in: text))
        XCTAssertEqual(Self.count(#"\bSecKeyCreateSignature\b"#, in: sign), 1)
    }

    // MARK: - Listener (D32)

    func test_the_listener_sets_the_requirement_before_resume_and_returns_true_only_after_both() throws {
        let text = try Self.agent("Listener.swift")
        let accept = try XCTUnwrap(Self.body(
            after: "func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool",
            in: text
        ))
        XCTAssertEqual(Self.statements(accept), [
            "connection.setCodeSigningRequirement(Requirements.caller(mode, for: identity))",
            "connection.exportedInterface = NSXPCInterface(with: PPAgentXPC.self)",
            "connection.exportedObject = endpoint",
            "connection.resume()",
            "return true",
        ])
        XCTAssertEqual(Self.count(#"\bsetCodeSigningRequirement\b"#, in: text), 1)
        XCTAssertEqual(Self.count(#"\bresume\(\)"#, in: text), 2) // the connection's and the listener's
        XCTAssertFalse(text.contains("return false"))
        // The caller requirement depends on the agent's own identity (security review S2), held as a constant.
        XCTAssertTrue(text.contains("    let identity: AgentIdentity\n"))
        XCTAssertTrue(text.contains("    let mode: SigningMode\n"))
        let serve = Self.statements(try XCTUnwrap(Self.body(
            after: "static func serve(identity: AgentIdentity, mode: SigningMode, service: AgentService) -> Never",
            in: text
        )))
        XCTAssertEqual(serve, [
            "let delegate = Listener(identity: identity, mode: mode, endpoint: AgentXPCEndpoint(service: service))",
            "let listener = NSXPCListener(machServiceName: identity.machService)",
            "listener.delegate = delegate",
            "listener.resume()",
            "withExtendedLifetime((listener, delegate)) { RunLoop.main.run() }",
            "exit(1)",
        ])
    }

    // MARK: - OSSignLog (D6, K5)

    func test_OSSignLog_logs_the_three_D6_lines_at_notice_with_every_value_public() throws {
        let text = try Self.agent("OSSignLog.swift")
        XCTAssertTrue(text.contains(#"Logger(subsystem: identity.bundleID, category: "sign")"#))
        XCTAssertEqual(Self.count(#"\.notice\("#, in: text), 3)
        XCTAssertEqual(Self.count(#"\.(log|debug|info|error|fault|critical|warning|trace)\("#, in: text), 0)
        for line in [
            #"logger.notice("sign ok path=\(path, privacy: .public) authority=\(authority, privacy: .public)")"#,
            #"logger.notice("sign refused reason=\(reason.rawValue, privacy: .public)")"#,
            #"logger.notice("sign failed stage=\(stage.rawValue, privacy: .public)")"#,
        ] {
            XCTAssertTrue(text.contains(line), line)
        }
        XCTAssertEqual(Self.count(#"\\\("#, in: text), Self.count(#"privacy: \.public\)"#, in: text))
        XCTAssertEqual(Self.count(#"\\\("#, in: text), 4)
    }

    // MARK: - SelfIdentity (K9)

    /// The kernel's view of the running process (security review N1): the on-disk static code can be swapped
    /// by a same-user process after exec, so it is never read.
    func test_the_identity_comes_from_SecTaskCreateFromSelf_and_SecTaskCopySigningIdentifier() throws {
        let text = try Self.agent("SelfIdentity.swift")
        XCTAssertEqual(Self.statements(try XCTUnwrap(Self.body(after: "static func signingIdentifier() -> String?", in: text))), [
            "guard let task = SecTaskCreateFromSelf(nil) else { return nil }",
            "return SecTaskCopySigningIdentifier(task, nil) as String?",
        ])
        let main = try Self.agent("main.swift")
        XCTAssertTrue(main.contains(
            "guard let signingID = SelfIdentity.signingIdentifier(), let identity = AgentIdentity(bundleID: signingID) else {"
        ))
        XCTAssertTrue(main.contains(#"fail("pp-agent: unknown bundle identifier")"#))
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.count(#"\bAgentIdentity\(bundleID:"#, in: text), name == "main.swift" ? 1 : 0, name)
            XCTAssertEqual(Self.count(#"\bSecTask\w*\("#, in: text) > 0, name == "SelfIdentity.swift", name)
        }
    }

    func test_Agent_never_calls_SecCodeCopyStaticCode_or_any_SecStaticCode_or_SecCode_function() throws {
        XCTAssertEqual(Self.count(Self.staticCode, in: "SecCodeCopyStaticCode(c, f, &s); var s: SecStaticCode?; SecStaticCodeCreateWithPath(u, f, &s); SecCodeCopySelf(f, &c)"), 4)
        XCTAssertEqual(Self.count(Self.staticCode, in: "SecTaskCreateFromSelf(nil); SecTaskCopySigningIdentifier(t, nil)"), 0)
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.all(Self.staticCode, in: text), [], name)
        }
    }

    static let staticCode = #"\bSecStaticCode\w*|\bSecCode[A-Z]\w*|\bSecCode\b"#

    func test_the_executable_path_comes_from_NSGetExecutablePath_and_realpath() throws {
        let text = try Self.agent("SelfIdentity.swift")
        XCTAssertEqual(Self.statements(try XCTUnwrap(Self.body(after: "static func executablePath() -> String", in: text))), [
            "var size: UInt32 = 0",
            "_ = _NSGetExecutablePath(nil, &size)",
            "var buffer = [CChar](repeating: 0, count: Int(size) + 1)",
            "guard _NSGetExecutablePath(&buffer, &size) == 0, let resolved = realpath(buffer, nil) else { return \"\" }",
            "defer { free(resolved) }",
            "return String(cString: resolved)",
        ])
        let main = try Self.agent("main.swift")
        XCTAssertTrue(main.contains("executablePath: SelfIdentity.executablePath()"))
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.count(#"\b_NSGetExecutablePath\b"#, in: text) > 0, name == "SelfIdentity.swift", name)
        }
    }

    func test_the_command_is_parsed_before_the_identity_so_help_and_usage_errors_need_no_signature() throws {
        let lines = Self.statements(try Self.agent("main.swift"))
        let parse = try XCTUnwrap(lines.firstIndex(of: "switch Command.parse(Array(CommandLine.arguments.dropFirst())) {"))
        let identity = try XCTUnwrap(lines.firstIndex { $0.hasPrefix("guard let signingID = SelfIdentity.signingIdentifier()") })
        XCTAssertLessThan(parse, identity)
        XCTAssertEqual(Array(lines[parse...].prefix(8)), [
            "switch Command.parse(Array(CommandLine.arguments.dropFirst())) {",
            "case .failure:",
            "write(Command.usage, to: .standardError)",
            "exit(2)",
            "case .success(.help):",
            "write(Command.usage, to: .standardOutput)",
            "exit(0)",
            "case let .success(parsed):",
        ])
    }

    // MARK: - main.swift (D22, K9)

    func test_main_swift_has_the_error_branch_for_a_missing_signing_mode() throws {
        let lines = Self.statements(try Self.agent("main.swift"))
        let i = try XCTUnwrap(lines.firstIndex(of: "#if PPAGENT_DEVELOPMENT && PPAGENT_DEVELOPER_ID"))
        XCTAssertEqual(Array(lines[i...].prefix(9)), [
            "#if PPAGENT_DEVELOPMENT && PPAGENT_DEVELOPER_ID",
            #"#error("set only one of PPAGENT_DEVELOPMENT and PPAGENT_DEVELOPER_ID")"#,
            "#elseif PPAGENT_DEVELOPMENT",
            "let mode = SigningMode.development",
            "#elseif PPAGENT_DEVELOPER_ID",
            "let mode = SigningMode.developerID",
            "#else",
            #"#error("set PPAGENT_DEVELOPMENT or PPAGENT_DEVELOPER_ID")"#,
            "#endif",
        ])
        XCTAssertEqual(lines.filter { $0.contains("SigningMode.") }.count, 2)
        XCTAssertEqual(lines.filter { $0.contains("mode =") }.count, 2)
        XCTAssertFalse(lines.contains { $0.contains("#if DEBUG") })
    }

    func test_Agent_never_names_Bundle_main_reads_the_environment_or_a_file_to_choose_a_name() throws {
        for (name, text) in try Self.agentSources() {
            XCTAssertEqual(Self.matches(text, Self.redirectors), [], name)
            if name != "Listener.swift" {
                XCTAssertFalse(text.contains("machServiceName"), name)
            }
        }
        let main = try Self.agent("main.swift")
        // The home directory comes from the password database, never from HOME (K9).
        XCTAssertTrue(main.contains("guard let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir else { return \"\" }"))
        XCTAssertEqual(Self.count(#"\bCommandLine\.arguments\b"#, in: main), 1)
    }

    func test_main_swift_wires_the_core_to_the_real_store_log_file_system_runner_and_uid() throws {
        let main = try Self.agent("main.swift")
        for wiring in [
            "EnclaveKeyStore(identity: identity)",
            "OSSignLog(identity: identity)",
            "LocalFileSystem()",
            "ProcessRunner()",
            "getuid()",
            "Listener.serve(identity: identity, mode: mode, service: service)",
            "SelfTest.run(service: service, identity: identity, now: now(), nonce: nonce())",
            "Status.lines(identity: identity, store: store, fileSystem: fileSystem, home: home())",
            "SecRandomCopyBytes(kSecRandomDefault, 16,",
        ] {
            XCTAssertTrue(main.contains(wiring), wiring)
        }
        // Installer and Status errors map to exit 1 with their fixed line.
        XCTAssertEqual(Self.count(#"catch let error as InstallerError \{ fail\(error\.message\) \}"#, in: main), 3)
        // A closed stdout or stderr must not raise.
        XCTAssertEqual(Self.statements(try XCTUnwrap(Self.body(after: "func write(_ text: String, to handle: FileHandle)", in: main))),
                       ["try? handle.write(contentsOf: Data(text.utf8))"])
        XCTAssertEqual(Self.count(#"\.write\((?!contentsOf:)"#, in: main), 0)
        XCTAssertEqual(Self.count(#"\.write\(contentsOf:"#, in: main), 1)
    }

    // MARK: - Entitlements (D21)

    func test_each_entitlements_file_holds_exactly_one_keychain_access_group_its_targets() throws {
        let expected = [
            "PPAgent.entitlements": "$(AppIdentifierPrefix)dev.papers-please.pp-agent",
            "PPAgentTest.entitlements": "$(AppIdentifierPrefix)dev.papers-please.pp-agent.test",
        ]
        for (file, group) in expected {
            let data = try XCTUnwrap(Self.agent(file).data(using: .utf8))
            let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
            let dict = try XCTUnwrap(plist as? [String: Any], file)
            XCTAssertEqual(Array(dict.keys), ["keychain-access-groups"], file)
            XCTAssertEqual(dict["keychain-access-groups"] as? [String], [group], file)
        }
    }

    // MARK: - project.yml (D1, D2, D21, D22)

    /// Every line of `project.yml` that is not blank or a comment, trailing whitespace removed, indentation kept.
    static func significantLines(_ yml: String) -> [String] {
        yml.split(separator: "\n").map { line -> String in
            var line = String(line)
            while line.last == " " || line.last == "\t" { line.removeLast() }
            return line
        }.filter { !$0.isEmpty && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") }
    }

    static let expectedProject = """
        name: PPAgent
        options:
          deploymentTarget:
            macOS: "14.0"
        packages:
          PPAgentCore:
            path: "."
        settings:
          base:
            DEVELOPMENT_TEAM: U8Q784665S
            CODE_SIGN_STYLE: Automatic
            SWIFT_VERSION: "5.0"
          configs:
            Debug:
              SWIFT_ACTIVE_COMPILATION_CONDITIONS: "DEBUG PPAGENT_DEVELOPMENT"
            Release:
              SWIFT_ACTIVE_COMPILATION_CONDITIONS: PPAGENT_DEVELOPER_ID
        targets:
          PPAgent:
            type: application
            platform: macOS
            sources:
              - path: Agent
                excludes: [PPAgentTest.entitlements]
            dependencies:
              - package: PPAgentCore
                product: PPAgentCore
            scheme: {}
            settings:
              base:
                PRODUCT_BUNDLE_IDENTIFIER: dev.papers-please.pp-agent
                PRODUCT_NAME: PPAgent
                EXECUTABLE_NAME: pp-agent
                CODE_SIGN_ENTITLEMENTS: Agent/PPAgent.entitlements
                ENABLE_HARDENED_RUNTIME: YES
                CODE_SIGN_INJECT_BASE_ENTITLEMENTS: NO
                ENABLE_DEBUG_DYLIB: NO
                GENERATE_INFOPLIST_FILE: YES
                INFOPLIST_KEY_LSBackgroundOnly: YES
                MARKETING_VERSION: 0.1.0
                CURRENT_PROJECT_VERSION: 1
          PPAgentTest:
            type: application
            platform: macOS
            sources:
              - path: Agent
                excludes: [PPAgent.entitlements]
            dependencies:
              - package: PPAgentCore
                product: PPAgentCore
            scheme: {}
            settings:
              base:
                PRODUCT_BUNDLE_IDENTIFIER: dev.papers-please.pp-agent.test
                PRODUCT_NAME: PPAgentTest
                EXECUTABLE_NAME: pp-agent
                CODE_SIGN_ENTITLEMENTS: Agent/PPAgentTest.entitlements
                ENABLE_HARDENED_RUNTIME: YES
                CODE_SIGN_INJECT_BASE_ENTITLEMENTS: NO
                ENABLE_DEBUG_DYLIB: NO
                GENERATE_INFOPLIST_FILE: YES
                INFOPLIST_KEY_LSBackgroundOnly: YES
                MARKETING_VERSION: 0.1.0
                CURRENT_PROJECT_VERSION: 1
        """

    func test_project_yml_is_exactly_the_decided_spec_hardening_executable_name_both_compilation_conditions_and_the_two_bundle_ids() throws {
        let yml = try Self.read("project.yml")
        XCTAssertTrue(yml.hasPrefix("# SPDX-License-Identifier: BUSL-1.1\n"))
        let got = Self.significantLines(yml)
        let want = Self.significantLines(Self.expectedProject)
        XCTAssertEqual(want.count, 64)
        XCTAssertEqual(got, want)
        for (i, pair) in zip(got, want).enumerated() where pair.0 != pair.1 {
            XCTFail("project.yml significant line \(i + 1): \(pair.0) != \(pair.1)")
        }
    }
}
