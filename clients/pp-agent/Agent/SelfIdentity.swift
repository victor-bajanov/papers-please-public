// SPDX-License-Identifier: BUSL-1.1
import Darwin
import Foundation
import Security

/// The process's own name and path, taken from the kernel's view of its signature and from dyld, never from
/// the main bundle: `CFProcessPath` in the environment redirects `Bundle.main` (K9; security review S1).
enum SelfIdentity {
    /// The signing identifier of the running process as the kernel holds it (`SecTaskCopySigningIdentifier`),
    /// which Xcode sets to the bundle id when it signs the app. The on-disk code is never read: a same-user
    /// process could swap the file after exec (security review N1). `nil` when it cannot be read.
    static func signingIdentifier() -> String? {
        guard let task = SecTaskCreateFromSelf(nil) else { return nil }
        return SecTaskCopySigningIdentifier(task, nil) as String?
    }

    /// The running executable as dyld reports it, symbolic links resolved (§2.6, D26). Empty when it cannot be
    /// resolved, which `install` refuses.
    static func executablePath() -> String {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buffer, &size) == 0, let resolved = realpath(buffer, nil) else { return "" }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}
