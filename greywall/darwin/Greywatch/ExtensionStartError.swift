import Foundation

// Classifies why the proxy tunnel didn't start, split out of ProxyManager so
// it carries no NetworkExtension dependency and can be unit-tested directly
// (see Tests/ExtensionStartErrorTests.swift, which compiles this file into the
// dependency-free test bundle).

enum ExtensionStartError {
    /// Shown when the extension still isn't registered after the retries.
    static let notRegisteredMessage =
        "macOS has not registered the Greywatch network extension. Quit Greywatch and open it again. If that does not help, restart the Mac or install a newer build."

    /// The extension isn't there (yet) for nesessionmanager:
    /// - NEVPNConnectionErrorDomain 14 (NEVPNConnectionErrorPluginDisabled,
    ///   "could not be found or needed to be updated"): what the app gets when
    ///   the tunnel starts while sysextd replaces the extension (seen on a
    ///   Mac 2026-12-15, after an install of a newer build).
    /// - NEAgentErrorDomain 2: no registration at all ("Found 0
    ///   registrations"), seen in nesessionmanager's log.
    /// Looked for in the error and the errors under it, since the app may get
    /// it wrapped.
    static func isNotRegistered(_ error: Error) -> Bool {
        var pending: [NSError] = [error as NSError]
        var visited = 0
        while let e = pending.popLast(), visited < 16 {
            visited += 1
            if e.domain == "NEVPNConnectionErrorDomain", e.code == 14 { return true }
            if e.domain == "NEAgentErrorDomain", e.code == 2 { return true }
            if let u = e.userInfo[NSUnderlyingErrorKey] as? NSError { pending.append(u) }
            if let us = e.userInfo[NSMultipleUnderlyingErrorsKey] as? [NSError] { pending.append(contentsOf: us) }
        }
        return false
    }

    /// Domain and code first: the log must show which error the app really
    /// gets, to confirm what `isNotRegistered` matches.
    static func describe(_ error: Error) -> String {
        let e = error as NSError
        return "\(e.domain) \(e.code): \(e.localizedDescription)"
    }
}
