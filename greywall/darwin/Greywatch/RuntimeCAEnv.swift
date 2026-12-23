import Foundation
import os.log

/// Make language runtimes that ignore
/// the macOS keychain trust the MITM CA, so their TLS can be inspected.
///
/// - Node (Claude Code, Codex CLI, Gemini CLI): `NODE_EXTRA_CA_CERTS`, which
///   ADDS a CA to Node's bundled roots. Set for the user's launchd session
///   with `launchctl setenv`, so apps and shells started afterwards get it.
/// - Python / OpenSSL tools: `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` REPLACE
///   the trust store, so they point at a combined bundle (the roots this Mac
///   trusts + the MITM CA) in `~/.greywatch`. By default they are only
///   written to `ca-env.sh`, which a shell sources by choice. With the
///   Settings switch (`ca_env_session`, off by default) they are also set
///   for the session.
///
/// The session variables are never set over another value, and only our own
/// values are unset (CAEnvPlan). When the CA is no longer trusted the
/// variables go and the bundle stays, without the MITM CA: a process started
/// before still has its path, and a missing file would break all its TLS.
/// For the same reason the bundle is never written without the system's
/// roots.
enum RuntimeCAEnv {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "ca-env")
    private static let queue = DispatchQueue(label: "\(AppIdentifiers.app).ca-env")
    /// The variables the switch sets for the session.
    private static let sessionVars = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"]
    /// A run that did not reach its state (another value in a variable, a
    /// file not written) is done again this often, from the status poll:
    /// the user may have removed the other value.
    private static let retryInterval: TimeInterval = 60
    /// While the CA is trusted the bundle is written again this often: the
    /// keychain may have a new company CA.
    private static let refreshInterval: TimeInterval = 3600

    // Only on `queue`.
    private static var applied: (trusted: Bool, session: Bool?)?
    private static var last: (stateDir: String, trusted: Bool)?
    /// The stored switch; nil until the store is open. Until then the
    /// session variables of an earlier run stay as they are.
    private static var session: Bool?
    /// The session variables the last `apply` found with another value.
    private static var conflicts: [String] = []
    /// The last run: when, whether it reached its state, and what it logged.
    private static var lastRun = Date.distantPast
    private static var lastOK = true
    private static var lastLogged = ""

    /// The bundle for shells that sourced the `ca-env.sh` of an earlier
    /// build. In the app-group container, where macOS restricts other apps'
    /// access; a new `ca-env.sh` names `sessionBundlePath`.
    static func bundlePath(stateDir: String) -> String {
        (stateDir as NSString).appendingPathComponent("ca-bundle.pem")
    }

    static func envFilePath(stateDir: String) -> String {
        (stateDir as NSString).appendingPathComponent("ca-env.sh")
    }

    /// The bundle `ca-env.sh` and the session variables point at. Not in the
    /// app-group container: macOS restricts other apps' access to it, and a
    /// bundle a tool cannot read breaks all its TLS.
    static var sessionBundlePath: String {
        (NSHomeDirectory() as NSString).appendingPathComponent(".greywatch/ca-bundle.pem")
    }

    /// Bring the environment in line with the trust state. Cheap when nothing
    /// changed; call it from the status poll. Safe from any thread.
    static func sync(stateDir: String, trusted: Bool) {
        queue.async {
            last = (stateDir, trusted)
            run()
        }
    }

    /// The stored switch may have changed (store opened, settings saved).
    /// Safe from any thread.
    static func settingsChanged() {
        queue.async {
            session = EndpointIngest.caEnvSession()
            run()
        }
    }

    private static func run() {
        guard let last else { return }
        let age = Date().timeIntervalSince(lastRun)
        let same = applied.map { $0 == (last.trusted, session) } ?? false
        let due = !same || (!lastOK && age >= retryInterval) || (last.trusted && age >= refreshInterval)
        guard due else { return }
        let (state, ok) = last.trusted ? apply(stateDir: last.stateDir) : (remove(stateDir: last.stateDir), true)
        applied = (last.trusted, session)
        lastRun = Date()
        lastOK = ok
        let detail = state == .other ? "not set, another value is there: " + conflicts.joined(separator: ", ") : ""
        // Every run is reported (the host keeps a conflict's audit record
        // for a later run when it could not write it); the log has changes.
        EndpointIngest.caEnvReport(session == true ? state : .off, detail: detail)
        let line = "trusted \(last.trusted), switch \(session.map { $0 ? "on" : "off" } ?? "unknown"), "
            + "state \(state) \(detail)\(ok ? "" : " (will try again)")"
        if line != lastLogged {
            log.log("runtime CA env: \(line, privacy: .public)")
            lastLogged = line
        }
    }

    /// What the app did with the switch (endpoint_ca_env_report).
    enum State: Int32 { case off = 0, on, other, untrusted, failed }

    /// Returns the switch's state and whether everything this run wanted
    /// was done (false: `run` tries again).
    private static func apply(stateDir: String) -> (State, Bool) {
        let ca = (stateDir as NSString).appendingPathComponent("mitm-ca.crt")
        guard let caPEM = try? String(contentsOfFile: ca, encoding: .utf8) else {
            log.error("no MITM CA at \(ca, privacy: .public)")
            if session != nil { unsetOurs() }
            return (session == true ? .failed : .off, false)
        }
        launchctl(["setenv", "NODE_EXTRA_CA_CERTS", ca])
        // Without the roots a bundle would trust only the MITM CA, and a
        // tool that reads it would reject every host Greywatch does not
        // intercept: then no bundle is written, and one of an earlier run
        // stays.
        let roots = TrustedRoots.pem(without: AppIdentifiers.mitmCACommonName)
        var haveBundle = false
        if roots.isEmpty {
            log.error("the system's roots cannot be read; the CA bundles are not written")
        } else {
            let pem = roots + caPEM
            do {
                try pem.write(toFile: bundlePath(stateDir: stateDir), atomically: true, encoding: .utf8)
            } catch {
                log.error("ca bundle: \(error.localizedDescription, privacy: .public)")
            }
            haveBundle = writeSessionBundle(pem)
        }
        var ok = haveBundle
        if haveBundle {
            let env = """
            # Greywatch: trust the local MITM CA in runtimes that ignore the keychain.
            # Source from your shell profile:  . "\(envFilePath(stateDir: stateDir))"
            export NODE_EXTRA_CA_CERTS="\(ca)"
            export SSL_CERT_FILE="\(sessionBundlePath)"
            export REQUESTS_CA_BUNDLE="\(sessionBundlePath)"

            """
            do {
                try env.write(toFile: envFilePath(stateDir: stateDir), atomically: true, encoding: .utf8)
            } catch {
                log.error("ca-env.sh: \(error.localizedDescription, privacy: .public)")
                ok = false
            }
        }
        guard let session else { return (.off, ok) }
        guard session else {
            unsetOurs()
            return (.off, ok)
        }
        guard haveBundle else {
            unsetOurs()
            return (.failed, false)
        }
        conflicts = []
        for name in sessionVars {
            switch CAEnvPlan.whenOn(current: getenv(name), ours: sessionBundlePath) {
            case .set: launchctl(["setenv", name, sessionBundlePath])
            case .keep: conflicts.append(name)
            }
        }
        return conflicts.isEmpty ? (.on, ok) : (.other, false)
    }

    private static func remove(stateDir: String) -> State {
        launchctl(["unsetenv", "NODE_EXTRA_CA_CERTS"])
        unsetOurs()
        try? FileManager.default.removeItem(atPath: bundlePath(stateDir: stateDir))
        try? FileManager.default.removeItem(atPath: envFilePath(stateDir: stateDir))
        // A shell that sourced ca-env.sh, or a process started while the
        // switch was on, still reads the session bundle: it stays, without
        // the MITM CA.
        if FileManager.default.fileExists(atPath: sessionBundlePath) {
            let roots = TrustedRoots.pem(without: AppIdentifiers.mitmCACommonName)
            if roots.isEmpty || !writeSessionBundle(roots) {
                log.error("the session CA bundle could not be written again; it still has the capture certificate")
            }
        }
        return .untrusted
    }

    /// Unset the session variables only when they hold exactly what we set.
    private static func unsetOurs() {
        for name in sessionVars where CAEnvPlan.unsetWhenOff(current: getenv(name), ours: sessionBundlePath) {
            launchctl(["unsetenv", name])
        }
    }

    private static func writeSessionBundle(_ pem: String) -> Bool {
        let path = sessionBundlePath
        let dir = (path as NSString).deletingLastPathComponent
        do {
            try FileManager.default.createDirectory(
                atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try pem.write(toFile: path, atomically: true, encoding: .utf8)
            return true
        } catch {
            log.error("session ca bundle: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private static func getenv(_ name: String) -> String {
        let p = Process()
        let out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["getenv", name]
        p.standardOutput = out
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            return ""
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func launchctl(_ args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            log.error("launchctl \(args.first ?? "", privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }
}
