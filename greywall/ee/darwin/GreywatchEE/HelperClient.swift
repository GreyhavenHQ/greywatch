import Foundation
import os.log

/// Client side of the privileged-helper XPC channel. Connects to the helper's
/// Mach service, **pins the helper's code signature** (SR3 mutual auth) so the app
/// won't trust a rogue process that grabbed the name, and exposes async wrappers
/// over `GreywatchHelperProtocol`.
///
/// Each call uses a fresh connection that is torn down when the call returns —
/// the helper is launch-on-demand and idle-exits, so there's nothing to keep open.
final class HelperClient {
    private let log = Logger(subsystem: AppIdentifiers.app, category: "helper-client")

    enum HelperError: Error, CustomStringConvertible {
        /// Couldn't reach / validate the helper (not installed, wrong signature,
        /// connection dropped). The CA work simply didn't happen.
        case unavailable(String)
        /// The helper ran the op and reported a failure.
        case remote(String)

        var description: String {
            switch self {
            case .unavailable(let m): return "Privileged helper unavailable: \(m)"
            case .remote(let m): return m
            }
        }
    }

    /// The helper must satisfy this before we trust its replies: Apple-rooted
    /// chain, our Team OU, and the exact helper bundle id. (Apple Development certs
    /// carry the Team OU too, so this also matches the Debug-signed helper.)
    private static let helperRequirement =
        "anchor apple generic "
        + "and certificate leaf[subject.OU] = \"\(AppIdentifiers.team)\" "
        + "and identifier \"\(AppIdentifiers.helper)\""

    /// Bound on a single helper call. The ops are quick keychain writes, so this
    /// only trips on a genuinely stuck helper (accepted the connection but never
    /// replied — neither the reply block nor `invalidationHandler` would fire, so
    /// the `await` would otherwise hang forever and leave the UI's `installingTrust`
    /// stuck true). On timeout we resume with `.unavailable` via `ResumeOnce`.
    private static let callTimeoutNanos: UInt64 = 10_000_000_000 // 10s

    // MARK: - public API

    func installCACertificate(_ der: Data) async throws {
        try await performVoid { proxy, reply in proxy.installCACertificate(der, withReply: reply) }
    }

    func removeCACertificates(commonName: String) async throws {
        try await performVoid { proxy, reply in
            proxy.removeCACertificates(commonName: commonName, withReply: reply)
        }
    }

    func installNodeCATrust(_ pem: Data) async throws {
        try await performVoid { proxy, reply in proxy.installNodeCATrust(pem, withReply: reply) }
    }

    func removeNodeCATrust() async throws {
        try await performVoid { proxy, reply in proxy.removeNodeCATrust(withReply: reply) }
    }

    func helperVersion() async throws -> String {
        let conn = makeConnection()
        defer { conn.invalidate() }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String, Error>) in
            let once = ResumeOnce()
            conn.invalidationHandler = {
                once.run { cont.resume(throwing: HelperError.unavailable("connection invalidated")) }
            }
            Self.armTimeout(once) { cont.resume(throwing: HelperError.unavailable("helper timed out")) }
            guard let proxy = proxy(conn, once: once, fail: { cont.resume(throwing: $0) }) else { return }
            proxy.helperVersion { version in once.run { cont.resume(returning: version) } }
        }
    }

    // MARK: - plumbing

    /// Fire `onTimeout` after `callTimeoutNanos` unless `once` already resumed. The
    /// detached sleep just no-ops through the `ResumeOnce` guard if the reply or
    /// invalidation won the race first.
    private static func armTimeout(_ once: ResumeOnce, _ onTimeout: @escaping () -> Void) {
        Task {
            try? await Task.sleep(nanoseconds: callTimeoutNanos)
            once.run(onTimeout)
        }
    }

    private func makeConnection() -> NSXPCConnection {
        let conn = NSXPCConnection(machServiceName: AppIdentifiers.helperMachService, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: GreywatchHelperProtocol.self)
        // SR3: validate the helper before exchanging anything.
        conn.setCodeSigningRequirement(Self.helperRequirement)
        conn.resume()
        return conn
    }

    /// Resolve the typed proxy with an error handler wired to `fail` (guarded by
    /// `once`). Returns nil after signalling failure if the proxy can't be made.
    private func proxy(_ conn: NSXPCConnection,
                       once: ResumeOnce,
                       fail: @escaping (Error) -> Void) -> GreywatchHelperProtocol? {
        let p = conn.remoteObjectProxyWithErrorHandler { err in
            once.run { fail(HelperError.unavailable(err.localizedDescription)) }
        }
        guard let helper = p as? GreywatchHelperProtocol else {
            once.run { fail(HelperError.unavailable("could not obtain helper proxy")) }
            return nil
        }
        return helper
    }

    /// Shared shape for the two `(Error?) -> Void`-reply operations.
    private func performVoid(
        _ invoke: @escaping (GreywatchHelperProtocol, @escaping (Error?) -> Void) -> Void
    ) async throws {
        let conn = makeConnection()
        defer { conn.invalidate() }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = ResumeOnce()
            conn.invalidationHandler = {
                once.run { cont.resume(throwing: HelperError.unavailable("connection invalidated")) }
            }
            Self.armTimeout(once) { cont.resume(throwing: HelperError.unavailable("helper timed out")) }
            guard let helper = proxy(conn, once: once, fail: { cont.resume(throwing: $0) }) else { return }
            invoke(helper) { error in
                once.run {
                    if let error {
                        cont.resume(throwing: HelperError.remote(error.localizedDescription))
                    } else {
                        cont.resume(returning: ())
                    }
                }
            }
        }
    }
}

/// Ensures a continuation is resumed exactly once — the reply block and the
/// invalidation handler can both fire, but a `CheckedContinuation` must resume
/// only once.
private final class ResumeOnce {
    private let lock = NSLock()
    private var done = false
    func run(_ body: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !done else { return }
        done = true
        body()
    }
}
