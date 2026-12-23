import Foundation
import os.log
import Security

/// Installs / checks trust for the on-device MITM CA so the embedded proxy's
/// forged per-SNI leaves validate in the user's apps.
///
/// The app mints the CA and writes its **public** cert to
/// `<stateDir>/mitm-ca.crt` (see `MitmCA`). Making it a trusted system root is
/// split in two so the only user-facing prompt is Touch ID:
///
///   1. The **privileged helper** (root LaunchDaemon) adds the cert to the System
///      keychain — a root-only write, performed silently (no prompt). See
///      `HelperClient` / `Helper/CAInstaller.swift`.
///   2. The **app** marks it a trusted root via
///      `SecTrustSettingsSetTrustSettings(.admin)`, whose dialog offers Touch ID
///      (password fallback) — unlike the old `AuthorizationExecuteWithPrivileges`
///      path, which could only ever show a password.
///
/// The helper never sets trust: a trusted-root install always requires this live
/// user-presence step (see `THREAT-MODEL.md`).
enum MitmTrust {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "mitm-trust")

    /// The CA's subject CN (set by the Go core's `caCommonName`, ca_darwin.go).
    /// Used to find duplicate CAs from earlier installs for cleanup, and passed to
    /// the helper, which validates against the same shared constant.
    static let caCommonName = AppIdentifiers.mitmCACommonName

    /// CA cert path inside the shared app-group state dir. Must match the Go
    /// core's `caCertFile` (`ca_darwin.go`).
    static func caCertPath(stateDir: String) -> String {
        (stateDir as NSString).appendingPathComponent("mitm-ca.crt")
    }

    enum TrustError: Error, CustomStringConvertible {
        case certMissing
        case cancelled
        case needsApproval
        case helperUnavailable(String)
        case install(String)

        var description: String {
            switch self {
            case .certMissing: return "MITM CA cert not found (is the proxy running?)"
            case .cancelled: return "User cancelled the trust prompt"
            case .needsApproval:
                return "Approve “GreywatchEE” in System Settings > Login Items, then try again."
            case .helperUnavailable(let msg): return msg
            case .install(let msg): return "Failed to install the certificate: \(msg)"
            }
        }
    }

    /// Whether the CA is properly installed: the cert is present in a keychain
    /// **and** is honored as a trusted root anchor. Both are required on purpose.
    ///
    /// A raw `SecTrustSettingsCopyTrustSettings` status check false-positives on a
    /// half-present record (admin trust setting written, but the cert never landed
    /// in the System keychain), which is what made the UI claim "HTTPS enabled"
    /// while Keychain Access showed no root. `SecTrustEvaluateWithError` is the
    /// real TLS-validation evaluation, but on its own it *also* returns true for
    /// that orphaned-trust-setting state — so we additionally require the cert to
    /// actually exist in a search-list keychain. That makes `install` re-run (and
    /// add the visible cert) on a machine left in the orphaned state by an older
    /// build, instead of short-circuiting and leaving it invisible.
    static func isInstalled(stateDir: String) -> Bool {
        guard let cert = loadCert(stateDir: stateDir) else { return false }
        return isInKeychain(cert) && isTrustedAnchor(cert)
    }

    /// True if `cert` is honored as a trusted anchor — the same evaluation real
    /// TLS validation performs.
    private static func isTrustedAnchor(_ cert: SecCertificate) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust
        else {
            return false
        }
        return SecTrustEvaluateWithError(trust, nil)
    }

    /// True if `cert` exists in one of the search-list keychains (login + System).
    /// `add-trusted-cert -k System.keychain` puts it in the System keychain, which
    /// is world-readable, so a user-context query finds it.
    private static func isInKeychain(_ cert: SecCertificate) -> Bool {
        let der = SecCertificateCopyData(cert) as Data
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let certs = out as? [SecCertificate]
        else {
            return false
        }
        return certs.contains { (SecCertificateCopyData($0) as Data) == der }
    }

    /// Whether the Node CA trust is in place: the exported PEM exists and the
    /// managed `/etc/zshenv` block is present. Both are world-readable, so the
    /// (non-root) app can check without the helper — this keeps `install`
    /// idempotent while still repairing a machine that has keychain trust but
    /// predates the Node export.
    private static func isNodeCATrustInstalled() -> Bool {
        guard FileManager.default.fileExists(atPath: AppIdentifiers.nodeCAExportPath),
              let zshenv = try? String(contentsOfFile: AppIdentifiers.zshenvPath, encoding: .utf8)
        else {
            return false
        }
        return zshenv.contains(AppIdentifiers.nodeCAManagedBegin)
    }

    /// Install the CA as a trusted system root: the privileged helper adds the
    /// cert to the System keychain (silent), then the app marks it a trusted root
    /// via `SecTrustSettingsSetTrustSettings(.admin)` — the one Touch ID prompt.
    /// Idempotent: a cheap no-op when the cert is already in the keychain and
    /// trusted (and, once 4.3 lands, no stale duplicates remain). Returns true if
    /// it changed anything.
    @discardableResult
    static func install(stateDir: String) async throws -> Bool {
        guard let cert = loadCert(stateDir: stateDir) else {
            throw TrustError.certMissing
        }
        let der = SecCertificateCopyData(cert) as Data

        // Other `Greywatch MITM CA` certs in the keychain — duplicates from older
        // builds (the extension-minted-CA era / old `add-trusted-cert` installs).
        let stale = certsInKeychain(commonName: caCommonName)
            .filter { (SecCertificateCopyData($0) as Data) != der }

        // Idempotent: current cert already present + trusted, nothing stale, and the
        // Node CA export is in place too (so a machine that had keychain trust before
        // this feature shipped still gets the Node export added on next run).
        if stale.isEmpty, isInKeychain(cert), isTrustedAnchor(cert), isNodeCATrustInstalled() {
            return false
        }

        // Make sure the privileged helper is registered before we try to reach it.
        // The `.pkg` installs a system daemon (no-op here); a drag-installed app
        // registers the bundled daemon via SMAppService, which needs a one-time
        // System Settings approval before the helper can run.
        switch await HelperManager.ensure() {
        case .ready:
            break
        case .needsApproval:
            throw TrustError.needsApproval
        case .unavailable(let msg):
            throw TrustError.helperUnavailable(msg)
        }

        // 1. Scrub stale admin trust settings first, so deleting the certs below
        //    doesn't leave orphaned trust records. The admin trust right caches its
        //    credential, so these + the final `setAdminTrust` are one Touch ID
        //    prompt in practice. Best-effort.
        for c in stale {
            let s = SecTrustSettingsRemoveTrustSettings(c, .admin)
            if s != errSecSuccess, s != errSecItemNotFound {
                log.error("couldn't remove a stale trust setting (\(s))")
            }
        }
        // 2. Delete stale keychain items via the helper (silent, root). Matches by
        //    CN, so it also removes any prior copy of the current cert — which we
        //    re-add next, making this safe.
        if !stale.isEmpty {
            do {
                try await HelperClient().removeCACertificates(commonName: caCommonName)
            } catch {
                log.error("helper couldn't remove stale certs: \(String(describing: error), privacy: .public)")
            }
        }

        // 3. Add the current cert to the System keychain via the root helper — no
        //    prompt (idempotent if step 2 didn't remove it).
        do {
            try await HelperClient().installCACertificate(der)
        } catch {
            throw TrustError.install("\(error)")
        }

        // 4. Mark it a trusted root — the Touch ID prompt.
        try setAdminTrust(cert)

        // 5. Let Node.js clients trust the CA too. Node uses its own bundled CA
        //    store, not the System keychain, so node-hosted CLIs (gemini, claude-code,
        //    …) reject the forged leaf until NODE_EXTRA_CA_CERTS points at our CA.
        //    Best-effort: a failure here must not undo the native-app trust just
        //    installed above, so log and carry on rather than throw.
        if let pem = try? Data(contentsOf: URL(fileURLWithPath: caCertPath(stateDir: stateDir))) {
            do {
                try await HelperClient().installNodeCATrust(pem)
            } catch {
                log.error("couldn't install Node CA trust: \(String(describing: error), privacy: .public)")
            }
        }

        if !stale.isEmpty {
            log.notice("removed \(stale.count) duplicate Greywatch MITM CA cert(s) during install")
        }
        log.notice("MITM CA installed (helper keychain add + admin trust)")
        return true
    }

    /// Mark `cert` as a trusted root in the **admin** trust domain. The dialog this
    /// raises offers Touch ID (with a password fallback). `errAuthorizationCanceled`
    /// means the user dismissed it.
    private static func setAdminTrust(_ cert: SecCertificate) throws {
        let trustSettings: [[String: Any]] = [
            [kSecTrustSettingsPolicy as String: SecPolicyCreateBasicX509()],
            [kSecTrustSettingsPolicy as String: SecPolicyCreateSSL(true, nil)],
        ]
        let status = SecTrustSettingsSetTrustSettings(cert, .admin, trustSettings as CFTypeRef)
        switch status {
        case errSecSuccess:
            return
        case errAuthorizationCanceled:
            throw TrustError.cancelled
        default:
            throw TrustError.install("couldn't write trust settings (\(status))")
        }
    }

    /// Every certificate in the search-list keychains whose subject CN matches —
    /// used to find the current cert's prior copies and stale duplicates from
    /// earlier installs.
    private static func certsInKeychain(commonName name: String) -> [SecCertificate] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnRef as String: true,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let certs = out as? [SecCertificate]
        else {
            return []
        }
        return certs.filter { commonName($0) == name }
    }

    private static func commonName(_ cert: SecCertificate) -> String? {
        var cn: CFString?
        guard SecCertificateCopyCommonName(cert, &cn) == errSecSuccess else { return nil }
        return cn as String?
    }

    /// Reconcile system trust with the current CA: ensure the cert the extension
    /// is signing with (`mitm-ca.crt`, derived from the keychain-backed CA key) is
    /// in the System keychain and trusted as a root. Returns true if it changed
    /// anything (so the caller can enable interception); a cheap no-op when already
    /// installed and trusted. Prompts (Touch ID) only when it actually installs.
    ///
    /// In steady state there's nothing stale to clean up — the app owns a stable CA
    /// (the key lives in the keychain and the cert is re-derived from it). `install`
    /// still reconciles any duplicates left by older builds during migration.
    @discardableResult
    static func sync(stateDir: String) async throws -> Bool {
        try await install(stateDir: stateDir)
    }

    /// Untrust and remove the Greywatch MITM CA. NOT part of normal operation —
    /// turning interception off must not untrust the CA. Kept for an explicit
    /// "remove certificate" action only. Best-effort: untrust every matching CA
    /// (admin domain), then have the helper delete the keychain items.
    static func uninstall() async {
        for c in certsInKeychain(commonName: caCommonName) {
            let s = SecTrustSettingsRemoveTrustSettings(c, .admin)
            if s != errSecSuccess, s != errSecItemNotFound {
                log.error("uninstall: couldn't remove a trust setting (\(s))")
            }
        }
        try? await HelperClient().removeCACertificates(commonName: caCommonName)
        try? await HelperClient().removeNodeCATrust()
    }

    // MARK: - internals

    private static func loadCert(stateDir: String) -> SecCertificate? {
        let path = caCertPath(stateDir: stateDir)
        guard let pem = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let der = derFromPEM(pem),
              let cert = SecCertificateCreateWithData(nil, der as CFData)
        else {
            return nil
        }
        return cert
    }

    /// Strip PEM armor and base64-decode to DER. The Go core writes a single
    /// `CERTIFICATE` PEM block; tolerate already-DER input too.
    private static func derFromPEM(_ data: Data) -> Data? {
        guard let text = String(data: data, encoding: .utf8),
              text.contains("-----BEGIN")
        else {
            return data
        }
        let b64 = text
            .split(separator: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: b64)
    }
}
