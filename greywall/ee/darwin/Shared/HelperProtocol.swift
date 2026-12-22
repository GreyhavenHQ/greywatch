import Foundation

/// The privileged-helper XPC contract, compiled into both the app (the client)
/// and the `GreywatchHelper` LaunchDaemon (the server) via the `Shared` target
/// membership — so the two ends stay in lockstep by construction. Keep it
/// dependency-free (Foundation only).
///
/// The helper runs as root and does exactly one privileged thing the user app
/// cannot: write the **System keychain**. It deliberately does NOT set trust.
/// Promoting the CA to a trusted root stays in the app, behind a live
/// `SecTrustSettingsSetTrustSettings(.admin)` Touch ID prompt. That split is the
/// security invariant (see `THREAT-MODEL.md`): if an
/// attacker ever defeats the helper's XPC peer check, the worst they achieve is
/// adding an *untrusted* cert to the System keychain (inert) — a trusted-root
/// install always requires user presence.
///
/// Errors flow back as `NSError` (whitelisted by NSXPC in reply blocks); the
/// helper never returns key material or arbitrary data.
@objc protocol GreywatchHelperProtocol {
    /// Add the app-minted MITM CA **public** certificate (DER) to the System
    /// keychain. Idempotent — a duplicate is treated as success. The helper never
    /// receives or stores the CA private key (the app keeps it in its keychain
    /// access group). `reply(nil)` on success, else an `NSError`.
    func installCACertificate(_ der: Data, withReply reply: @escaping (Error?) -> Void)

    /// Remove every System-keychain certificate whose subject Common Name equals
    /// `commonName` — used to clear duplicate `Greywatch MITM CA`s left by earlier
    /// installs. The helper **validates `commonName` against our own CA's CN**
    /// (`AppIdentifiers.mitmCACommonName`) and refuses any other value, so the
    /// privileged remove-by-CN can never target an arbitrary admin-added cert.
    /// `reply(nil)` on success (including "none found").
    func removeCACertificates(commonName: String, withReply reply: @escaping (Error?) -> Void)

    /// The helper's own `CFBundleVersion`, so the app can detect a stale helper
    /// after an app update and surface "reinstall to update". The helper has no
    /// self-update path — it rides the `.pkg` and is re-bootstrapped by the
    /// installer's postinstall on every upgrade.
    func helperVersion(withReply reply: @escaping (String) -> Void)

    /// Make Node.js clients trust the MITM CA: write the CA **public** cert (`pem`)
    /// to `AppIdentifiers.nodeCAExportPath` and install a managed block in
    /// `/etc/zshenv` exporting `NODE_EXTRA_CA_CERTS` to point at it. Node ignores
    /// the System keychain, so without this a node-hosted CLI rejects the forged
    /// leaf and can't be intercepted. Unlike the keychain add, this grants no new
    /// trust the keychain path doesn't already grant system-wide — it just makes
    /// Node honor the same CA — so it needs no user-presence step. Idempotent
    /// (rewrites its managed block); `reply(nil)` on success.
    func installNodeCATrust(_ pem: Data, withReply reply: @escaping (Error?) -> Void)

    /// Reverse `installNodeCATrust`: strip the managed block from `/etc/zshenv` and
    /// delete the exported PEM. `reply(nil)` on success (including "already gone").
    func removeNodeCATrust(withReply reply: @escaping (Error?) -> Void)
}
