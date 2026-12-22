import Foundation
import os.log
import Security

/// Owns the on-device MITM CA on the app side. A root system extension can't
/// write the user's app-group container (EPERM) and shouldn't hold the CA key in
/// a world-readable file, so the *app* mints the CA: the private key lives in the
/// keychain (this-device-only, scoped to our access group — unreadable by other
/// users/processes), and only the public cert is written to the shared container
/// for `MitmTrust` to install. Both are handed to the extension in memory via the
/// provider configuration (see ProxyManager), never via a shared file.
enum MitmCA {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "mitm-ca")

    /// Keychain coordinates for the CA private key (PKCS#8 PEM).
    private static let keyService = "\(AppIdentifiers.app).mitm-ca-key"
    private static let keyAccount = "mitm-ca-ecdsa-p256"

    /// PEM of the CA cert + key, both held in memory for the provider config.
    struct PEM {
        let cert: String
        let key: String
    }

    /// Load (or first-time create) the MITM CA. Returns nil only if generation or
    /// persistence fails. Idempotent and cheap — safe to call before each trust
    /// op and each (re)configure.
    static func ensure(stateDir: String) -> PEM? {
        // Drop any copy left in the legacy file keychain by older builds (see
        // purgeLegacyKey). The live key lives in the data-protection keychain.
        purgeLegacyKey()

        let key: String
        if let existing = loadKey() {
            key = existing
        } else {
            guard let fresh = generateKey() else {
                log.error("failed to generate MITM CA key")
                return nil
            }
            guard storeKey(fresh) else {
                log.error("failed to store MITM CA key in keychain")
                return nil
            }
            log.notice("minted a new MITM CA (key stored in keychain)")
            key = fresh
        }

        guard let cert = ensureCertFile(key: key, stateDir: stateDir) else {
            return nil
        }
        return PEM(cert: cert, key: key)
    }

    // MARK: - cert file (public, in the shared container)

    /// Ensure the public cert exists at <stateDir>/mitm-ca.crt (the path
    /// MitmTrust reads) and return its PEM, deriving it from the key if missing.
    private static func ensureCertFile(key: String, stateDir: String) -> String? {
        let path = MitmTrust.caCertPath(stateDir: stateDir)
        if let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
           let pem = String(data: data, encoding: .utf8),
           pem.contains("BEGIN CERTIFICATE") {
            return pem
        }
        guard let cert = certFromKey(key) else {
            log.error("failed to derive MITM CA cert from key")
            return nil
        }
        // Create the state dir if it is not there yet, so the MITM CA can be
        // prepared (and trust installed) rather than failing with "couldn't
        // prepare the certificate".
        try? FileManager.default.createDirectory(
            atPath: stateDir, withIntermediateDirectories: true)
        do {
            try cert.data(using: .utf8)?.write(to: URL(fileURLWithPath: path), options: .atomic)
        } catch {
            log.error("failed to write MITM CA cert: \(String(describing: error), privacy: .public)")
            return nil
        }
        return cert
    }

    // MARK: - Go bridge

    private static func generateKey() -> String? {
        guard let c = endpoint_mitm_ca_generate() else { return nil }
        defer { endpoint_free(c) }
        return String(cString: c)
    }

    private static func certFromKey(_ key: String) -> String? {
        key.withCString { k in
            guard let c = endpoint_mitm_ca_cert(UnsafeMutablePointer(mutating: k)) else { return nil }
            defer { endpoint_free(c) }
            return String(cString: c)
        }
    }

    // MARK: - keychain

    private static func loadKey() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecAttrAccessGroup as String: AppIdentifiers.keychainGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data, let pem = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        return pem
    }

    private static func storeKey(_ pem: String) -> Bool {
        guard let data = pem.data(using: .utf8) else { return false }
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecAttrAccessGroup as String: AppIdentifiers.keychainGroup,
            // Data-protection keychain: access is gated by the keychain-access-groups
            // entitlement, not a per-item ACL. Any build signed by our team reads it
            // silently and it survives re-signing — unlike the legacy file keychain,
            // whose ACL breaks across signing-identity changes and pops a login
            // password dialog.
            kSecUseDataProtectionKeychain as String: true,
            // AfterFirstUnlock so the menu-bar app can read the key after a reboot
            // without the user re-unlocking; ThisDeviceOnly keeps it off iCloud and
            // out of backups.
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: keyService,
                kSecAttrAccount as String: keyAccount,
                kSecAttrAccessGroup as String: AppIdentifiers.keychainGroup,
                kSecUseDataProtectionKeychain as String: true,
            ]
            return SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecSuccess
        }
        return status == errSecSuccess
    }

    /// Delete any CA key left in the legacy file-based keychain by builds that
    /// stored it there (no `kSecUseDataProtectionKeychain`). Those items carry a
    /// per-app ACL tied to the signing identity, so a rebuilt/re-signed app no
    /// longer matches and macOS prompts for the login password. The key now lives
    /// in the data-protection keychain; this clears the orphan so it stops
    /// prompting. Best-effort — deleting doesn't read the secret, so no prompt.
    private static func purgeLegacyKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecUseDataProtectionKeychain as String: false,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess, status != errSecItemNotFound {
            log.error("couldn't purge legacy file-keychain CA key (\(status))")
        }
    }
}
