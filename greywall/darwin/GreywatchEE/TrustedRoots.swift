import Foundation
import Security

/// The roots this Mac trusts for TLS,
/// for the CA bundle of runtimes that ignore the keychain (RuntimeCAEnv).
/// Foundation and Security only, so the tests compile it without the app.
enum TrustedRoots {
    /// The system's roots plus the certificates the user or an administrator
    /// trusts (a company CA), as PEM. A distrust set in the keychain does not
    /// take a system root out: all the system's roots are there, as before
    /// the keychain was read.
    /// Never a certificate with the common name `cn` (the MITM CA: the
    /// caller adds it while it is trusted). Empty when the system's roots
    /// cannot be read.
    static func pem(without cn: String) -> String {
        var extra: [Data] = []
        for domain in [SecTrustSettingsDomain.user, .admin] {
            var list: CFArray?
            guard SecTrustSettingsCopyCertificates(domain, &list) == errSecSuccess,
                  let certs = list as? [SecCertificate] else { continue }
            for c in certs {
                var raw: CFArray?
                guard SecTrustSettingsCopyTrustSettings(c, domain, &raw) == errSecSuccess,
                      let settings = raw as? [[String: Any]] else { continue }
                guard trustsForTLS(settings) else { continue }
                var name: CFString?
                SecCertificateCopyCommonName(c, &name)
                if (name as String?) != cn { extra.append(SecCertificateCopyData(c) as Data) }
            }
        }
        var anchors: CFArray?
        guard SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess,
              let certs = anchors as? [SecCertificate], !certs.isEmpty else { return "" }
        var seen = Set<Data>()
        var out = ""
        for der in certs.map({ SecCertificateCopyData($0) as Data }) + extra
        where seen.insert(der).inserted {
            let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            out += "-----BEGIN CERTIFICATE-----\n\(b64)\n-----END CERTIFICATE-----\n"
        }
        return out
    }

    /// Whether a certificate's trust settings make it a root for TLS to any
    /// host. An empty list is "always trusted". A setting for another
    /// policy, or one with a constraint (one host, one application, key
    /// usage, an allowed error), does not; and a certificate with a deny
    /// for TLS is never added.
    static func trustsForTLS(_ settings: [[String: Any]]) -> Bool {
        if settings.isEmpty { return true }
        var trust = false
        for s in settings {
            if let p = s[kSecTrustSettingsPolicy as String] {
                let ref = p as CFTypeRef
                guard CFGetTypeID(ref) == SecPolicyGetTypeID() else { continue }
                let policy = ref as! SecPolicy // swiftlint:disable:this force_cast
                let props = SecPolicyCopyProperties(policy) as? [String: Any]
                if props?[kSecPolicyOid as String] as? String != (kSecPolicyAppleSSL as String) { continue }
            }
            let result = (s[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value
                ?? SecTrustSettingsResult.trustRoot.rawValue
            if result == SecTrustSettingsResult.deny.rawValue { return false }
            let constrained = [
                kSecTrustSettingsPolicyString, kSecTrustSettingsApplication,
                kSecTrustSettingsKeyUsage, kSecTrustSettingsAllowedError,
            ].contains { s[$0 as String] != nil }
            if constrained { continue }
            if result == SecTrustSettingsResult.trustRoot.rawValue
                || result == SecTrustSettingsResult.trustAsRoot.rawValue {
                trust = true
            }
        }
        return trust
    }
}
