import Foundation
import os.log
import Security

/// The exported object: the privileged operations reachable over XPC. The helper
/// runs as root; its only job is writing the **System keychain**. It never sets
/// trust (that stays in the app behind a Touch ID prompt) and never touches the
/// CA private key (the app keeps it).
final class CAInstaller: NSObject, GreywatchHelperProtocol {
    private let log = Logger(subsystem: AppIdentifiers.helper, category: "ca-installer")

    /// The file-based System keychain. Certificates live in the legacy keychain
    /// (not the data-protection keychain), so we target it explicitly via the
    /// deprecated-but-present `SecKeychainOpen` + `kSecUseKeychain` — the same
    /// mechanism `security add-certificates -k …System.keychain` uses under the
    /// hood (validated silent-as-root in spike S0.1).
    private static let systemKeychainPath = "/Library/Keychains/System.keychain"

    func installCACertificate(_ der: Data, withReply reply: @escaping (Error?) -> Void) {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            log.error("installCACertificate: data is not a valid DER certificate")
            reply(Self.error("invalid certificate data"))
            return
        }

        var keychain: SecKeychain?
        let openStatus = SecKeychainOpen(Self.systemKeychainPath, &keychain)
        guard openStatus == errSecSuccess, let keychain else {
            log.error("installCACertificate: SecKeychainOpen failed (\(openStatus))")
            reply(Self.osError(openStatus, context: "open System keychain"))
            return
        }

        let attrs: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: cert,
            kSecUseKeychain as String: keychain,
        ]
        let addStatus = SecItemAdd(attrs as CFDictionary, nil)
        switch addStatus {
        case errSecSuccess:
            log.notice("installCACertificate: added CA cert to the System keychain")
            reply(nil)
        case errSecDuplicateItem:
            // Idempotent: re-running an install when the cert is already present
            // is a success, not an error.
            log.notice("installCACertificate: CA cert already present (no-op)")
            reply(nil)
        default:
            log.error("installCACertificate: SecItemAdd failed (\(addStatus))")
            reply(Self.osError(addStatus, context: "add certificate to System keychain"))
        }
    }

    func removeCACertificates(commonName: String, withReply reply: @escaping (Error?) -> Void) {
        // Pin the CN to our own CA. The remove runs as root and deletes by subject
        // CN, so accepting an arbitrary caller-supplied name would be a privileged
        // primitive to wipe other admin-added System-keychain certs. The app only
        // ever passes our CA's CN; reject anything else so neither a defeated peer
        // nor a caller-side bug can target another cert.
        guard commonName == AppIdentifiers.mitmCACommonName else {
            log.error("removeCACertificates: refused non-Greywatch CN \(commonName, privacy: .public)")
            reply(Self.error("refusing to remove certificates for an unrecognized common name"))
            return
        }

        var keychain: SecKeychain?
        let openStatus = SecKeychainOpen(Self.systemKeychainPath, &keychain)
        guard openStatus == errSecSuccess, let keychain else {
            log.error("removeCACertificates: SecKeychainOpen failed (\(openStatus))")
            reply(Self.osError(openStatus, context: "open System keychain"))
            return
        }

        // Match only by subject common name, scoped to the System keychain — never
        // an arbitrary caller-supplied query (SR4). Deletes every match so
        // duplicate `Greywatch MITM CA`s from earlier installs are all cleared.
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecMatchSubjectWholeString as String: commonName,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecMatchSearchList as String: [keychain],
        ]
        let status = SecItemDelete(query as CFDictionary)
        switch status {
        case errSecSuccess:
            log.notice("removeCACertificates: removed cert(s) with CN \(commonName, privacy: .public)")
            reply(nil)
        case errSecItemNotFound:
            // Nothing to remove is a success, not an error.
            log.notice("removeCACertificates: none found with CN \(commonName, privacy: .public)")
            reply(nil)
        default:
            log.error("removeCACertificates: SecItemDelete failed (\(status))")
            reply(Self.osError(status, context: "delete certificate from System keychain"))
        }
    }

    func helperVersion(withReply reply: @escaping (String) -> Void) {
        let version = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String) ?? "unknown"
        reply(version)
    }

    // MARK: - Node CA trust (NODE_EXTRA_CA_CERTS)

    func installNodeCATrust(_ pem: Data, withReply reply: @escaping (Error?) -> Void) {
        // Validate it's actually our CA cert, not arbitrary bytes we'd export as a
        // trusted CA. Parse the PEM to DER and confirm the subject CN is ours — the
        // same pin the keychain remove uses, so this privileged file write can't be
        // coerced into trusting a foreign cert.
        guard let der = Self.derFromPEM(pem), let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            log.error("installNodeCATrust: not a valid PEM certificate")
            reply(Self.error("invalid certificate PEM"))
            return
        }
        var cn: CFString?
        guard SecCertificateCopyCommonName(cert, &cn) == errSecSuccess,
              (cn as String?) == AppIdentifiers.mitmCACommonName
        else {
            log.error("installNodeCATrust: refused cert with non-Greywatch CN")
            reply(Self.error("refusing to export a certificate that is not the Greywatch MITM CA"))
            return
        }

        do {
            // Write the PEM to a fixed, world-readable system path (root-owned).
            let pemURL = URL(fileURLWithPath: AppIdentifiers.nodeCAExportPath)
            try FileManager.default.createDirectory(
                at: pemURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o755])
            try pem.write(to: pemURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: pemURL.path)

            // Install the managed /etc/zshenv block (idempotent: strip any prior one
            // first, then append a fresh one), preserving the user's other lines.
            let block = """
            \(AppIdentifiers.nodeCAManagedBegin)
            export NODE_EXTRA_CA_CERTS="\(AppIdentifiers.nodeCAExportPath)"
            \(AppIdentifiers.nodeCAManagedEnd)
            """
            var body = Self.stripManagedBlock(Self.readZshenv())
            if !body.isEmpty, !body.hasSuffix("\n") { body += "\n" }
            body += block + "\n"
            try Self.writeZshenv(body)

            log.notice("installNodeCATrust: exported CA + wrote \(AppIdentifiers.zshenvPath, privacy: .public) block")
            reply(nil)
        } catch {
            log.error("installNodeCATrust: \(String(describing: error), privacy: .public)")
            reply(error as NSError)
        }
    }

    func removeNodeCATrust(withReply reply: @escaping (Error?) -> Void) {
        do {
            // Strip only our managed block; leave the rest of /etc/zshenv intact, and
            // delete the file if that leaves it empty (so we don't leave an orphan).
            let body = Self.stripManagedBlock(Self.readZshenv())
            if body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                try? FileManager.default.removeItem(atPath: AppIdentifiers.zshenvPath)
            } else {
                try Self.writeZshenv(body)
            }
            try? FileManager.default.removeItem(atPath: AppIdentifiers.nodeCAExportPath)
            log.notice("removeNodeCATrust: cleared zshenv block + exported PEM")
            reply(nil)
        } catch {
            log.error("removeNodeCATrust: \(String(describing: error), privacy: .public)")
            reply(error as NSError)
        }
    }

    private static func readZshenv() -> String {
        (try? String(contentsOfFile: zshenvPath, encoding: .utf8)) ?? ""
    }

    private static func writeZshenv(_ body: String) throws {
        try body.write(toFile: zshenvPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: zshenvPath)
    }

    /// Remove the lines from `nodeCAManagedBegin` through `nodeCAManagedEnd`
    /// (inclusive). Tolerates the end marker being absent (truncated file) by
    /// dropping to end-of-file from the begin marker.
    private static func stripManagedBlock(_ text: String) -> String {
        let begin = AppIdentifiers.nodeCAManagedBegin
        let end = AppIdentifiers.nodeCAManagedEnd
        guard text.contains(begin) else { return text }
        var out: [Substring] = []
        var skipping = false
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if line == Substring(begin) { skipping = true; continue }
            if skipping {
                if line == Substring(end) { skipping = false }
                continue
            }
            out.append(line)
        }
        // Drop any trailing blank lines left behind, then normalize a single newline.
        while let last = out.last, String(last).trimmingCharacters(in: .whitespaces).isEmpty { out.removeLast() }
        let joined = out.joined(separator: "\n")
        return joined.isEmpty ? "" : joined + "\n"
    }

    private static let zshenvPath = AppIdentifiers.zshenvPath

    /// Decode the first PEM certificate block to DER.
    private static func derFromPEM(_ pem: Data) -> Data? {
        guard let text = String(data: pem, encoding: .utf8) else { return nil }
        let begin = "-----BEGIN CERTIFICATE-----"
        let end = "-----END CERTIFICATE-----"
        guard let b = text.range(of: begin), let e = text.range(of: end) else { return nil }
        let base64 = text[b.upperBound..<e.lowerBound]
            .components(separatedBy: .newlines).joined()
        return Data(base64Encoded: base64)
    }

    // MARK: - errors

    private static func error(_ message: String) -> NSError {
        NSError(domain: "\(AppIdentifiers.helper).error", code: -1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func osError(_ status: OSStatus, context: String) -> NSError {
        let detail = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        return NSError(domain: NSOSStatusErrorDomain, code: Int(status),
                       userInfo: [NSLocalizedDescriptionKey: "\(context): \(detail)"])
    }
}
