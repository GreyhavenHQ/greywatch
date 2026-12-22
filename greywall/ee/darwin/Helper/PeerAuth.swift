import Foundation
import os.log
import Security

/// Authenticates XPC peers connecting to the helper, in two independent layers:
///
/// - **SR1** — `setCodeSigningRequirement`: Apple-supported, validates the peer
///   against `requirement` using its audit token, per message, and invalidates a
///   non-matching connection. Non-throwing / asynchronous.
/// - **SR2** — `verify(_:)`: an independent, *synchronous* check that resolves the
///   peer's `SecCode` from its audit token and (a) validates it against the same
///   requirement and (b) rejects debug/injection entitlements and requires the
///   hardened runtime. Runs in `shouldAcceptNewConnection`, so a bad peer never
///   gets an exported object wired up — and dropping SR1 can't silently open the
///   door. Models the reference `Auth`/`AuthHacks` mechanics.
enum PeerAuth {
    /// What a caller must satisfy: an Apple-rooted chain, our Team OU, and the
    /// exact app bundle id. Validated end-to-end in spike S0.3.
    static let requirement =
        "anchor apple generic "
        + "and certificate leaf[subject.OU] = \"\(AppIdentifiers.team)\" "
        + "and identifier \"\(AppIdentifiers.app)\""

    /// Entitlements a legitimate caller must NOT carry — each would let a debugger
    /// or injected code ride inside an otherwise-valid signature. (Enforced in
    /// Release only; Debug builds carry `get-task-allow` by design.)
    private static let forbiddenEntitlements = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
    ]

    /// Hardened-runtime code-signing flag (`CS_RUNTIME`). The app ships with it on.
    private static let csRuntime: UInt32 = 0x10000

    /// Apply SR1, then run the synchronous SR2 check. Returns false to reject the
    /// connection outright.
    static func gate(_ connection: NSXPCConnection, log: Logger) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        return verify(connection, log: log)
    }

    static func verify(_ connection: NSXPCConnection, log: Logger) -> Bool {
        // The kernel's tamper-proof identity of the peer (see Bridging.h).
        var token = connection.auditToken
        let tokenData = Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)

        // Resolve the live SecCode for that process.
        var code: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(
            nil, [kSecGuestAttributeAudit as String: tokenData] as CFDictionary, [], &code)
        guard copyStatus == errSecSuccess, let code else {
            log.error("PeerAuth: SecCodeCopyGuestWithAttributes failed (\(copyStatus))")
            return false
        }

        // (3.3) Validate the running code against our requirement.
        var requirementRef: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &requirementRef) == errSecSuccess,
              let requirementRef
        else {
            log.error("PeerAuth: could not compile the code requirement")
            return false
        }
        let validity = SecCodeCheckValidity(code, [], requirementRef)
        guard validity == errSecSuccess else {
            log.error("PeerAuth: peer failed the code requirement (\(validity))")
            return false
        }

        // (3.4) Inspect signing info for forbidden entitlements + hardened runtime.
        guard checkEntitlementsAndFlags(code, log: log) else { return false }

        return true
    }

    /// Reject debug/injection entitlements and require the hardened runtime —
    /// Release only. Debug builds are Apple Development-signed and carry
    /// `get-task-allow` (Xcode base-entitlement injection), so enforcing this
    /// locally would reject `just run`.
    private static func checkEntitlementsAndFlags(_ code: SecCode, log: Logger) -> Bool {
        #if DEBUG
        log.notice("PeerAuth: DEBUG build — skipping entitlement/hardened-runtime enforcement")
        return true
        #else
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            log.error("PeerAuth: SecCodeCopyStaticCode failed")
            return false
        }
        var infoRef: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSDynamicInformation | kSecCSRequirementInformation)
        guard SecCodeCopySigningInformation(staticCode, flags, &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any]
        else {
            log.error("PeerAuth: SecCodeCopySigningInformation failed")
            return false
        }

        // Hardened runtime must be on.
        guard let csFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value,
              (csFlags & csRuntime) == csRuntime
        else {
            log.error("PeerAuth: peer is not hardened-runtime")
            return false
        }

        // None of the forbidden entitlements may be present-and-true.
        if let ents = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
            for key in forbiddenEntitlements {
                if let value = ents[key], (value as? NSNumber)?.boolValue == true {
                    log.error("PeerAuth: peer carries forbidden entitlement \(key, privacy: .public)")
                    return false
                }
            }
        }
        return true
        #endif
    }
}
