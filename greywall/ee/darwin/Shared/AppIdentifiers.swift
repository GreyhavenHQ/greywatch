import Foundation

/// Single source of truth for the app's Apple identifiers on the Swift side.
/// Every id derives from `team` + `bundlePrefix`; change those two (and the
/// matching `GREYWATCH_*` build settings in project.yml, which feed the bundle
/// ids and entitlements) to re-point the whole app. Shared by both the app and
/// the network-extension targets (see `sources` in project.yml).
enum AppIdentifiers {
    /// Apple Developer Team ID.
    static let team = "J3637Z43TR"
    /// Reverse-DNS bundle prefix; every other id derives from this.
    static let bundlePrefix = "co.greywatch"

    /// App bundle id — also its os_log subsystem.
    static let app = "\(bundlePrefix).app"
    /// Network-extension bundle id — also its os_log subsystem.
    static let networkExtension = "\(app).ne"
    /// Endpoint Security system-extension bundle id — also its os_log subsystem.
    /// A separate extension from the NE proxy (ES clients can't share the NE
    /// provider process).
    static let endpointSecurityExtension = "\(app).esf"
    /// Mach service the ES extension's XPC listener registers and the app
    /// connects to, to drain seq-less fs frames. A system extension may only
    /// register a Mach service under a TEAM-ID-prefixed name. When
    /// NSEndpointSecurityMachServiceName is set in the extension's Info.plist, its
    /// value is the literal registered service name (macOS does NOT transform it),
    /// so the Info.plist must carry this exact string. The `<team>.<bundleID>.xpc`
    /// shape is the deprecated default that applies only when the key is absent.
    static let esfMachService = "\(team).\(endpointSecurityExtension).xpc"
    /// App-group container shared by the app and the extension.
    static let appGroup = "group.\(bundlePrefix)"
    /// Team-prefixed keychain access group (backs the Secure Enclave key).
    static let keychainGroup = "\(team).\(bundlePrefix)"

    /// Privileged helper (root LaunchDaemon) bundle id — also its os_log
    /// subsystem. The helper does the one privileged step the user app can't: add
    /// the MITM CA cert to the System keychain. (Re-point via `GREYWATCH_HELPER_*`
    /// in project.yml alongside the other ids.)
    static let helper = "\(bundlePrefix).helper"
    /// Mach service the helper's XPC listener registers (declared in the
    /// LaunchDaemon plist's `MachServices`) and the app connects to. Same string
    /// as the helper bundle id.
    static let helperMachService = helper

    /// Subject Common Name of the MITM CA (set by the Go core's `caCommonName`,
    /// ca_darwin.go). The single Swift-side source of truth for it: the app passes
    /// it to the helper and the helper validates against it, so the privileged
    /// remove-by-CN can only ever target our own CA — never an arbitrary cert.
    static let mitmCACommonName = "Greywatch MITM CA"

    /// Where the helper exports the MITM CA public cert (PEM) for tools that don't
    /// consult the System keychain. Node.js uses its own bundled CA store, so a
    /// node-hosted CLI (gemini, claude-code, …) rejects the forged leaf and can't
    /// be intercepted unless pointed at this file via `NODE_EXTRA_CA_CERTS`. A
    /// world-readable system path (root-owned) so any user's shell can reach it.
    static let nodeCAExportPath = "/Library/Application Support/\(bundlePrefix)/mitm-ca.pem"

    /// System-wide zsh env file the helper writes to export `NODE_EXTRA_CA_CERTS`.
    /// `/etc/zshenv` is sourced by *every* zsh (login, interactive, and scripts),
    /// so it reaches any `gemini`-style CLI run from a terminal. zsh is the macOS
    /// default shell.
    static let zshenvPath = "/etc/zshenv"

    /// Delimiters bounding the helper-managed block inside `zshenvPath`, so it can
    /// be rewritten/removed idempotently without disturbing the user's own lines.
    static let nodeCAManagedBegin = "# >>> greywatch node CA (managed) >>>"
    static let nodeCAManagedEnd = "# <<< greywatch node CA (managed) <<<"
}
