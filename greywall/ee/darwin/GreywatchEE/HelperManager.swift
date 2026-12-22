import Foundation
import os.log
import ServiceManagement

/// Ensures the privileged helper's LaunchDaemon is registered before the app tries
/// to talk to it.
///
/// Two registration paths exist (see `MitmTrust` / the installer postinstall):
///
///   * **`.pkg` install (primary):** the postinstall copies the helper to
///     `/Library/PrivilegedHelperTools/` and bootstraps a system LaunchDaemon — no
///     user-facing approval. That daemon is authoritative; `ensure()` detects it
///     and does nothing.
///   * **Drag / `cp` install (fallback):** there is no `/Library` daemon and the
///     app can't write there (it runs unprivileged). `ensure()` registers the
///     bundled daemon via `SMAppService`, which runs the helper in place from the
///     app bundle after a one-time approval in System Settings > Login Items.
enum HelperManager {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "helper-manager")

    /// Filename of the SMAppService daemon plist in `Contents/Library/LaunchDaemons/`
    /// (the `BundleProgram` variant — distinct from the absolute-`Program` plist the
    /// postinstall copies to `/Library`).
    private static let plistName = "\(AppIdentifiers.helper).app.plist"

    /// Path of the system LaunchDaemon the `.pkg` postinstall installs. Its presence
    /// means the primary path is in use and SMAppService must stay out of the way
    /// (registering the same Label twice would collide).
    private static let systemDaemonPlist =
        "/Library/LaunchDaemons/\(AppIdentifiers.helper).plist"

    enum Status {
        /// The helper answered a liveness ping; connecting will succeed.
        case ready
        /// The user must enable the helper in System Settings > Login Items first.
        /// System Settings has been opened for them.
        case needsApproval
        /// The helper is registered (plist on disk / SMAppService) but didn't
        /// answer — e.g. a swallowed `launchctl bootstrap` failure or a partial
        /// upgrade. The message is user-facing (reinstall guidance).
        case unavailable(String)
    }

    /// Make sure a helper daemon is registered **and actually responding**. Cheap
    /// no-op-ish when the `.pkg` installed the system daemon (one launch-on-demand
    /// ping). Otherwise registers the bundled daemon via SMAppService and reports
    /// ready / awaiting approval / unavailable.
    @discardableResult
    static func ensure() async -> Status {
        // The `.pkg` postinstall swallows `launchctl bootstrap` failures, so the
        // plist can be on disk while the service never loaded. Confirm liveness
        // rather than trusting file presence.
        if FileManager.default.fileExists(atPath: systemDaemonPlist) {
            return await liveness(
                ifDead: .unavailable("The privileged helper is installed but not responding — reinstall GreywatchEE."))
        }

        let service = SMAppService.daemon(plistName: plistName)

        switch service.status {
        case .enabled:
            return await liveness(
                ifDead: .unavailable("The privileged helper is registered but not responding — reinstall GreywatchEE."))
        case .requiresApproval:
            log.notice("helper daemon requires approval in System Settings")
            SMAppService.openSystemSettingsLoginItems()
            return .needsApproval
        default:
            // .notRegistered / .notFound (or anything new): try to register, then
            // re-read. Daemon registration typically lands in .requiresApproval
            // until the user enables it.
            do {
                try service.register()
            } catch {
                log.error("SMAppService register failed: \(String(describing: error), privacy: .public)")
            }
            if service.status == .enabled {
                return await liveness(
                    ifDead: .unavailable("The privileged helper is registered but not responding — reinstall GreywatchEE."))
            }
            log.notice("helper daemon registered; awaiting approval in System Settings")
            SMAppService.openSystemSettingsLoginItems()
            return .needsApproval
        }
    }

    /// Ping the helper (`helperVersion`, launch-on-demand + timeout-bounded). A
    /// successful reply means the daemon is live → `.ready`; any failure returns
    /// `ifDead`.
    private static func liveness(ifDead: Status) async -> Status {
        do {
            let version = try await HelperClient().helperVersion()
            log.notice("helper liveness OK (version \(version, privacy: .public))")
            return .ready
        } catch {
            log.error("helper liveness check failed: \(String(describing: error), privacy: .public)")
            return ifDead
        }
    }

    /// Open System Settings to the Login Items pane (where the user enables the
    /// helper). Wired to the UI's "Open Login Items…" button.
    static func openLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }
}
