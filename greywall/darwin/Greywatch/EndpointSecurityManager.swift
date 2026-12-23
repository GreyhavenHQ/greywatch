import AppKit
import Foundation
import os.log

/// Owns the Endpoint Security system extension's lifetime, the peer of
/// ProxyManager for the NE proxy: activate the ES sysext on launch, and — once
/// active — connect to its XPC service to drain seq-less fs frames and hand them
/// to the endpoint c-archive for durable seq-stamping and storing.
/// The ES extension is independent of the proxy tunnel: fs monitoring works
/// whether or not the proxy is running. Observable so the dashboard can surface
/// approval + status, exactly like ProxyManager.
@MainActor
final class EndpointSecurityManager: ObservableObject {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "esf")

    /// The live manager, so a rules change can be forwarded to the ES
    /// extension over XPC.
    static weak var shared: EndpointSecurityManager?

    enum State: Equatable {
        case starting
        case needsApproval        // the ES system extension is blocked pending approval
        case needsFullDiskAccess  // approved + running, but es_new_client is denied FDA
        case active
        case failed(String)
    }

    @Published private(set) var state: State = .starting

    /// True when the extension is blocked awaiting the user's approval in
    /// System Settings → Login Items & Extensions.
    var needsApproval: Bool { state == .needsApproval }

    /// True when the extension is installed + running but the ES client can't
    /// start because it lacks Full Disk Access (the common first-run state).
    var needsFullDiskAccess: Bool { state == .needsFullDiskAccess }

    /// True when filesystem monitoring needs a user action (approval, Full Disk
    /// Access, or a failure to retry) — drives the menu-bar attention badge so a
    /// user completing onboarding on the drag-install path is nudged to open the
    /// dashboard and finish the ES setup, just like the network extension.
    var needsAttention: Bool {
        switch state {
        case .needsApproval, .needsFullDiskAccess, .failed: return true
        case .starting, .active: return false
        }
    }

    var failureMessage: String? {
        if case .failed(let message) = state { return message }
        return nil
    }

    var statusText: String {
        switch state {
        case .starting: return "Starting…"
        case .needsApproval: return "Filesystem extension needs your approval"
        case .needsFullDiskAccess: return "Filesystem monitoring needs Full Disk Access"
        case .active: return "Monitoring filesystem access"
        case .failed(let message): return message
        }
    }

    /// GWFS_* status codes reported by the extension over XPC. Keep in sync with
    /// esfcore/es_bridge_darwin.h.
    private enum FsStatus: Int { case ok = 0, needsFDA = 1, notEntitled = 2, error = 3 }

    /// Map an ES-client status poll onto the manager state. Only overrides while
    /// the extension is up (not needsApproval), so a status race can't mask the
    /// approval prompt.
    private func applyStatus(_ code: Int) {
        guard state != .needsApproval else { return }
        switch FsStatus(rawValue: code) {
        case .ok: state = .active
        case .needsFDA: state = .needsFullDiskAccess
        case .notEntitled: state = .failed("Filesystem extension is missing its entitlement.")
        default: break // transient/error: leave the current state (usually .starting)
        }
    }

    private let extensionIdentifier = AppIdentifiers.endpointSecurityExtension
    private var sysextRequest: SystemExtensionRequest?
    private var bridge: EndpointSecurityBridge?


    /// Activate the ES system extension (prompting for approval if needed) and,
    /// on success, start draining + streaming fs events. Called on launch.
    func start() {
        Self.shared = self
        state = .starting
        Self.log.log("activating endpoint-security extension")
        let request = SystemExtensionRequest(
            identifier: extensionIdentifier,
            needsApproval: { [weak self] in
                Self.log.log("es extension blocked; awaiting user approval")
                self?.state = .needsApproval
            }
        ) { [weak self] result in
            Task { @MainActor in
                switch result {
                case .success:
                    Self.log.log("es extension activated; starting fs event stream")
                    // Activation only means the sysext is approved; the ES client
                    // inside may still be blocked on Full Disk Access. Stay
                    // "starting" until the first status poll resolves it.
                    self?.state = .starting
                    self?.startStreaming()
                case .failure(let error):
                    Self.log.error("es extension activation failed: \(error.localizedDescription, privacy: .public)")
                    self?.state = .failed("Filesystem extension activation failed: \(error.localizedDescription)")
                }
            }
        }
        sysextRequest = request
        request.activate()
    }

    /// Open System Settings → Login Items & Extensions, at the Endpoint Security
    /// extensions sheet where a blocked extension is approved.
    func openExtensionSettings() {
        openEndpointSecurityExtensionSettings()
    }


    /// Push a changed local layer to the ES extension.
    func setLocalLayer(_ blob: Data) {
        bridge?.setLocalLayer(blob)
    }

    /// Open System Settings → Privacy & Security → Full Disk Access, where the
    /// user enables the ES extension so it can create its client.
    func openFullDiskAccessSettings() {
        guard let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") else { return }
        NSWorkspace.shared.open(url)
    }

    /// Bring up the XPC drain, reflecting the ES-client
    /// status (FDA / entitlement / ok) as it's polled. Idempotent.
    private func startStreaming() {
        guard bridge == nil else { return }
        let b = EndpointSecurityBridge()
        b.onStatus = { [weak self] code in self?.applyStatus(code) }
        bridge = b
        b.start()
    }

    /// Tear down the drain (the sysext keeps running; only the app-side drain
    /// stops). Called on app termination.
    func stop() {
        bridge?.stop()
        bridge = nil
    }
}
