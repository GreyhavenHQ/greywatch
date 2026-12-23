import AppKit
import Combine
import Foundation
import Network
import NetworkExtension
import os.log

/// Drives the control plane: on app launch it activates the system extension and
/// starts the transparent proxy, and it stops the proxy when the app quits. The
/// proxy is meant to be active for the whole lifetime of the app; a failure is
/// surfaced so the user can restart it.
@MainActor
final class ProxyManager: ObservableObject {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "manager")

    enum State: Equatable {
        case starting
        case needsApproval // the system extension is blocked pending user approval
        case active
        case failed(String)
    }

    @Published private(set) var state: State = .starting

    var isActive: Bool { state == .active }

    /// True when the extension is blocked awaiting the user's approval in
    /// System Settings.
    var needsApproval: Bool { state == .needsApproval }

    var failureMessage: String? {
        if case .failed(let message) = state { return message }
        return nil
    }

    var statusText: String {
        switch state {
        case .starting: return "Starting…"
        case .needsApproval: return "Network extension needs your approval"
        case .active: return "Protecting traffic"
        case .failed(let message): return message
        }
    }

    var iconName: String {
        switch state {
        case .starting: return "shield"
        case .needsApproval: return "exclamationmark.shield"
        case .active: return "shield.lefthalf.filled"
        case .failed: return "exclamationmark.shield"
        }
    }

    /// Open System Settings straight to the Network Extensions toggle sheet, where a
    /// blocked extension (ours included) is approved. The system-extension UI is a
    /// sheet hosted inside Login Items & Extensions and isn't reachable by a pane id;
    /// only the ExtensionsPreferences host + extension-point identifier navigates to
    /// it. x-apple.systempreferences: won't re-navigate when System Settings is
    /// already open, so quit it first.
    func openExtensionSettings() {
        openNetworkExtensionSettings()
    }

    /// Open System Settings > Login Items so the user can enable the privileged
    /// helper (the SMAppService drag-install path).
    func openLoginItems() {
        HelperManager.openLoginItems()
    }

    private let extensionIdentifier = AppIdentifiers.networkExtension
    private var sysextRequest: SystemExtensionRequest?
    private var statusObserver: NSObjectProtocol?
    private var proxy: NETransparentProxyManager?
    /// A start that fails because nesessionmanager has no registration for
    /// the extension (`ExtensionStartError.isNotRegistered`) is retried on
    /// this backoff (seconds, ~30 s in all). Right after sysextd replaces the
    /// extension the registration can lag behind, mostly for less than a
    /// second. When it does not come in that time,
    /// `ExtensionStartError.notRegisteredMessage` says what can help: open the
    /// app again, else a reboot or a newer build (seen after a same-version
    /// reinstall). Any other start error fails at once.
    private static let startRetryDelays: [UInt64] = [1, 2, 4, 8, 15]
    /// How long (seconds) a due retry waits for an attempt that is still
    /// connecting. A connect takes up to about 4 s; nesessionmanager has no
    /// time limit of its own for it.
    private static let connectGrace = 10
    /// Retries run since the last `start()` (the user's Start / Restart).
    /// Not reset on connect, so a flapping tunnel can't retry forever.
    private var startRetries = 0
    private var startRetryTask: Task<Void, Never>?
    /// Whether the tunnel reached connected since the last `start()`. Only a
    /// start that never connected is retried; any drop after connecting
    /// (`.reasserting` included) fails as before.
    private var connectedSinceStart = false
    /// Set while a failed start's error is being fetched, so the several
    /// terminal statuses one failure reports (.invalid, then .disconnected)
    /// are handled once.
    private var classifyingFailure = false
    /// Bumped by every `start()`, so a failure check still running from an
    /// earlier start can't act on this one.
    private var startGeneration = 0
    /// Set by `stop()`: a disconnect we asked for is never retried.
    private var stopping = false

    // MARK: - recovery (see Shared/ProxyHealth.swift)

    /// Decides when to probe the extension and when to restart the proxy.
    private var watch = ProxyWatch()
    private var probeRunning = false
    /// False from a poll until its status reply: a reply that does not come
    /// is no proof that the extension works.
    private var pollAnswered = true
    /// Limits the automatic restarts. Not reset by `start()`.
    private var restartBudget = ProxyRestartBudget()
    /// Set while the proxy stops for an automatic restart: the disconnect
    /// that follows starts it again.
    private var restartPending = false
    /// How long (seconds) an automatic restart waits for the proxy to stop.
    /// After that it starts the proxy without the disconnect.
    private static let restartStopLimit: UInt64 = 10
    /// A start found the proxy in "disconnecting": the start call comes
    /// when that stop ends (apply). macOS ignores a start in that status,
    /// and the "disconnected" of the old stop then looked like a start
    /// that failed (device test: the proxy stayed off, with no retry).
    private var startAfterStop = false
    /// The longest wait (seconds) of a start for a stop to end. A stop took
    /// 16 s on a test device whose kernel was short of network buffers.
    private static let stopWaitLimit: UInt64 = 60
    /// The proxy of this start came from an automatic restart: when it
    /// connects, the user gets a notification.
    private var restartedAutomatically = false
    /// When the app last restarted the proxy itself, in this run of the
    /// app. The menu shows it: a user with notifications off has no other
    /// sign of why their connections closed.
    @Published private(set) var lastAutomaticRestart: Date?
    /// Set when no automatic restart was left and the app stopped the proxy
    /// itself. Cleared when a proxy connects or `start()` runs. The message
    /// is the failure the user sees until then.
    private var budgetStop: String?
    private var budgetRetryTask: Task<Void, Never>?
    /// False from `start()` until this start calls startVPNTunnel(): a
    /// terminal status in that time is of the proxy before it.
    private var tunnelStartRequested = true
    /// Whether the MITM CA is installed + trusted. HTTPS inspection is always
    /// on once this is true; the app sends `.enableMITM(true)` only then, so
    /// the extension never intercepts before the cert is trusted. Surfaced to
    /// the UI so it can prompt to install the cert.
    @Published private(set) var interceptionTrusted = false
    /// Whether the extension reports interception is actually running (polled
    /// over the provider-message channel). Distinct from `interceptionTrusted` (a
    /// local keychain check) so the UI shows the *real* state, not an assumed one.
    @Published private(set) var interceptionRunning = false
    /// Last trust-install failure, surfaced to the UI. nil when the last attempt
    /// succeeded or none has run. Without this the failure is invisible and the
    /// "Install Certificate" button looks like it does nothing.
    @Published private(set) var trustError: String?
    /// Whether a trust-install attempt is in flight. Guards against overlapping
    /// prompts, and is surfaced to the UI so the button can show progress —
    /// otherwise a pending (possibly off-screen) auth prompt makes a second
    /// click look like it "did nothing".
    @Published private(set) var installingTrust = false
    /// The privileged helper is registered via SMAppService but awaiting the
    /// user's approval in System Settings > Login Items (the drag-install path).
    /// Surfaced so the UI can offer an "Open Login Items…" button.
    @Published private(set) var needsHelperApproval = false

    // MARK: - extension IPC (see Shared/ProxyIPC.swift)

    private static var pendingKeylog = false
    private static weak var active: ProxyManager?
    private var pollTimer: Timer?

    /// Send a fire-and-forget message to the extension.
    private func send(_ msg: HostMessage) {
        guard let session = proxy?.connection as? NETunnelProviderSession else { return }
        do { try session.sendProviderMessage(msg.encoded(), responseHandler: nil) }
        catch { Self.log.error("ipc send failed: \(error.localizedDescription, privacy: .public)") }
    }

    /// Push the full runtime configuration to the extension. The extension starts
    /// inert and re-applies this idempotently, so we send it on every (re)connect
    /// and whenever trust or the rules change.
    func pushConfiguration() {
        guard let stateDir = AppState.stateDir else { return }
        if let ca = MitmCA.ensure(stateDir: stateDir) {
            send(.setMITMCA(cert: ca.cert, key: ca.key))
        }
        send(.enableMITM(MitmTrust.isInstalled(stateDir: stateDir)))
        if let layer = LocalLayer.pushBlob() { send(.setLocalLayer(layer)) }
        send(.setKeylog(Self.pendingKeylog))
    }

    private func startPolling() {
        pushConfiguration() // (re)deliver config to the freshly-connected extension
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
        poll()
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    // MARK: - recovery

    /// Called for each status reply (`flows`: the extension's count of the
    /// flows it got) and for a poll whose reply did not come (nil). Probes
    /// the extension when there is no other proof that it takes flows.
    private func checkHealth(flows: UInt64?) {
        guard isActive, !stopping, !restartPending else { return }
        if watch.check(flows: flows, now: Date()) { probe() }
    }

    /// One probe: a connection to the probe address, which the extension
    /// answers itself. No answer in `ProxyProbe.timeout` means the extension
    /// takes no flows: the next probe follows at once, and after
    /// `failuresToRestart` of these the proxy restarts.
    private func probe() {
        guard isActive, !probeRunning, !stopping, !restartPending else { return }
        probeRunning = true
        let generation = startGeneration
        Task { @MainActor [weak self] in
            let result = await Self.runProbe()
            guard let self else { return }
            self.probeRunning = false
            guard generation == self.startGeneration, self.isActive, !self.stopping else { return }
            let wasArmed = self.watch.armed
            let action = self.watch.probeResult(result, now: Date())
            if result == .noAnswer {
                // Not armed: only the first ones, the probes then go on at a
                // long interval with no proof (ProxyProbe.quietAfter).
                if wasArmed || self.watch.unprovenMisses <= ProxyProbe.quietAfter || action == .restart {
                    Self.log.error("the proxy gave the probe no answer (counted: \(wasArmed))")
                }
            } else if result == .answered, !wasArmed {
                Self.log.log("the proxy answers the probe")
#if DEBUG
                // Test of the recovery: after
                // `defaults write <app id> GWTestHoldProbes -bool YES`
                // the extension gives the next probes no answer, and the app
                // must restart the proxy.
                if UserDefaults.standard.bool(forKey: "GWTestHoldProbes") {
                    Self.log.log("test: the extension holds the probes")
                    self.send(.holdProbes(true))
                }
#endif
            }
            switch action {
            case .none: break
            case .probeAgain: self.probe()
            case .restart: self.recover(reason: "the extension takes no connections")
            }
        }
    }

    private nonisolated static func runProbe() async -> ProxyProbe.Result {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "\(AppIdentifiers.app).probe")
            let connection = NWConnection(
                host: NWEndpoint.Host(ProxyProbe.host),
                port: NWEndpoint.Port(rawValue: ProxyProbe.port)!,
                using: .tcp)
            var done = false // only on `queue`
            let finish: (ProxyProbe.Result) -> Void = { result in
                guard !done else { return }
                done = true
                connection.stateUpdateHandler = nil // it holds the connection
                connection.cancel()
                continuation.resume(returning: result)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(.answered)
                case .waiting, .failed: finish(.inconclusive)
                default: break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + ProxyProbe.timeout) { finish(.noAnswer) }
        }
    }

    /// Start the proxy again: it is connected but takes no flows. When the
    /// restarts are used up, the app stops the proxy (the system then
    /// carries the traffic directly; a proxy in this state stops all new
    /// connections of the machine), tells the user, and tries again when
    /// the budget permits it.
    private func recover(reason: String) {
        guard !stopping, !restartPending, budgetStop == nil else { return }
        stopPolling()
        let now = Date()
        guard restartBudget.take(now: now) else {
            let wait = restartBudget.wait(now: now)
            Self.log.error("proxy failed (\(reason, privacy: .public)); no automatic restart left, next try in \(Int(wait))s")
            let message = "Proxy stopped (\(reason)). Click Restart to recover."
            budgetStop = message
            state = .failed(message)
            proxy?.connection.stopVPNTunnel()
            ProxyNotifier.off("The proxy failed again and again. Greywatch tries again in \(max(1, Int((wait / 60).rounded(.up)))) min.")
            budgetRetryTask?.cancel()
            budgetRetryTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(wait + 1) * 1_000_000_000)
                guard !Task.isCancelled, let self, !self.stopping, self.budgetStop != nil else { return }
                guard self.restartBudget.take(now: Date()) else { return }
                Self.log.log("starting the proxy again after the restart limit")
                self.startForRestart()
            }
            return
        }
        Self.log.error("proxy failed (\(reason, privacy: .public)); restarting it")
        state = .starting
        let status = proxy?.connection.status
        if status == nil || status == .disconnected || status == .invalid {
            startForRestart()
            return
        }
        restartPending = true // apply(.disconnected) starts it again
        if status != .disconnecting {
            proxy?.connection.stopVPNTunnel()
        }
        // The disconnect does not come: start anyway. A proxy that still
        // reports that it stops is waited for by the start (startTunnel).
        let generation = startGeneration
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: Self.restartStopLimit * 1_000_000_000)
            guard let self, self.restartPending, !self.stopping, generation == self.startGeneration else { return }
            Self.log.error("the proxy did not stop in \(Self.restartStopLimit)s; starting it")
            self.startForRestart()
        }
    }

    /// `start()` for an automatic restart: the user gets a notification
    /// when this start connects.
    private func startForRestart() {
        start()
        restartedAutomatically = true
    }

    private func poll() {
        guard let session = proxy?.connection as? NETunnelProviderSession else { return }
        if !pollAnswered { checkHealth(flows: nil) } // the last reply did not come
        pollAnswered = false
        do {
            try session.sendProviderMessage(HostMessage.poll.encoded()) { [weak self] response in
                guard let response, case let .status(mitmRunning, netEvents, httpTxns, audit, tlsChunks, usage, flows)? = ProviderReply(data: response)
                else { return }
                Task { @MainActor in
                    self?.pollAnswered = true
                    self?.checkHealth(flows: flows)
                }
                // The extension's CPU and memory.
                if let usage { EndpointIngest.ingestExtUsage(ProcessUsage.networkExtension, usage) }
                // Capture audit events go straight to the store.
                EndpointIngest.ingestAudit(audit)
                // Recorded TLS for the key-log tier.
                if let tlsChunks, !tlsChunks.isEmpty { EndpointIngest.ingestTLSChunks(tlsChunks) }
                Task { @MainActor in
                    guard let self else { return }
                    self.applyStatus(mitmRunning: mitmRunning, netEvents: netEvents, httpTxns: httpTxns)
                }
            }
        } catch {
            Self.log.error("extension poll failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func applyStatus(mitmRunning: Bool, netEvents: Data, httpTxns: Data) {
        if let stateDir = AppState.stateDir {
            // The extension can report "running" while the CA's admin-domain trust
            // has since been removed (forged leaves no longer validate). Trust is
            // the real precondition, so AND the report with a local trust check —
            // otherwise the UI shows "active" and hides the Install Certificate
            // button while HTTPS capture is silently broken.
            let trusted = MitmTrust.isInstalled(stateDir: stateDir)
            // Keep the trust flag live too: it is otherwise only written by an
            // install attempt, and trust removed behind our back (Keychain
            // Access, IT tooling) would leave it latched true.
            if trusted != interceptionTrusted { interceptionTrusted = trusted }
            // Node/Python trust the CA only through env vars.
            RuntimeCAEnv.sync(stateDir: stateDir, trusted: trusted)
            interceptionRunning = mitmRunning && trusted
        }
        if !netEvents.isEmpty { Self.ingestNetEvents(netEvents) }
        if !httpTxns.isEmpty { Self.ingestHTTPTxns(httpTxns) }
    }

    /// Push a changed local layer to the running extension.
    static func pushLocalLayer(_ blob: Data) {
        active?.send(.setLocalLayer(blob))
    }


    /// key-log recording on or off; re-pushed on
    /// reconnect.
    nonisolated static func setKeylog(_ on: Bool) {
        Task { @MainActor in
            pendingKeylog = on
            active?.send(.setKeylog(on))
        }
    }


    /// Hand the drained seq-less net-event NDJSON to libgreywatchendpoint, which
    /// stamps the durable seq and stores each frame. nonisolated so it can run
    /// from the provider-message reply on any queue — it touches no actor state.
    private nonisolated static func ingestNetEvents(_ ndjson: Data) {
        EndpointIngest.ingestNetEvents(ndjson)
    }

    /// Hand the drained seq-less HTTP-transaction NDJSON to libgreywatchendpoint,
    /// which stamps the durable seq and stores each frame. nonisolated like
    /// ingestNetEvents.
    private nonisolated static func ingestHTTPTxns(_ ndjson: Data) {
        EndpointIngest.ingestHTTPTxns(ndjson)
    }


    /// Activate the system extension (if needed) and start the proxy. Called on
    /// launch, and by the Restart action after a failure.
    func start() {
        Self.active = self // the target of the static senders (local layer, key log)
        state = .starting
        stopping = false
        restartPending = false
        budgetStop = nil
        budgetRetryTask?.cancel()
        budgetRetryTask = nil
        tunnelStartRequested = false
        startAfterStop = false
        restartedAutomatically = false
        startRetries = 0
        connectedSinceStart = false
        classifyingFailure = false
        startGeneration += 1
        startRetryTask?.cancel()
        startRetryTask = nil
        Self.log.log("starting proxy")
        let request = SystemExtensionRequest(
            identifier: extensionIdentifier,
            needsApproval: { [weak self] in
                Task { @MainActor in
                    Self.log.log("extension blocked; awaiting user approval")
                    self?.state = .needsApproval
                }
            }
        ) { [weak self] result in
            Task { @MainActor in
                switch result {
                case .success:
                    Self.log.log("system extension activated; starting tunnel")
                    await self?.startTunnel()
                case .failure(let error):
                    Self.log.error("extension activation failed: \(error.localizedDescription, privacy: .public)")
                    self?.state = .failed("Extension activation failed: \(error.localizedDescription)")
                }
            }
        }
        sysextRequest = request
        request.activate()
    }

    /// Stop the proxy. Synchronous so it can run during app termination. Leaves
    /// the saved configuration in place (no re-approval needed next launch).
    func stop() {
        Self.log.log("stopping proxy")
        stopping = true
        startRetryTask?.cancel()
        startRetryTask = nil
        budgetRetryTask?.cancel()
        budgetRetryTask = nil
        stopPolling()
        proxy?.connection.stopVPNTunnel()
    }


    /// Ensure HTTPS inspection is active: HTTPS interception is always-on, so
    /// once the proxy is up this installs trust for the on-device MITM CA (one
    /// admin prompt) and bounces the tunnel so the extension starts
    /// intercepting. No-op if the cert is already trusted. Called automatically
    /// when the proxy becomes active, and re-callable from the UI if the user
    /// dismissed the prompt.
    ///
    /// The app mints the CA and writes its cert to the container (MitmCA.ensure),
    /// so the cert exists before we try to trust it.
    func ensureInterception() {
        guard let stateDir = AppState.stateDir else {
            Self.log.error("ensureInterception: no state dir; cannot install trust")
            trustError = "Internal error: state directory unavailable."
            return
        }
        // Make sure the CA cert is on disk before we sync trust against it.
        if MitmCA.ensure(stateDir: stateDir) == nil {
            Self.log.error("ensureInterception: MITM CA unavailable; cannot install trust")
            trustError = "Couldn't prepare the local certificate. Check Console logs (mitm-ca)."
            return
        }
        guard isActive else {
            Self.log.error("ensureInterception: proxy not active; cannot install trust")
            trustError = "The proxy isn't active yet — wait for it to start, then try again."
            return
        }
        // A prompt is already pending (e.g. the auto-attempt when the proxy went
        // active). Don't open a second one — but log it so a repeated click that
        // appears to "do nothing" is explained, and the UI shows progress via
        // the published `installingTrust`.
        guard !installingTrust else {
            Self.log.log("ensureInterception: trust install already in progress; ignoring duplicate request")
            return
        }
        installingTrust = true
        trustError = nil
        needsHelperApproval = false
        // The admin trust prompt is a system-modal SecurityAgent dialog. As an
        // LSUIElement (MenuBarExtra) app we're never the active app, so bring
        // ourselves forward first or the prompt can come up behind everything —
        // which reads as "the button did nothing".
        NSApp.activate(ignoringOtherApps: true)
        // sync() reconciles trust with the CA the extension is actually signing
        // with (trusts the current cert, untrusts stale ones). It may show a
        // blocking auth dialog, so run it off the main actor; it's a cheap no-op
        // when trust is already in sync.
        Task {
            defer { installingTrust = false }
            let changed: Bool
            do {
                changed = try await Task.detached(priority: .userInitiated) {
                    try await MitmTrust.sync(stateDir: stateDir)
                }.value
            } catch {
                Self.log.error("MITM CA trust sync failed: \(String(describing: error), privacy: .public)")
                trustError = String(describing: error)
                if case MitmTrust.TrustError.needsApproval = error {
                    needsHelperApproval = true
                }
                interceptionTrusted = false
                return
            }
            interceptionTrusted = MitmTrust.isInstalled(stateDir: stateDir)
            // Only re-push when trust actually changed, so a steady state doesn't
            // loop (push → active → ensureInterception → …).
            if changed, interceptionTrusted {
                Self.log.log("MITM CA trust synced; enabling HTTPS inspection")
                pushConfiguration() // sends .enableMITM(true) — no tunnel bounce
            } else if interceptionTrusted, !interceptionRunning {
                // Trusted but the extension reports interception isn't running —
                // surface the mismatch rather than silently showing "active".
                Self.log.error("MITM CA is trusted but the extension reports interception is not running")
            }
        }
    }

    private func startTunnel() async {
        do {
            let managers = try await NETransparentProxyManager.loadAllFromPreferences()
            Self.log.log("loaded \(managers.count) existing proxy manager(s)")
            let manager = managers.first ?? NETransparentProxyManager()

            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = extensionIdentifier
            proto.serverAddress = "Greywatch"
            // No app config travels in providerConfiguration anymore — the
            // extension starts inert and the app pushes everything (CA, pinned
            // key, enable, apps) over the typed message channel once connected.
            proto.providerConfiguration = [:]
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Greywatch"
            manager.isEnabled = true

            try await manager.saveToPreferences()
            Self.log.log("saved proxy configuration")
            try await manager.loadFromPreferences()

            proxy = manager
            observeStatus(manager.connection)
            if manager.connection.status == .disconnecting {
                waitForStop()
                return
            }
            try startConnection()
        } catch {
            Self.log.error("failed to start: \(ExtensionStartError.describe(error), privacy: .public)")
            failStart(error, status: nil)
        }
    }

    /// The start call itself, on a proxy that is not stopping.
    private func startConnection() throws {
        guard let connection = proxy?.connection else { return }
        startAfterStop = false
        tunnelStartRequested = true
        try connection.startVPNTunnel()
        let status = connection.status
        Self.log.log("startVPNTunnel() returned; status=\(Self.describe(status), privacy: .public)")
        // A relaunch over a still-running tunnel — launchd's KeepAlive after
        // a crash, or an in-place upgrade — finds it already connected, and
        // no status-changed notification ever follows. Without this the
        // manager sits in "Starting…" for the life of the process.
        if status == .connected { apply(status) }
    }

    /// The proxy still stops: apply() makes the start call when the stop
    /// ends. A stop that does not end in `stopWaitLimit` is a failure that
    /// the user sees.
    private func waitForStop() {
        Self.log.log("the proxy still stops; the start waits for it")
        startAfterStop = true
        let generation = startGeneration
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: Self.stopWaitLimit * 1_000_000_000)
            guard let self, self.startAfterStop, !self.stopping, generation == self.startGeneration else { return }
            if self.proxy?.connection.status != .disconnecting {
                // The status change did not come: start now.
                self.startAfterStopNow()
                return
            }
            Self.log.error("the proxy did not stop in \(Self.stopWaitLimit)s; start given up")
            self.startAfterStop = false
            self.state = .failed("The proxy did not stop. Wait a moment, then click Restart.")
            if self.restartedAutomatically {
                self.restartedAutomatically = false
                ProxyNotifier.off("The proxy did not start again after a fault.")
            }
        }
    }

    private func startAfterStopNow() {
        do {
            try startConnection()
        } catch {
            Self.log.error("failed to start: \(ExtensionStartError.describe(error), privacy: .public)")
            failStart(error, status: nil)
        }
    }

    /// A start that never connected: retry it when the extension wasn't
    /// registered yet, otherwise (or once the retries are used up) show why.
    private func failStart(_ error: Error?, status: NEVPNStatus?) {
        if let error, ExtensionStartError.isNotRegistered(error) {
            if retryStart(after: ExtensionStartError.describe(error)) { return }
            state = .failed(ExtensionStartError.notRegisteredMessage)
            return
        }
        if let error {
            state = .failed("Failed to start: \(error.localizedDescription)")
        } else {
            state = .failed("Proxy stopped (\(status.map(Self.describe) ?? "unknown")). Click Restart to recover.")
        }
    }

    /// Schedule another `startTunnel()` if this start has retries left. False
    /// when the caller should surface the failure instead.
    private func retryStart(after reason: String) -> Bool {
        guard !stopping else { return false }
        if startRetryTask != nil { return true }
        guard startRetries < Self.startRetryDelays.count else { return false }
        let delay = Self.startRetryDelays[startRetries]
        Self.log.log("tunnel did not start (\(reason, privacy: .public)); retry \(self.startRetries + 1)/\(Self.startRetryDelays.count) in \(delay)s")
        startRetryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: delay * 1_000_000_000)
            guard !Task.isCancelled, let self, !self.stopping else { return }
            // An attempt still under way (the failure was an earlier one's)
            // gets time to finish: a second start could bounce it. When it
            // connects, apply() cancels this task.
            var waited = 0
            while self.proxy?.connection.status == .connecting, waited < Self.connectGrace {
                if waited == 0 { Self.log.log("start retry waits: the tunnel is connecting") }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled, !self.stopping else { return }
                waited += 1
            }
            self.startRetryTask = nil
            let status = self.proxy?.connection.status
            if status == .connected || status == .reasserting { return } // up: apply() follows
            self.startRetries += 1 // only a retry that runs counts
            await self.startTunnel()
        }
        return true
    }

    private func observeStatus(_ connection: NEVPNConnection) {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: connection,
            queue: .main
        ) { [weak self] _ in
            let current = connection.status
            Self.log.log("connection status changed: \(Self.describe(current), privacy: .public)")
            Task { @MainActor in self?.apply(current) }
        }
    }

    private func apply(_ status: NEVPNStatus) {
        switch status {
        case .connected:
            state = .active
            connectedSinceStart = true
            // Up: a retry still scheduled must not start it again after a drop.
            startRetryTask?.cancel()
            startRetryTask = nil
            // HTTPS inspection is always-on: once the proxy is up, make sure the
            // MITM CA is installed + trusted. That prompts on the first run.
            ensureInterception()
            // Poll the extension for its batches + real interception state.
            watch.reset()
            pollAnswered = true
            // A proxy that connects ends the stop after the restart limit,
            // whoever started it (the installer also starts the tunnel).
            budgetStop = nil
            budgetRetryTask?.cancel()
            budgetRetryTask = nil
            ProxyNotifier.clearOff()
            if restartedAutomatically {
                restartedAutomatically = false
                lastAutomaticRestart = Date()
                ProxyNotifier.restarted()
            }
            startPolling()
        case .connecting, .reasserting:
            state = .starting
        case .disconnected, .disconnecting, .invalid:
            stopPolling()
            if restartPending, !stopping {
                // The stop for an automatic restart (recover).
                if status == .disconnecting { return }
                Self.log.log("proxy stopped for the restart; starting it")
                startForRestart()
                return
            }
            // The stop after the restart limit: keep its message.
            if let budgetStop, !stopping {
                state = .failed(budgetStop)
                return
            }
            // The stop that a start waits for (waitForStop) ended.
            if startAfterStop, !stopping {
                if status == .disconnecting { return }
                Self.log.log("the proxy stopped; starting it")
                startAfterStopNow()
                return
            }
            // A terminal status before this start called startVPNTunnel()
            // is of the proxy before it (a stop reports .invalid and
            // .disconnected): it is not a failure of this start.
            if !tunnelStartRequested, !stopping { return }
            // This start never connected: wait out the disconnecting step,
            // then ask the connection why before retrying or failing (see
            // startRetryDelays). A drop after connecting is a real failure.
            if !connectedSinceStart, !stopping {
                if status == .disconnecting || startRetryTask != nil || classifyingFailure { return }
                classifyingFailure = true
                let connection = proxy?.connection
                let generation = startGeneration
                Task { @MainActor [weak self] in
                    let error = await Self.lastDisconnectError(connection)
                    guard let self, generation == self.startGeneration else { return }
                    self.classifyingFailure = false
                    guard !self.stopping, !self.connectedSinceStart else { return }
                    Self.log.error("tunnel did not start (\(Self.describe(status), privacy: .public)): \(error.map(ExtensionStartError.describe) ?? "no error reported", privacy: .public)")
                    self.failStart(error, status: status)
                }
                return
            }
            // The proxy should be up the whole time the app is open, so any drop
            // is a failure the user can recover from with Restart. (Only a
            // proxy that is connected but takes no flows restarts
            // automatically: recover.)
            state = .failed("Proxy stopped (\(Self.describe(status))). Click Restart to recover.")
        @unknown default:
            state = .failed("Proxy entered an unknown state.")
        }
    }

    /// Why the last connection attempt ended, if the system recorded it.
    private static func lastDisconnectError(_ connection: NEVPNConnection?) async -> Error? {
        guard let connection else { return nil }
        do {
            try await connection.fetchLastDisconnectError()
            return nil
        } catch {
            return error
        }
    }

    private static func describe(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown(\(status.rawValue))"
        }
    }
}
