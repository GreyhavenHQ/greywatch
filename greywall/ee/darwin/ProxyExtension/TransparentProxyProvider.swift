import Foundation
import Network
import NetworkExtension
import os.log

/// Takes outbound TCP flows and hands each to the Go core, which owns the
/// upstream socket, sniffs SNI/Host, and relays bytes.
///
/// Failure posture (explicit policy): Greywatch EE is **fail-open**. It's a
/// monitor, not an enforcement point — if the extension isn't running, fails to
/// start, or declines a flow, the system carries that traffic directly and
/// connectivity is preserved. We deliberately do NOT fail-closed (block traffic
/// when the proxy is down): that would require an always-on
/// content-filter/enforcement component and is a non-goal for v0. Revisit if
/// Greywatch EE becomes a deny-by-default enforcement point rather than an
/// observer.
final class TransparentProxyProvider: NETransparentProxyProvider {
    static let log = Logger(subsystem: AppIdentifiers.networkExtension, category: "proxy")

    /// Tells the Go core when the machine's network changes, and if the new
    /// path is usable. On a usable path the core closes the upstream
    /// connections on addresses the machine no longer has (other Wi-Fi
    /// network, interface gone), so their flows end at once and not after the
    /// kernel's timeout. While there is no usable path it closes none: the
    /// same address can come back (Wi-Fi after a wake), and its connections
    /// then continue.
    private var pathMonitor: NWPathMonitor?

    /// Flows the extension got since its start, without the app's probes.
    /// The app reads it in each status reply as proof that the extension
    /// takes flows (ProxyHealth.swift).
    private let flowCountLock = NSLock()
    private var flowCount: UInt64 = 0

    private func countFlow() {
#if DEBUG
        if holdProbes { return } // test: as from a stopped director, the count stops too
#endif
        flowCountLock.lock(); flowCount &+= 1; flowCountLock.unlock()
    }

    private func flowsSeen() -> UInt64 {
        flowCountLock.lock(); defer { flowCountLock.unlock() }
        return flowCount
    }

#if DEBUG
    /// Test only, debug builds (HostMessage.holdProbes): probes get no
    /// answer. Not locked: written by the app's message, read on the flow
    /// queue.
    private var holdProbes = false
    private var heldProbes: [NEAppProxyFlow] = []
#endif

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        GoCore.shared.start()
        // The extension starts inert: it shares no container/keychain with the
        // app, so all runtime config (MITM CA, enable, the local layer, key
        // log) arrives over the typed message channel — see handleAppMessage.
        // The app (re)pushes it on every connect.

        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // Intercept all outbound TCP.
        let allTCP = NENetworkRule(
            remoteNetworkEndpoint: nil,
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .TCP,
            direction: .outbound
        )
        // Intercept outbound UDP to :443 — QUIC / HTTP-3 (e.g. claude.ai). Scoped
        // to 443 so DNS/mDNS/WebRTC and other UDP are untouched. The Go core
        // relays these, or intercepts the ones a local profile wants bodies for.
        // NOTE(on-device): confirm this NENetworkRule form matches "any host, UDP,
        // port 443" on the target macOS SDK.
        let quic443 = NENetworkRule(
            remoteNetworkEndpoint: Network.NWEndpoint.hostPort(host: "0.0.0.0", port: 443),
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .UDP,
            direction: .outbound
        )
        settings.includedNetworkRules = [allTCP, quic443]

        // Traffic we deliberately do NOT intercept: loopback and link-local.
        // These are local-machine / local-segment flows (IPC, dev servers,
        // DHCP/mDNS-adjacent) — routing them through the extension just adds
        // round-trips and risk without revealing anything about outbound network
        // activity.
        //
        // NOTE: to capture this traffic in the future, drop the relevant rule(s)
        // below — or set `settings.excludedNetworkRules = nil` to intercept
        // everything the included rule matches (loopback and link-local
        // included).
        func excluded(_ network: String, _ prefix: Int) -> NENetworkRule {
            NENetworkRule(
                remoteNetworkEndpoint: Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(network), port: 0),
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        }
        settings.excludedNetworkRules = [
            excluded("127.0.0.0", 8),    // IPv4 loopback
            excluded("::1", 128),        // IPv6 loopback
            excluded("169.254.0.0", 16), // IPv4 link-local
            excluded("fe80::", 10),      // IPv6 link-local
        ]

        setTunnelNetworkSettings(settings) { error in
            if let error {
                Self.log.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
            } else {
                Self.log.info("transparent proxy started")
                self.startPathMonitor()
            }
            completionHandler(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.log.info("transparent proxy stopped (reason: \(reason.rawValue))")
        pathMonitor?.cancel()
        pathMonitor = nil
        completionHandler()
    }

    private func startPathMonitor() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { path in gw_network_changed(path.status == .satisfied ? 1 : 0) }
        monitor.start(queue: DispatchQueue(label: "\(AppIdentifiers.networkExtension).path"))
        pathMonitor = monitor
    }

    /// The app's typed IPC endpoint (see ProxyIPC). The root extension can't
    /// access the user's container at all, so every bit of runtime config and
    /// telemetry crosses here. Fire-and-forget messages reply `.ack`; `.poll`
    /// replies `.status`.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let msg = HostMessage(data: messageData) else {
            completionHandler?(ProviderReply.ack.encoded())
            return
        }
        switch msg {

        case .setMITMCA(let cert, let key):
            cert.withCString { c in
                key.withCString { k in
                    gw_set_mitm_ca(UnsafeMutablePointer(mutating: c), UnsafeMutablePointer(mutating: k))
                }
            }
            completionHandler?(ProviderReply.ack.encoded())

        case .enableMITM(let on):
            if on, gw_enable_mitm() != 0 {
                Self.log.error("gw_enable_mitm failed")
            }
            completionHandler?(ProviderReply.ack.encoded())


        case .setLocalLayer(let blob):
            if !blob.isEmpty {
                blob.withUnsafeBytes { raw in
                    if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                        gw_set_local_layer(UnsafeMutablePointer(mutating: base), Int32(blob.count))
                    }
                }
            }
            completionHandler?(ProviderReply.ack.encoded())


        case .setKeylog(let on):
            gw_set_keylog(on ? 1 : 0)
            completionHandler?(ProviderReply.ack.encoded())

        case .holdProbes(let on):
#if DEBUG
            holdProbes = on
            if !on { heldProbes.removeAll() }
            Self.log.notice("test: probes are \(on ? "held" : "answered", privacy: .public)")
#else
            _ = on // a release extension has no test hook
#endif
            completionHandler?(ProviderReply.ack.encoded())

        case .poll:
            var netEvents = Data()
            if let cstr = gw_drain_net_events() {
                netEvents = Data(String(cString: cstr).utf8)
                gw_free(cstr)
            }
            var httpTxns = Data()
            if let cstr = gw_drain_http_txns() {
                httpTxns = Data(String(cString: cstr).utf8)
                gw_free(cstr)
            }
            // Capture audit events.
            var audit = Data()
            if let cstr = gw_drain_audit() {
                audit = Data(String(cString: cstr).utf8)
                gw_free(cstr)
            }
            // Recorded TLS chunks for the key-log tier.
            var tlsChunks = Data()
            if let cstr = gw_drain_tls_chunks() {
                tlsChunks = Data(String(cString: cstr).utf8)
                gw_free(cstr)
            }
            completionHandler?(ProviderReply.status(mitmRunning: gw_mitm_running() == 1, netEvents: netEvents, httpTxns: httpTxns, audit: audit, tlsChunks: tlsChunks, usage: ProcessUsage.selfReport(), flows: flowsSeen()).encoded())
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let tcp = flow as? NEAppProxyTCPFlow {
            guard case let .hostPort(host, port) = tcp.remoteFlowEndpoint else {
                return false
            }
            // The app's health probe (ProxyHealth.swift): answer it here, with
            // no upstream connection and no record.
            let hostName = Self.hostString(host)
            if ProxyProbe.matches(host: hostName, port: Int32(port.rawValue),
                                  signingID: tcp.metaData.sourceAppSigningIdentifier) {
                answerProbe(tcp)
                return true
            }
            countFlow()
            GoCore.shared.open(
                tcp,
                host: hostName,
                port: Int32(port.rawValue),
                auditToken: tcp.metaData.sourceAppAuditToken
            )
            return true
        }
        // QUIC / HTTP-3 rides UDP:443. A transparent-proxy UDP flow's remote is
        // learned from its first datagram batch, so GoCore.openUDP defers the Go
        // open until then.
        if let udp = flow as? NEAppProxyUDPFlow {
            countFlow()
            GoCore.shared.openUDP(udp, auditToken: udp.metaData.sourceAppAuditToken)
            return true
        }
        return false // let anything else pass through
    }

    /// Opens the probe flow, which the app sees as "connected", and closes it.
    private func answerProbe(_ flow: NEAppProxyTCPFlow) {
#if DEBUG
        if holdProbes {
            heldProbes.append(flow) // no answer, as from a stopped director
            if heldProbes.count > 16 { heldProbes.removeFirst() }
            return
        }
#endif
        flow.open(withLocalFlowEndpoint: nil) { _ in
            flow.closeReadWithError(nil)
            flow.closeWriteWithError(nil)
        }
    }

    private static func hostString(_ host: Network.NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let addr): return addr.debugDescription
        case .ipv6(let addr): return addr.debugDescription
        case .name(let name, _): return name
        @unknown default: return ""
        }
    }
}
