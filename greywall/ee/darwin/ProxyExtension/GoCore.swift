import Foundation
import Network
import NetworkExtension
import os.log

/// Bridges NE flows to the Go core (`libgreywatchcore`). Swift owns the client
/// side of each flow (the NE flow has no fd); Go owns the upstream socket and
/// the relay. This type tracks the flow-id -> flow mapping and marshals bytes
/// across the cgo boundary.
final class GoCore {
    static let shared = GoCore()
    static let log = Logger(subsystem: AppIdentifiers.networkExtension, category: "core")

    private let lock = NSLock()
    private var flows: [UInt64: TCPFlowState] = [:]
    private var udpFlows: [UInt64: UDPFlowState] = [:]
    private var nextID: UInt64 = 1

    /// Start the Go runtime and register the callbacks. Call once.
    func start() {
        gw_init()
        gw_set_write_cb(goCoreWriteCallback)
        gw_set_udp_write_cb(goCoreUDPWriteCallback)
        gw_set_udp_write_from_cb(goCoreUDPWriteFromCallback)
        gw_set_log_cb(goCoreLogCallback)
        gw_set_close_cb(goCoreCloseCallback)
        gw_set_open_cb(goCoreOpenCallback)
        gw_set_read_cb(goCoreReadCallback)
        #if DEBUG
        // Verbose per-chunk payload logging in dev builds. Off in Release.
        gw_set_log_data(1)
        #endif
    }

    /// Hand a new TCP flow to Go. Go dials the upstream first; the flow is
    /// opened to the client only when Go reports it connected
    /// (handleOpenReady). Opening first tells the client "connected" for a
    /// server that cannot be reached: the client then cannot fall back to its
    /// next address and waits the full dial timeout.
    /// The audit token lets Go resolve the source binary's identity.
    func open(_ flow: NEAppProxyTCPFlow, host: String, port: Int32, auditToken: Data?) {
        let id = nextFlowID()
        store(id, TCPFlowState(flow, host: host, port: port))
        let boundIf = Self.boundInterface(flow)

        let rc: Int32 = host.withCString { hostPtr in
            let hostArg = UnsafeMutablePointer(mutating: hostPtr)
            guard let token = auditToken else {
                return gw_flow_open(id, nil, 0, hostArg, port, boundIf)
            }
            return token.withUnsafeBytes { raw in
                let base = raw.bindMemory(to: UInt8.self).baseAddress
                return gw_flow_open(id, UnsafeMutablePointer(mutating: base), Int32(token.count), hostArg, port, boundIf)
            }
        }
        guard rc == 0 else {
            Self.log.error("gw_flow_open failed for \(host, privacy: .public):\(port)")
            closeFlow(id)
            return
        }
    }

    /// Invoked from a Go goroutine via the C callback: the upstream of the
    /// flow is connected. Open the flow to the client, tell Go, and begin
    /// pumping its client->upstream bytes.
    func handleOpenReady(flowID id: UInt64) {
        guard let st = state(for: id) else { return } // closed during the dial
        // A NEAppProxyTCPFlow must be opened before any read/write; data ops on
        // an unopened flow fail, which silently breaks the relay. Only start
        // pumping once the open completes.
        st.flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            guard let self else { return }
            if let error {
                Self.log.error("flow.open failed for \(st.host, privacy: .public):\(st.port): \(ProxyHealth.describe(error), privacy: .public)")
                self.closeFlow(id)
                return
            }
            guard self.markOpened(id) else { return } // closed during the open
            Self.log.info("flow open \(st.host, privacy: .public):\(st.port) id=\(id) \(Self.interfaceNote(st.flow), privacy: .public)")
            gw_flow_opened(id)
            self.pumpInbound(id, st.flow)
        }
    }

    /// Invoked from a Go goroutine via the C callback: the upstream queue has
    /// room again, read the client on (see pumpInbound).
    func handleReadReady(flowID id: UInt64) {
        guard let flow = openedFlow(for: id) else { return }
        pumpInbound(id, flow)
    }

    /// The interface the system selected for the flow, if the app bound the
    /// flow to it itself, and the app's signing id: "if=en0(6) bound=0
    /// app=com.example". For the log. The upstream sockets are bound to this
    /// interface only when bound=1 (see boundInterface).
    /// The index of the interface the app bound the flow to itself
    /// (IP_BOUND_IF, or a required interface), 0 if it did not. The Go core
    /// binds the flow's upstream sockets to the same interface. A flow that
    /// the system only scoped to an interface (isBound false) stays on the
    /// routes, as before.
    static func boundInterface(_ flow: NEAppProxyFlow) -> UInt32 {
        guard flow.isBound, let iface = flow.networkInterface else { return 0 }
        return nw_interface_get_index(iface)
    }

    static func interfaceNote(_ flow: NEAppProxyFlow) -> String {
        var note = "if=none"
        if let iface = flow.networkInterface {
            note = "if=\(String(cString: nw_interface_get_name(iface)))(\(nw_interface_get_index(iface)))"
        }
        return "\(note) bound=\(flow.isBound ? 1 : 0) app=\(flow.metaData.sourceAppSigningIdentifier)"
    }

    // MARK: client -> Go (upstream)

    /// One client read. gw_flow_inbound never blocks: this callback runs on a
    /// queue the provider's other flows use too, and a block here stopped all
    /// new connections of the machine when one upstream stalled. When Go's
    /// queue is full it returns 0 and the next read waits for handleReadReady.
    private func pumpInbound(_ id: UInt64, _ flow: NEAppProxyTCPFlow) {
        flow.readData { [weak self] data, error in
            guard let self else { return }
            if let error {
                Self.log.info("flow read failed id=\(id): \(ProxyHealth.describe(error), privacy: .public)")
                self.closeFlow(id)
                return
            }
            guard let data, !data.isEmpty else {
                // Client half-closed (EOF). Tell Go to shut the upstream write
                // side but keep relaying the response; don't tear down the whole
                // flow, which would truncate it.
                gw_flow_client_eof(id)
                return
            }
            // Copied synchronously by Go (C.GoBytes), so reuse after return is safe.
            let more: Int32 = data.withUnsafeBytes { raw in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return 1 }
                return gw_flow_inbound(id, UnsafeMutablePointer(mutating: base), Int32(data.count))
            }
            if more != 0 {
                self.pumpInbound(id, flow)
            }
        }
    }

    // MARK: Go (upstream) -> client

    /// Invoked from a Go goroutine via the C callback. `buf == nil` / `len <= 0`
    /// means upstream reached EOF.
    func handleWrite(flowID: UInt64, buf: UnsafePointer<UInt8>?, len: Int32) {
        guard let flow = self.state(for: flowID)?.flow else { return }

        guard let buf, len > 0 else {
            flow.closeWriteWithError(nil)
            return
        }

        let data = Data(bytes: buf, count: Int(len))
        flow.write(data) { [weak self] error in
            if let error {
                self?.noteWriteError(error)
                self?.closeFlow(flowID)
            } else {
                gw_flow_write_done(flowID)
            }
        }
    }

    /// Invoked from a Go goroutine via the C callback when Go tears down a flow
    /// (e.g. the upstream dial failed) and the host should close its side too.
    /// The close callback is shared by TCP and UDP flows (ids are unique across
    /// both); each close path is idempotent and no-ops if the id isn't its kind.
    func handleClose(flowID: UInt64) {
        closeFlow(flowID)
        closeUDPFlow(flowID)
    }

    /// A failed write to a client flow. Usual when the client closed the
    /// flow first (NEAppProxyFlowErrorDomain 2). Device test of the stopped
    /// flow director (ProxyHealth.swift): no write gets ENOMEM; later writes
    /// get code 1 (not connected).
    private func noteWriteError(_ error: Error) {
        Self.log.info("flow write failed: \(ProxyHealth.describe(error), privacy: .public)")
    }

    // MARK: teardown

    private func closeFlow(_ id: UInt64) {
        guard let st = remove(id) else { return } // idempotent
        Self.log.info("flow close id=\(id)")
        gw_flow_close(id)
        // A flow that was never opened closes with an error: the upstream
        // dial failed, and the client must see a failed connect (not an
        // accepted connection that ends), so that it tries its next address.
        let error: Error? = st.opened ? nil
            : NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.Code.hostUnreachable.rawValue)
        st.flow.closeReadWithError(error)
        st.flow.closeWriteWithError(error)
    }

    // MARK: UDP flows (QUIC / HTTP-3)
    //
    // NOTE(on-device): the NEAppProxyUDPFlow selectors below (open(withLocalEndpoint:),
    // readDatagrams, writeDatagrams(_:sentBy:)) and the NWHostEndpoint datagram
    // endpoint type must be confirmed against the target macOS SDK — this is
    // Phase 1 wiring authored without an Xcode build.

    /// Hand a new UDP flow to Go. A transparent-proxy UDP flow's remote is learned
    /// from its first datagram batch, so the Go open (gw_udp_open) is deferred until
    /// the first read — see pumpUDPInbound.
    func openUDP(_ flow: NEAppProxyUDPFlow, auditToken: Data?) {
        let id = nextFlowID()
        flow.open(withLocalEndpoint: nil) { [weak self] error in
            guard let self else { return }
            if let error {
                Self.log.error("udp flow.open failed: \(error.localizedDescription, privacy: .public)")
                return
            }
            self.storeUDP(id, UDPFlowState(flow))
            self.pumpUDPInbound(id, auditToken: auditToken)
        }
    }

    // MARK: client -> Go (upstream)

    private func pumpUDPInbound(_ id: UInt64, auditToken: Data?) {
        guard let st = udpState(for: id) else { return }
        st.flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self else { return }
            if let error {
                Self.log.info("udp flow read failed id=\(id): \(ProxyHealth.describe(error), privacy: .public)")
                self.closeUDPFlow(id)
                return
            }
            guard let datagrams, let endpoints, !datagrams.isEmpty else {
                self.closeUDPFlow(id) // client closed the flow
                return
            }
            // Learn the remote from the first datagram and do the deferred Go open.
            if !st.opened, let remote = endpoints.first as? NWHostEndpoint, let port = Int32(remote.port) {
                st.remote = remote
                st.opened = true
                let rc = self.goUDPOpen(id, host: remote.hostname, port: port, auditToken: auditToken, boundIf: Self.boundInterface(st.flow))
                guard rc == 0 else {
                    Self.log.error("gw_udp_open failed for \(remote.hostname, privacy: .public):\(remote.port)")
                    self.closeUDPFlow(id)
                    return
                }
                Self.log.info("udp flow open \(remote.hostname, privacy: .public):\(remote.port) id=\(id) \(Self.interfaceNote(st.flow), privacy: .public)")
            }
            // One client socket can talk to many remotes: once its first
            // datagram went to port 443, the system gives this flow ALL its
            // datagrams, also those to other addresses and ports (a VPN client
            // that sends WireGuard packets and port-443 traffic from one
            // socket). Each datagram goes to Go with its own destination; the
            // first remote's take the short path.
            for (i, dg) in datagrams.enumerated() {
                let dest = i < endpoints.count ? endpoints[i] as? NWHostEndpoint : nil
                let toFirst = dest == nil
                    || (dest!.hostname == st.remote?.hostname && dest!.port == st.remote?.port)
                dg.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    let buf = UnsafeMutablePointer(mutating: base)
                    if toFirst {
                        gw_udp_datagram(id, buf, Int32(dg.count))
                    } else if let dest, let port = Int32(dest.port) {
                        dest.hostname.withCString { host in
                            gw_udp_datagram_to(id, UnsafeMutablePointer(mutating: host), port, buf, Int32(dg.count))
                        }
                    }
                }
            }
            self.pumpUDPInbound(id, auditToken: auditToken)
        }
    }

    private func goUDPOpen(_ id: UInt64, host: String, port: Int32, auditToken: Data?, boundIf: UInt32) -> Int32 {
        host.withCString { hostPtr in
            let hostArg = UnsafeMutablePointer(mutating: hostPtr)
            guard let token = auditToken else {
                return gw_udp_open(id, nil, 0, hostArg, port, boundIf)
            }
            return token.withUnsafeBytes { raw in
                let base = raw.bindMemory(to: UInt8.self).baseAddress
                return gw_udp_open(id, UnsafeMutablePointer(mutating: base), Int32(token.count), hostArg, port, boundIf)
            }
        }
    }

    // MARK: Go (upstream) -> client

    /// Invoked from a Go goroutine via the C callback — one upstream datagram to
    /// write back to the flow's remote.
    func handleUDPWrite(flowID: UInt64, buf: UnsafePointer<UInt8>?, len: Int32) {
        guard let st = udpState(for: flowID), let remote = st.remote, let buf, len > 0 else { return }
        let data = Data(bytes: buf, count: Int(len))
        st.flow.writeDatagrams([data], sentBy: [remote]) { [weak self] error in
            if let error {
                self?.noteWriteError(error)
                self?.closeUDPFlow(flowID)
            }
        }
    }

    /// Invoked from a Go goroutine via the C callback — one datagram that
    /// came from an address other than the flow's first remote. The client
    /// gets it as sent by that address.
    func handleUDPWriteFrom(flowID: UInt64, host: UnsafePointer<CChar>?, port: Int32, buf: UnsafePointer<UInt8>?, len: Int32) {
        guard let st = udpState(for: flowID), let host, let buf, len > 0 else { return }
        let data = Data(bytes: buf, count: Int(len))
        let source = NWHostEndpoint(hostname: String(cString: host), port: String(port))
        st.flow.writeDatagrams([data], sentBy: [source]) { [weak self] error in
            if let error {
                self?.noteWriteError(error)
                self?.closeUDPFlow(flowID)
            }
        }
    }

    // MARK: teardown

    private func closeUDPFlow(_ id: UInt64) {
        guard let st = removeUDP(id) else { return } // idempotent
        Self.log.info("udp flow close id=\(id)")
        gw_udp_close(id)
        st.flow.closeReadWithError(nil)
        st.flow.closeWriteWithError(nil)
    }

    // MARK: UDP registry

    private func storeUDP(_ id: UInt64, _ state: UDPFlowState) {
        lock.lock(); defer { lock.unlock() }
        udpFlows[id] = state
    }

    private func udpState(for id: UInt64) -> UDPFlowState? {
        lock.lock(); defer { lock.unlock() }
        return udpFlows[id]
    }

    private func removeUDP(_ id: UInt64) -> UDPFlowState? {
        lock.lock(); defer { lock.unlock() }
        return udpFlows.removeValue(forKey: id)
    }

    // MARK: registry

    private func nextFlowID() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        let id = nextID
        nextID &+= 1
        return id
    }

    private func store(_ id: UInt64, _ state: TCPFlowState) {
        lock.lock(); defer { lock.unlock() }
        flows[id] = state
    }

    private func state(for id: UInt64) -> TCPFlowState? {
        lock.lock(); defer { lock.unlock() }
        return flows[id]
    }

    private func openedFlow(for id: UInt64) -> NEAppProxyTCPFlow? {
        lock.lock(); defer { lock.unlock() }
        guard let st = flows[id], st.opened else { return nil }
        return st.flow
    }

    /// Records that the flow is open to the client; false if it closed first.
    private func markOpened(_ id: UInt64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let st = flows[id] else { return false }
        st.opened = true
        return true
    }

    private func remove(_ id: UInt64) -> TCPFlowState? {
        lock.lock(); defer { lock.unlock() }
        return flows.removeValue(forKey: id)
    }
}

/// Per-TCP-flow state. `opened` (guarded by GoCore.lock) is false until the
/// flow is open to the client, which follows the upstream dial.
private final class TCPFlowState {
    let flow: NEAppProxyTCPFlow
    let host: String
    let port: Int32
    var opened = false
    init(_ flow: NEAppProxyTCPFlow, host: String, port: Int32) {
        self.flow = flow
        self.host = host
        self.port = port
    }
}

/// Per-UDP-flow state. A transparent-proxy UDP flow's remote is learned from its
/// first datagram batch, so `remote` is nil until then and `opened` gates the
/// deferred Go open (gw_udp_open).
private final class UDPFlowState {
    let flow: NEAppProxyUDPFlow
    var remote: NWHostEndpoint?
    var opened = false
    init(_ flow: NEAppProxyUDPFlow) { self.flow = flow }
}

/// C callbacks handed to the Go core. Capture nothing so they can be `@convention(c)`.
private let goCoreWriteCallback: gw_write_cb = { flowID, buf, len in
    GoCore.shared.handleWrite(flowID: flowID, buf: buf, len: len)
}

private let goCoreUDPWriteCallback: gw_udp_write_cb = { flowID, buf, len in
    GoCore.shared.handleUDPWrite(flowID: flowID, buf: buf, len: len)
}

private let goCoreUDPWriteFromCallback: gw_udp_write_from_cb = { flowID, host, port, buf, len in
    GoCore.shared.handleUDPWriteFrom(flowID: flowID, host: host, port: port, buf: buf, len: len)
}

// One Logger per Go log category so each (core / profile / flow / data) can be
// streamed and filtered independently.
private let goCoreLoggers: [String: Logger] = {
    let sub = AppIdentifiers.networkExtension
    return [
        "core": Logger(subsystem: sub, category: "core"),
        "profile": Logger(subsystem: sub, category: "profile"),
        "flow": Logger(subsystem: sub, category: "flow"),
        "data": Logger(subsystem: sub, category: "data"),
    ]
}()

private let goCoreLogCallback: gw_log_cb = { category, msg in
    guard let msg else { return }
    let cat = category.map { String(cString: $0) } ?? "core"
    let logger = goCoreLoggers[cat] ?? GoCore.log
    let text = String(cString: msg)
    // Lifecycle (core) and identity (profile) are low-volume and the signal an
    // operator wants by default, so log them at .notice (shown by `log show`
    // without --info). flow is per-connection and data is verbose payload, so
    // keep those at .info — opt-in via --info / `just log`.
    switch cat {
    case "flow", "data":
        logger.info("\(text, privacy: .public)")
    default:
        logger.notice("\(text, privacy: .public)")
    }
}

private let goCoreCloseCallback: gw_close_cb = { flowID in
    GoCore.shared.handleClose(flowID: flowID)
}

private let goCoreOpenCallback: gw_open_cb = { flowID in
    GoCore.shared.handleOpenReady(flowID: flowID)
}

private let goCoreReadCallback: gw_read_cb = { flowID in
    GoCore.shared.handleReadReady(flowID: flowID)
}
