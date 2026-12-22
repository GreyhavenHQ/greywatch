import Foundation

/// Recovery from a proxy that is "connected" but takes no flows.
///
/// The fault (device log, 2026-12-21, macOS 26.5; reproduced on a VM with
/// scripts/ne-buffer-test): after a wake the kernel had no free network
/// buffers for a moment. One write of the extension to a flow got ENOMEM
/// in the framework, and the NetworkExtension framework then stopped its
/// flow director ("Aborting the director"). It told neither the provider
/// nor the session: the status stayed connected, the system kept sending
/// every new connection to the extension, and no connection got an answer
/// until the user quit the app.
///
/// The extension gets no error for this (tested on a device: no write and
/// no read handler gets one). So the app looks for proof that the extension
/// takes flows (`ProxyWatch`):
///   - the extension counts the flows it gets and reports the count in each
///     status reply. A count that goes up is proof;
///   - with no such proof the app connects to a probe address through the
///     proxy (`ProxyProbe`). The extension answers a probe in handleNewFlow
///     with no upstream connection. A probe that gets no answer means that
///     the extension takes no flows, whatever the cause.
/// After `ProxyProbe.failuresToRestart` probes with no answer the app starts
/// the proxy again (`ProxyRestartBudget`).
///
/// Dependency-free (Foundation only): compiled into the app, the extension
/// and the test bundle.
enum ProxyProbe {
    /// TEST-NET-1 (RFC 5737): no real host has this address, and it is not
    /// in the proxy's excluded networks, so the system sends the connection
    /// to the extension.
    static let host = "192.0.2.1"
    static let port: UInt16 = 9
    /// The shortest time (seconds) between an answered probe and the next
    /// one, and the time one probe waits for its answer. The answer needs no
    /// network, only the extension, and comes in milliseconds.
    static let interval: TimeInterval = 5
    static let timeout: TimeInterval = 2
    /// Probes in sequence with no answer before the app restarts the proxy:
    /// the extension took no flow for `failuresToRestart * timeout` seconds.
    /// More than one, because the extension can be slow for a moment after a
    /// wake, and a restart closes all connections through the proxy.
    static let failuresToRestart = 3
    /// A start with no proof at all: no probe got an answer and the flow
    /// count did not go up for this time (seconds). The proxy is then taken
    /// as stopped from its start (the app started again over a tunnel whose
    /// director was stopped).
    static let deadFromStart: TimeInterval = 30
    /// When the probes of a start never get an answer but the proxy works
    /// (the system does not send the app's connections to the extension, or
    /// the extension is older than the probe): after `quietAfter` such
    /// probes the app probes only at `quietInterval` (seconds).
    static let quietAfter = 5
    static let quietInterval: TimeInterval = 60

    /// True for the probe connection of the app itself. A connection of
    /// another program to the same address is relayed as any other.
    static func matches(host: String, port: Int32, signingID: String) -> Bool {
        port == Int32(Self.port) && signingID == AppIdentifiers.app && isProbeHost(host)
    }

    /// The probe address, also in the IPv6 form the system makes of it on a
    /// network with no IPv4 (NAT64, RFC 6052: the IPv4 address is the last 4
    /// bytes). Without this the extension relays the probe as a usual
    /// connection there, the probe gets no answer, and the app restarts a
    /// proxy that works.
    static func isProbeHost(_ host: String) -> Bool {
        if host == Self.host { return true }
        let bare = host.split(separator: "%").first.map(String.init) ?? host // no zone id
        var addr = in6_addr()
        guard inet_pton(AF_INET6, bare, &addr) == 1 else { return false }
        let bytes = withUnsafeBytes(of: addr) { Array($0) }
        return Array(bytes[12...]) == [192, 0, 2, 1]
    }

    enum Result {
        /// The extension answered.
        case answered
        /// No answer in `timeout`: the extension took the flow from nobody.
        case noAnswer
        /// The probe says nothing: no usable network path, or the connection
        /// failed at once (the system did not send it to the extension).
        case inconclusive
    }
}

/// Decides when the app probes the extension and when it restarts the proxy.
/// The app calls `check` for each status reply of the extension (every few
/// seconds) and `probeResult` for each probe.
///
/// A probe with no answer counts only after one probe of this start got an
/// answer (`armed`). If the probes can never get an answer (the system does
/// not send the app's connections to the extension), a proxy that works
/// must not restart. One case with no answered probe still restarts: the
/// extension reports a flow count, and that count never went up either
/// (`ProxyProbe.deadFromStart`).
struct ProxyWatch {
    enum Action: Equatable {
        case none
        /// Probe again at once: one probe got no answer.
        case probeAgain
        /// The extension takes no flows: start the proxy again.
        case restart
    }

    private(set) var armed = false
    private(set) var failures = 0
    /// Probes with no answer while not armed.
    private(set) var unprovenMisses = 0
    private var lastFlows: UInt64?
    private var lastProbe: Date?
    private var startedAt: Date?
    /// The flow count went up at least one time since the start.
    private var sawFlows = false

    /// `flows` is the extension's count of the flows it got since its start;
    /// nil if the status reply did not come or has no count (an extension
    /// older than this). True if the app must probe now.
    mutating func check(flows: UInt64?, now: Date) -> Bool {
        if startedAt == nil { startedAt = now }
        var advanced = false
        if let flows {
            if let last = lastFlows, flows > last { advanced = true }
            lastFlows = flows
        }
        if advanced { sawFlows = true }
        if armed, advanced {
            failures = 0 // the extension took a flow: it works
            return false
        }
        if failures > 0 { return true }
        let quiet = !armed && unprovenMisses >= ProxyProbe.quietAfter
        let interval = quiet ? ProxyProbe.quietInterval : ProxyProbe.interval
        if let last = lastProbe, now.timeIntervalSince(last) < interval { return false }
        return true
    }

    mutating func probeResult(_ result: ProxyProbe.Result, now: Date) -> Action {
        if startedAt == nil { startedAt = now }
        lastProbe = now
        switch result {
        case .answered:
            armed = true
            failures = 0
        case .inconclusive:
            break // neither good nor bad: keep the count
        case .noAnswer:
            guard armed else {
                unprovenMisses += 1
                // Stopped from its start: the extension counts flows (so it
                // has the probe), but it got none and answered no probe.
                if lastFlows != nil, !sawFlows,
                   unprovenMisses >= ProxyProbe.failuresToRestart,
                   let startedAt, now.timeIntervalSince(startedAt) >= ProxyProbe.deadFromStart {
                    reset()
                    return .restart
                }
                break
            }
            failures += 1
            if failures >= ProxyProbe.failuresToRestart {
                reset()
                return .restart
            }
            return .probeAgain
        }
        return .none
    }

    /// For a new start of the proxy.
    mutating func reset() {
        self = ProxyWatch()
    }
}

/// Limits the automatic restarts, so that a proxy that fails again each time
/// does not restart without end: each restart closes all connections that go
/// through the proxy.
struct ProxyRestartBudget {
    static let limit = 3
    static let window: TimeInterval = 600

    private var restarts: [Date] = []

    /// True if one more restart is permitted at `now`, and records it.
    mutating func take(now: Date) -> Bool {
        restarts.removeAll { now.timeIntervalSince($0) >= Self.window }
        guard restarts.count < Self.limit else { return false }
        restarts.append(now)
        return true
    }

    /// Seconds from `now` until `take` permits a restart again; 0 if it
    /// permits one now.
    func wait(now: Date) -> TimeInterval {
        let live = restarts.filter { now.timeIntervalSince($0) < Self.window }
        guard live.count >= Self.limit, let oldest = live.min() else { return 0 }
        return max(0, Self.window - now.timeIntervalSince(oldest))
    }
}

enum ProxyHealth {
    /// Domain, code and underlying errors of a flow error, for the log.
    static func describe(_ error: Error) -> String {
        var parts: [String] = []
        var next: NSError? = error as NSError
        while let e = next, parts.count < 4 {
            parts.append("\(e.domain) \(e.code)")
            next = e.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return parts.joined(separator: " <- ") + " (\(error.localizedDescription))"
    }
}
