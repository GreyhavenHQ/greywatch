import Foundation
import os.log

/// App-side XPC client for the Endpoint Security extension. Connects to the
/// sysext's Mach service, pushes the rules, and drains buffered fs frames on
/// a timer, handing each batch to the endpoint c-archive
/// (EndpointIngest.ingestFsEvents) which stamps the durable seq and stores
/// them. This bridge only moves frames from the sysext to the endpoint.
@MainActor
final class EndpointSecurityBridge {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "esf-bridge")

    /// How often to pull buffered frames from the extension. The sysext caps its
    /// own buffer and drops oldest on overflow, so a modest cadence bounds memory
    /// without a per-event round-trip.
    private static let drainInterval: TimeInterval = 1.0

    /// How often to log the capture counters. Far slower than the drain: this is
    /// an operational signal (is filtering holding? are we overflowing?), not a
    /// per-batch metric.
    private static let statsInterval: TimeInterval = 60.0

    private var connection: NSXPCConnection?
    private var timer: Timer?
    private var lastStatsLog = Date.distantPast

    /// Called with the ES-client status (a GWFS_* code) each poll, so the manager
    /// can reflect a running-but-blocked extension (e.g. missing Full Disk Access).
    var onStatus: ((Int) -> Void)?

    func start() {
        connect()
        timer = Timer.scheduledTimer(withTimeInterval: Self.drainInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.pollStatus()
                self?.drain()
                self?.drainAudit()
                self?.pollStats()
            }
        }
        Self.log.log("es bridge started")
    }

    private func pollStatus() {
        proxy()?.fsStatus { [weak self] code in
            Task { @MainActor in self?.onStatus?(code) }
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        connection?.invalidate()
        connection = nil
    }

    /// Push the local layer now (it is also sent on every
    /// reconnect from LocalLayer.pushBlob).
    func setLocalLayer(_ blob: Data) {
        proxy()?.setLocalLayer(blob)
    }


    private func connect() {
        // .privileged: the ES system extension runs as root in the system Mach
        // bootstrap; a user app must look the service up there, not in its own
        // domain, or the connection silently never establishes.
        let conn = NSXPCConnection(machServiceName: AppIdentifiers.esfMachService, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: GreywatchFsXPC.self)
        conn.invalidationHandler = { Self.log.log("es xpc connection invalidated") }
        conn.interruptionHandler = { Self.log.log("es xpc connection interrupted") }
        conn.resume()
        connection = conn
        // The mute first. Messages of one
        // connection arrive in order, so the extension knows the host app
        // before the layer that may deny its state folder to everyone else.
        muteOwnContainer()
        // The user's local layer rides the same (re)connect.
        if let layer = LocalLayer.pushBlob() { proxy()?.setLocalLayer(layer) }
    }

    /// Mute our own process in the extension. The app appends every captured
    /// event to the local store; if a monitored process tree covers the app
    /// itself, those writes would be captured and stored again.
    /// Re-sent on every (re)connect — mutes live on the ES client, which is
    /// recreated when the extension restarts.
    ///
    /// The mute is ES_MUTE_PATH_TYPE_PREFIX, which
    /// matches the acting process's executable, so it must name our executable,
    /// not the app-group container (that mute matched nothing). A target-path
    /// mute of the container would also hide every other process that reads or
    /// deletes the local store.
    /// The extension mutes this process by its
    /// audit token and exempts it from the local file rules only when it is
    /// the signed host app; the path is the executable it reports for it.
    private func muteOwnContainer() {
        guard let exe = Bundle.main.executablePath else {
            Self.log.error("no executable path; cannot mute own writes")
            return
        }
        proxy()?.mutePath(exe)
    }

    /// Read the capture counters each poll: their "proc" is the extension's
    /// CPU and memory. Log the counters at a slow cadence: the
    /// drop breakdown is how an operator sees whether path filters are
    /// containing read volume and whether the extension is losing events to
    /// buffer overflow.
    private func pollStats() {
        proxy()?.fsStats { [weak self] data in
            guard !data.isEmpty else { return }
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let proc = obj["proc"],
               let usage = try? JSONSerialization.data(withJSONObject: proc) {
                EndpointIngest.ingestExtUsage(ProcessUsage.fileExtension, usage)
            }
            Task { @MainActor in self?.logStatsIfDue(data) }
        }
    }

    private func logStatsIfDue(_ data: Data) {
        guard Date().timeIntervalSince(lastStatsLog) >= Self.statsInterval else { return }
        lastStatsLog = Date()
        guard let json = String(data: data, encoding: .utf8) else { return }
        Self.log.log("fs capture stats \(json, privacy: .public)")
    }

    private func proxy() -> GreywatchFsXPC? {
        connection?.remoteObjectProxyWithErrorHandler { err in
            Self.log.error("es xpc error: \(err.localizedDescription, privacy: .public)")
        } as? GreywatchFsXPC
    }

    /// Pull the extension's capture audit events.
    private func drainAudit() {
        proxy()?.drainAudit { data in
            EndpointIngest.ingestAudit(data)
        }
    }

    private func drain() {
        proxy()?.drainEvents { [weak self] data in
            guard !data.isEmpty else { return }
            // First line is the {drain_id, incarnation} header; the endpoint
            // dedupes redelivered batches by it, so ingest ALL bytes, then ack
            // only once ingest durably stores them — an un-acked batch keeps
            // redelivering, which is the point (at-least-once).
            //
            // A missing/malformed header means extension/app VERSION SKEW (an
            // old extension that predates the drain-header protocol) rather
            // than corruption worth discarding: EndpointIngest.ingestFsEvents
            // tolerates a headerless batch and stores it anyway (at-most-once,
            // since there's no drain_id to dedupe a redelivery against or to
            // ack). So this INGESTS UNCONDITIONALLY and only SKIPS THE ACK when
            // there's no header — it must never just drop the batch, which is
            // what used to happen here and silently discarded every batch from
            // an old extension instead of degrading gracefully. (The opposite
            // skew — a new extension talking to an old app with no ack/ingest
            // support at all — has no fix on this side; see fsevents_darwin.go.)
            let header = Self.parseDrainHeader(data)
            if header == nil {
                Self.log.error("drained batch missing/malformed header; ingesting as legacy, no ack")
            }
            let ok = EndpointIngest.ingestFsEvents(data)
            if ok, let header {
                Task { @MainActor in self?.proxy()?.ackEvents(header.drainID) }
            }
        }
    }

    /// The {drain_id, incarnation} header line the extension prepends to every
    /// drained batch (see esfcore's drainBatch). Only drainID is needed here;
    /// incarnation is opaque to the bridge and is forwarded as part of `data`
    /// to the endpoint, which does the actual dedupe.
    private struct DrainHeader: Decodable {
        let drainID: UInt64

        private enum CodingKeys: String, CodingKey {
            case drainID = "drain_id"
        }
    }

    /// Decode the first line of a drained batch as the drain header. nil if
    /// there's no newline (malformed) or the line isn't valid JSON.
    private static func parseDrainHeader(_ data: Data) -> DrainHeader? {
        guard let nl = data.firstIndex(of: 0x0A) else { return nil }
        return try? JSONDecoder().decode(DrainHeader.self, from: data[data.startIndex..<nl])
    }
}
