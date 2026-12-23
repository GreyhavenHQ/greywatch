import Foundation

/// XPC contract between the app (client) and the Endpoint Security system
/// extension (listener). The ES extension can't share the app-group container
/// and has no NEProvider message channel, so this is the seam the app uses to
/// (a) push the user's local layer (identity + path rules) and
/// (b) drain buffered, seq-less fs frames — the ES peer of how the app polls the
/// NE extension for net events.
@objc public protocol GreywatchFsXPC {

    /// Push the user's local layer (profile.Push JSON: uid,
    /// home, local-layer file or null). Unsigned; it only adds capture for that
    /// user's processes, and never selects a process on the AUTH client.
    func setLocalLayer(_ blob: Data)

    /// Drain the buffered capture audit events as NDJSON
    /// (empty when none). Includes counter deltas (kernel drops, buffer and
    /// tree overflow) since the previous drain.
    func drainAudit(reply: @escaping (Data) -> Void)

    /// Drain the buffered fs frames as NDJSON (empty when nothing pending): a
    /// {drain_id, incarnation} header line followed by the frames. The
    /// extension REDELIVERS the same un-acked batch unchanged on every call
    /// until ackEvents confirms it, so the app must ack only after it has
    /// durably stored the batch. The app stamps the durable seq and stores
    /// the frames.
    func drainEvents(reply: @escaping (Data) -> Void)

    /// Confirm the drained batch identified by drainID was durably stored;
    /// the extension redelivers an un-acked batch on the next drain. A stale
    /// drainID (e.g. a retransmitted ack after a new batch already started) is
    /// a no-op in the extension.
    func ackEvents(_ drainID: UInt64)

    /// Report the ES-client health as a GWFS_* status code: 0 OK, 1 needs Full
    /// Disk Access, 2 not entitled, 3 other error. Lets the app surface an
    /// actionable prompt when the extension is running but blocked (the common
    /// first-run case is missing FDA).
    func fsStatus(reply: @escaping (Int) -> Void)

    /// Mute a path subtree at the kernel boundary. The app calls this with its
    /// own app-group container on connect: the app writes every captured event
    /// into the store under that container, so without the mute a monitored
    /// process's own store writes would be captured and fed back in. The sysext
    /// runs as root and can't resolve the user's container path itself, so the
    /// app supplies it.
    func mutePath(_ prefix: String)

    /// Capture counters as a JSON object (see gwfs_stats): events seen, the drop
    /// reason breakdown (untracked / filtered / coalesced / overflow /
    /// truncated), and what's buffered. "All accesses including reads" only
    /// works if filtering holds, so this is how the app observes that it does.
    func fsStats(reply: @escaping (Data) -> Void)
}
