import Foundation
import os.log
import Security

// Sysext side of the fs XPC service (protocol GreywatchFsXPC, Shared/). The app
// is the client: it pushes the user's local layer (so the Go core can match
// process identity + path scope) and periodically drains the buffered fs
// frames, exactly like the app polls the NE extension for net events — but over
// XPC, since an ES extension has no NEProvider message channel.
final class FsXPCService: NSObject, GreywatchFsXPC {
    private static let log = Logger(subsystem: AppIdentifiers.endpointSecurityExtension, category: "xpc")

    /// The connected app's effective uid (from the kernel, not the message):
    /// a local-layer push is accepted only for this uid.
    private let peerUID: uid_t

    /// The connected process (the kernel's
    /// audit token, not the message): mutePath mutes and exempts this
    /// process, and only when it is the host app.
    private let peerToken: audit_token_t

    init(peerUID: uid_t, peerToken: audit_token_t) {
        self.peerUID = peerUID
        self.peerToken = peerToken
        super.init()
    }

    /// The host app's code requirement: Apple-anchored, our team and the
    /// app's signing id (the same build constants as the listener's team
    /// check; Debug and Release are signed by the same team).
    static let hostRequirement =
        "anchor apple generic "
        + "and certificate leaf[subject.OU] = \"\(AppIdentifiers.team)\" "
        + "and identifier \"\(AppIdentifiers.app)\""

    /// Whether the process with this audit token satisfies hostRequirement.
    static func isHostApp(_ token: audit_token_t) -> Bool {
        var tok = token
        let tokenData = Data(bytes: &tok, count: MemoryLayout<audit_token_t>.size)
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(
            nil, [kSecGuestAttributeAudit as String: tokenData] as CFDictionary, [], &code) == errSecSuccess,
            let code
        else { return false }
        var req: SecRequirement?
        guard SecRequirementCreateWithString(hostRequirement as CFString, [], &req) == errSecSuccess,
              let req
        else { return false }
        return SecCodeCheckValidity(code, [], req) == errSecSuccess
    }


    /// Drain the capture audit events.
    func drainAudit(reply: @escaping (Data) -> Void) {
        guard let cstr = gwfs_drain_audit() else {
            reply(Data())
            return
        }
        let data = Data(bytes: cstr, count: strlen(cstr))
        gwfs_free(cstr)
        reply(data)
    }

    /// Install the user's local layer and re-seed the tree.
    /// The Go core refuses a push whose uid is not the caller's.
    func setLocalLayer(_ blob: Data) {
        blob.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            gwfs_set_local_layer(peerUID, UnsafeMutablePointer(mutating: base), Int32(blob.count))
        }
    }

    /// Drain the buffered, seq-less fs frames as NDJSON (header line + frames).
    /// Empty when nothing is pending. Redelivers the same un-acked batch until
    /// ackEvents confirms it. The app stamps the durable seq and stores them
    /// (endpoint_fs_events_ingest).
    func drainEvents(reply: @escaping (Data) -> Void) {
        guard let cstr = gwfs_drain_events() else {
            reply(Data())
            return
        }
        let data = Data(bytes: cstr, count: strlen(cstr))
        gwfs_free(cstr)
        reply(data)
    }

    /// Confirm the drained batch was durably stored — the extension stops
    /// redelivering it. A stale/unknown drainID (no longer the pending batch)
    /// is a no-op in the Go core.
    func ackEvents(_ drainID: UInt64) {
        gwfs_ack_events(drainID)
    }

    /// The ES-client health (GWFS_* code) — 0 OK, 1 needs Full Disk Access, etc.
    func fsStatus(reply: @escaping (Int) -> Void) {
        reply(Int(gwfs_status()))
    }

    /// Mute the app's own process, so the store it writes for every captured
    /// event can't be captured in turn. Prefix is
    /// the caller's executable path; the mute is of the calling process (its
    /// audit token), not of every binary at that path, and only for the host
    /// app (hostRequirement). The extension then exempts that path with the
    /// app's team id and signing id from the local file rules.
    func mutePath(_ prefix: String) {
        guard Self.isHostApp(peerToken) else {
            Self.log.error("mute refused: the caller is not the host app")
            return
        }
        var token = peerToken
        let ok = withUnsafeMutableBytes(of: &token) { raw in
            prefix.withCString { exe in
                AppIdentifiers.team.withCString { team in
                    AppIdentifiers.app.withCString { sid in
                        gwfs_mute_host(UnsafeMutablePointer(mutating: exe), raw.baseAddress, Int32(raw.count),
                                       UnsafeMutablePointer(mutating: team), UnsafeMutablePointer(mutating: sid))
                    }
                }
            }
        }
        if ok == 0 {
            Self.log.error("mute failed for \(prefix, privacy: .public) (client not running?)")
        } else if ok == 2 {
            Self.log.log("mute of \(prefix, privacy: .public) waits for the client (no Full Disk Access yet)")
        } else {
            Self.log.log("muted \(prefix, privacy: .public)")
        }
    }

    /// Capture counters as JSON, with this process's CPU and memory as
    /// "proc".
    func fsStats(reply: @escaping (Data) -> Void) {
        var data = Data()
        if let cstr = gwfs_stats() {
            data = Data(bytes: cstr, count: strlen(cstr))
            gwfs_free(cstr)
        }
        reply(ProcessUsage.addSelfReport(to: data))
    }
}
