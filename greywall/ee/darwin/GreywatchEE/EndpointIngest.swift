import Foundation
import os.log

/// Swift facade over the libgreywatchendpoint c-archive: the local store, its
/// API for the desktop app, and the ingest of what the two extensions drain.
enum EndpointIngest {
    /// Register the endpoint's host callbacks. Call once at startup: routes Go
    /// log lines into unified logging (else they go to stderr, which a GUI app
    /// launched via `open` drops).
    static func installCallbacks() {
        endpoint_set_log_cb(endpointLogCallback)
        endpoint_set_layer_changed_cb(endpointLayerChangedCallback)
        endpoint_set_local_unlock_cb(localUnlockCallback)
        endpoint_set_local_confirm_cb(localConfirmCallback)
        endpoint_set_settings_changed_cb(settingsChangedCallback)
    }

    /// Open the local store and start its writer.
    /// Every drained frame is written here. Returns an error message, or nil
    /// on success.
    static func startLocalStore(storeDir: String, publicKey: Data) -> String? {
        storeDir.withCString { d in
            publicKey.withUnsafeBytes { (p: UnsafeRawBufferPointer) -> String? in
                let k = UnsafeMutablePointer(mutating: p.bindMemory(to: UInt8.self).baseAddress)
                guard let err = endpoint_local_start(UnsafeMutablePointer(mutating: d),
                                                     k, Int32(p.count)) else { return nil }
                defer { endpoint_free(err) }
                return String(cString: err)
            }
        }
    }

    static func writeLocalRecovery(storeDir: String, privateKey: Data, code: String) -> String? {
        privateKey.withUnsafeBytes { (p: UnsafeRawBufferPointer) -> String? in
            let k = UnsafeMutablePointer(mutating: p.bindMemory(to: UInt8.self).baseAddress)
            let d = strdup(storeDir), c = strdup(code)
            defer { free(d); if let c { memset(c, 0, strlen(c)) }; free(c) }
            guard let err = endpoint_local_recovery_write(d, k, Int32(p.count), c) else { return nil }
            defer { endpoint_free(err) }
            return String(cString: err)
        }
    }

    static func localRecoveryExists(storeDir: String) -> Bool {
        storeDir.withCString { endpoint_local_recovery_exists(UnsafeMutablePointer(mutating: $0)) == 1 }
    }

    /// The private key, empty Data for a wrong code, nil for another error.
    static func openLocalRecovery(storeDir: String, code: String) -> Data? {
        var out = [UInt8](repeating: 0, count: 64)
        defer { out.withUnsafeMutableBytes { _ = memset($0.baseAddress, 0, $0.count) } }
        let d = strdup(storeDir), c = strdup(code)
        defer { free(d); if let c { memset(c, 0, strlen(c)) }; free(c) }
        let n = endpoint_local_recovery_open(d, c, &out, Int32(out.count))
        if n < 0 { return nil }
        return Data(out[0..<Int(n)])
    }

    static func retireLocalRecovery(storeDir: String) -> String? {
        storeDir.withCString { d in
            guard let err = endpoint_local_recovery_retire(UnsafeMutablePointer(mutating: d)) else { return nil }
            defer { endpoint_free(err) }
            return String(cString: err)
        }
    }

    /// The key-log tier: apply the stored switch. Returns the key
    /// file path when on, nil when off.
    static func keylogApply() -> String? {
        guard let p = endpoint_keylog_apply() else { return nil }
        defer { endpoint_free(p) }
        return String(cString: p)
    }

    /// The stored switch for the session's certificate variables. False until the store is open.
    static func caEnvSession() -> Bool { endpoint_ca_env_session() == 1 }

    /// Tell the local API what RuntimeCAEnv did with that switch.
    /// `detail` names the variables that hold another value (state `.other`).
    static func caEnvReport(_ state: RuntimeCAEnv.State, detail: String = "") {
        detail.withCString { endpoint_ca_env_report(state.rawValue, UnsafeMutablePointer(mutating: $0)) }
    }

    /// The key file path, whether the switch is on or off.
    static func keylogPath() -> String? {
        guard let p = endpoint_keylog_path() else { return nil }
        defer { endpoint_free(p) }
        return String(cString: p)
    }

    /// Hand the extension's recorded TLS chunks to the key-log collector.
    static func ingestTLSChunks(_ ndjson: Data) {
        ndjson.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            endpoint_tls_chunks_ingest(UnsafeMutablePointer(mutating: base), Int32(raw.count))
        }
    }

    /// Hand an extension's drained audit events to the local store.
    static func ingestAudit(_ ndjson: Data) {
        guard !ndjson.isEmpty else { return }
        ndjson.withUnsafeBytes { raw in
            if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                endpoint_audit_ingest(UnsafeMutablePointer(mutating: base), Int32(ndjson.count))
            }
        }
    }

    /// An extension's CPU and memory report
    /// (ProcessUsage.selfReport) for the local API's usage.get.
    static func ingestExtUsage(_ name: String, _ json: Data) {
        guard !json.isEmpty else { return }
        name.withCString { cname in
            json.withUnsafeBytes { raw in
                if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                    endpoint_ext_usage(UnsafeMutablePointer(mutating: cname), UnsafeMutablePointer(mutating: base), Int32(json.count))
                }
            }
        }
    }

    /// Flush and close the local store (app quit). The local API goes first.
    static func stopLocalStore() {
        endpoint_api_stop()
        endpoint_local_stop()
    }

    /// Start the local API the desktop app uses.
    /// Returns an error message, or nil on success.
    static func startLocalAPI() -> String? {
        guard let err = endpoint_api_start() else { return nil }
        defer { endpoint_free(err) }
        return String(cString: err)
    }

    /// Hand the extension's drained, seq-less net-event frames (NDJSON) to the
    /// endpoint, which stamps the durable seq and stores them.
    static func ingestNetEvents(_ ndjson: Data) {
        guard !ndjson.isEmpty else { return }
        ndjson.withUnsafeBytes { raw in
            if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                endpoint_net_events_ingest(UnsafeMutablePointer(mutating: base), Int32(ndjson.count))
            }
        }
    }

    /// Hand the ES extension's drained batch (drain header + seq-less fs
    /// frames, NDJSON) to the endpoint, which strips the header, dedupes
    /// against its persisted watermark, and (if new) stamps the durable seq
    /// and stores the frames. Returns whether the batch is now durably
    /// accounted for (either just stored, or recognized as an already-stored
    /// redelivery) — the bridge only sends `ackEvents` when this is true, so
    /// a failure leaves the batch pending and the extension keeps
    /// redelivering it. Always false before the store is open.
    @discardableResult
    static func ingestFsEvents(_ ndjson: Data) -> Bool {
        guard !ndjson.isEmpty else { return false }
        return ndjson.withUnsafeBytes { raw -> Bool in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
            return endpoint_fs_events_ingest(UnsafeMutablePointer(mutating: base), Int32(ndjson.count)) == 1
        }
    }

    /// Hand the extension's drained, seq-less HTTP-transaction frames (NDJSON) to
    /// the endpoint, which stamps the durable seq and stores them.
    static func ingestHTTPTxns(_ ndjson: Data) {
        guard !ndjson.isEmpty else { return }
        ndjson.withUnsafeBytes { raw in
            if let base = raw.bindMemory(to: UInt8.self).baseAddress {
                endpoint_http_txns_ingest(UnsafeMutablePointer(mutating: base), Int32(ndjson.count))
            }
        }
    }

}

/// C callback handed to the endpoint. Captures nothing so it can be @convention(c).
/// Logged at .notice (default level), so it shows in `log show` without --info.
private let endpointLogCallback: gw_endpoint_log_cb = { msg in
    guard let msg else { return }
    AppState.log.notice("endpoint: \(String(cString: msg), privacy: .public)")
}

/// C callback: the desktop app changed the local layer through the local API;
/// push it to both extensions.
private let endpointLayerChangedCallback: gw_endpoint_layer_cb = {
    Task { @MainActor in LocalLayer.repush() }
}

/// C callback: the local API needs sealed content. Runs Touch ID / the login
/// password (blocking a Go thread, never the main thread) and copies the
/// store's private key into out. Returns its length, or -1.
private let localUnlockCallback: gw_local_unlock_cb = { out, cap in
    guard let out, var reply = StoreKey.unlockReply(reason: "show captured conversations and request bodies") else { return -1 }
    defer { reply.resetBytes(in: 0..<reply.count) }
    guard reply.count <= Int(cap) else { return -1 }
    reply.copyBytes(to: out, count: reply.count)
    return Int32(reply.count)
}

/// C callback: the local API needs the user to confirm a change of the
/// profiles, file rules, body capture or settings. Runs
/// Touch ID / the login password, blocking a Go thread (never the main
/// thread). Returns 1 when the user confirmed.
private let localConfirmCallback: gw_local_confirm_cb = { reason in
    guard let reason else { return 0 }
    return StoreKey.confirm(reason: String(cString: reason)) ? 1 : 0
}

/// C callback: the desktop app changed the key-log switch or the
/// certificate-variables switch.
private let settingsChangedCallback: gw_settings_changed_cb = {
    KeylogEnv.apply()
    RuntimeCAEnv.settingsChanged()
}
