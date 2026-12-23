import Foundation

/// Typed IPC between the app and the network extension — the one runtime link
/// between them. A root system extension shares no writable container, keychain,
/// or socket with the user app (macOS TCC denies the app-group container
/// outright), so everything flows over NEProvider's message channel
/// (`sendProviderMessage` ⇄ `handleAppMessage`).
///
/// Both directions are tagged unions. The wire format is whatever `Codable`
/// synthesizes — that's fine because both ends compile *this same file*, so
/// encode/decode are symmetric by construction. Shared via the `Shared` target
/// membership; keep it dependency-free.
enum HostMessage: Codable, Equatable {

    /// Hand the extension the app-minted MITM CA (cert + key PEM) in memory. The
    /// app owns the key (keychain); the extension never persists it.
    case setMITMCA(cert: String, key: String)

    /// Turn TLS interception on/off. The app sends `true` only once the CA's
    /// trust is installed, else forged leaves wouldn't validate.
    case enableMITM(Bool)


    /// The user's local layer (profile.Push JSON: uid, home,
    /// local-layer file or null). Unsigned: it is the user's own, and it only
    /// adds capture for that user's processes.
    case setLocalLayer(Data)


    /// Turn key-log recording on or off.
    /// On, the extension records the raw TLS bytes of pass-through flows the
    /// local layer wants bodies for; the app decrypts them with the key log.
    case setKeylog(Bool)

    /// Test only: while on, the extension gives the app's health probes no
    /// answer (ProxyHealth.swift), as if it took no flows. The app must then
    /// restart the proxy. Sent only by a debug build of the app; a release
    /// build of the extension ignores it.
    case holdProbes(Bool)

    /// Drain the extension's batches and read the real interception state.
    /// Reply: `.status`.
    case poll
}

/// The extension's reply to a `HostMessage`. The extension can't initiate, so
/// this only ever answers a request.
enum ProviderReply: Codable, Equatable {
    /// Answer to `.poll`: the real interception state, the NDJSON batch of
    /// per-connection net events, and the NDJSON batch of decrypted HTTP
    /// transactions (both seq-less; the app stamps the durable seq and stores
    /// them). The extension owns neither the store nor the seqs because it
    /// can't write the app-group container.
    /// `tlsChunks` is optional so a reply from an older extension
    /// (no such key) still decodes: a failed decode would lose the
    /// batches the extension already drained.
    /// `usage` (optional for the same reason) is the
    /// extension's own CPU and memory, ProcessUsage.selfReport().
    /// `flows` (optional for the same reason) is the count of the flows the
    /// extension got since its start, without the app's probes
    /// (ProxyHealth.swift): a count that goes up shows that it takes flows.
    case status(mitmRunning: Bool, netEvents: Data, httpTxns: Data, audit: Data, tlsChunks: Data?, usage: Data?, flows: UInt64?)

    /// Acknowledgement for a fire-and-forget message.
    case ack
}

extension HostMessage {
    func encoded() -> Data { (try? JSONEncoder().encode(self)) ?? Data() }
    init?(data: Data) {
        guard let m = try? JSONDecoder().decode(HostMessage.self, from: data) else { return nil }
        self = m
    }
}

extension ProviderReply {
    func encoded() -> Data { (try? JSONEncoder().encode(self)) ?? Data() }
    init?(data: Data) {
        guard let r = try? JSONDecoder().decode(ProviderReply.self, from: data) else { return nil }
        self = r
    }
}
