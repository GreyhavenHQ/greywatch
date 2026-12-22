import Foundation
import os.log

/// The key-log switch for the
/// user's launchd session. On: `SSLKEYLOGFILE` (Chrome, Firefox; not most
/// Electron apps) and `NODE_OPTIONS=--tls-keylog=…` (Node) point at the key file the
/// host reads and empties, and the NE records pass-through flows. Off: the
/// variables go (only when they are ours) and the file is deleted. Apps pick
/// the change up when they next start. App quit: `suspend` (the host stops
/// reading the file, so keys must not pile up).
enum KeylogEnv {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "keylog")
    private static let queue = DispatchQueue(label: "\(AppIdentifiers.app).keylog")

    /// Apply the stored switch. Safe from any thread.
    static func apply() {
        queue.async {
            if let path = EndpointIngest.keylogApply() {
                let ssl = getenv("SSLKEYLOGFILE")
                if !ssl.isEmpty && ssl != path {
                    log.notice("SSLKEYLOGFILE pointed at another file; Greywatch's key file replaces it")
                }
                launchctl(["setenv", "SSLKEYLOGFILE", path])
                // NODE_OPTIONS is shared: set it only when it is unset or
                // exactly ours, and never with a path Node would split on
                // whitespace.
                let node = getenv("NODE_OPTIONS")
                if path.contains(where: { $0.isWhitespace }) {
                    log.error("key file path has whitespace; Node apps are not covered")
                } else if node.isEmpty || node == nodeOptions(path) {
                    launchctl(["setenv", "NODE_OPTIONS", nodeOptions(path)])
                } else {
                    log.notice("NODE_OPTIONS is set by someone else; Node apps are not covered")
                }
                ProxyManager.setKeylog(true)
                log.log("key log on")
            } else {
                ProxyManager.setKeylog(false)
                unsetOurs()
                log.log("key log off")
            }
        }
    }

    /// App quit: unset our session variables (the host deletes the key file
    /// as the store closes). Synchronous, so it finishes before the exit.
    static func suspend() {
        queue.sync { unsetOurs() }
    }

    private static func nodeOptions(_ path: String) -> String { "--tls-keylog=\(path)" }

    /// Unset SSLKEYLOGFILE and NODE_OPTIONS only when they hold exactly what
    /// we set: a user's own values (Wireshark, Node flags) stay.
    private static func unsetOurs() {
        guard let path = EndpointIngest.keylogPath() else { return }
        if getenv("SSLKEYLOGFILE") == path {
            launchctl(["unsetenv", "SSLKEYLOGFILE"])
        }
        if getenv("NODE_OPTIONS") == nodeOptions(path) {
            launchctl(["unsetenv", "NODE_OPTIONS"])
        }
    }

    private static func getenv(_ name: String) -> String {
        let p = Process()
        let out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["getenv", name]
        p.standardOutput = out
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            return ""
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func launchctl(_ args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            log.error("launchctl \(args.first ?? "", privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }
}
