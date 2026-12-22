import Foundation
import os.log

/// Listener delegate: authenticates each incoming connection, then vends the
/// `CAInstaller` as the exported object. Every privileged operation is reachable
/// only through a connection that cleared `PeerAuth`.
final class XPCServer: NSObject, NSXPCListenerDelegate {
    private let log = Logger(subsystem: AppIdentifiers.helper, category: "xpc")

    func listener(_ listener: NSXPCListener,
                  shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // Gate the peer before wiring anything up. Phase 1 applies the supported
        // code-signing requirement (SR1); Phase 3 adds the independent
        // audit-token + SecCode + entitlement/flag checks (SR2).
        guard PeerAuth.gate(connection, log: log) else {
            log.error("rejected XPC connection: peer failed authentication")
            return false
        }

        connection.exportedInterface = NSXPCInterface(with: GreywatchHelperProtocol.self)
        connection.exportedObject = CAInstaller()
        connection.resume()
        return true
    }
}
