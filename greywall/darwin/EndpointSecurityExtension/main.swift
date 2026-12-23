import Foundation
import os.log

// Entry point for the Endpoint Security system extension. Unlike the NE proxy
// (which hands off to NEProvider.startSystemExtensionMode), an ES extension is a
// plain executable: it brings up the es_new_client via the Go core, exposes an
// XPC service the app connects to (push the local layer for matching; drain
// buffered fs frames), and runs the main dispatch loop.
//
// The heavy lifting — es_new_client, event subscription, process-tree scoping,
// path filtering, and NDJSON buffering — lives in the Go core (esfcore,
// libgreywatchesfs). This shim only starts it and bridges XPC.

let log = Logger(subsystem: AppIdentifiers.endpointSecurityExtension, category: "main")

// Start the ES client. gwfs_start returns a GWFS_* status; the process stays
// alive regardless (the XPC listener still serves so the app can read the status
// and, e.g., prompt for Full Disk Access) rather than crashing. While FDA is
// missing the Go core tries the start again each 2 s (macOS does not always
// restart the extension on the grant), so the status becomes OK by itself.
switch gwfs_start() {
case GWFS_OK:
    log.log("endpoint-security client started")
case GWFS_NEEDS_FULL_DISK_ACCESS:
    log.error("es_new_client denied: needs Full Disk Access")
case GWFS_NOT_ENTITLED:
    log.error("es_new_client denied: not entitled")
default:
    log.error("es_new_client failed")
}

// XPC listener on the Mach service declared in Info.plist
// (NSEndpointSecurityMachServiceName). The delegate vends the service object
// that pushes the local layer + drains events into/out of the Go core.
final class ListenerDelegate: NSObject, NSXPCListenerDelegate {
    /// Only our own team's signed code may drive this service. It is the control
    /// plane of a ROOT Endpoint Security client registered in the system
    /// bootstrap, so without this check any local process could connect and
    /// either blind monitoring (push an empty local layer, or point home
    /// expansion at a bogus directory) or siphon the path stream by polling
    /// drainEvents — the paths monitored programs touch, which the threat model
    /// calls the larger disclosure surface. The net path never had this exposure
    /// because it rides the OS-mediated NEProvider channel.
    ///
    /// "anchor apple generic" pins the chain to Apple's roots, so the leaf OU
    /// (our Team ID) cannot be spoofed by a self-signed binary.
    private static let requirement =
        "anchor apple generic and certificate leaf[subject.OU] = \"\(AppIdentifiers.team)\""

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection conn: NSXPCConnection) -> Bool {
        do {
            try conn.setCodeSigningRequirement(Self.requirement)
        } catch {
            // Refuse rather than fall back to an unauthenticated connection.
            log.error("rejected xpc connection: \(error.localizedDescription, privacy: .public)")
            return false
        }
        conn.exportedInterface = NSXPCInterface(with: GreywatchFsXPC.self)
        // The caller's uid binds its local-layer pushes;
        // its audit token identifies the host app.
        conn.exportedObject = FsXPCService(peerUID: conn.effectiveUserIdentifier, peerToken: conn.auditToken)
        conn.resume()
        return true
    }
}

let delegate = ListenerDelegate()
let listener = NSXPCListener(machServiceName: AppIdentifiers.esfMachService)
listener.delegate = delegate
listener.resume()
log.log("xpc listener up on \(AppIdentifiers.esfMachService, privacy: .public)")

dispatchMain()
