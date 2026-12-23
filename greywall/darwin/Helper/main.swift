import Foundation
import os.log

// GreywatchHelper: a root LaunchDaemon launched on demand (via the plist's
// `MachServices`) when the app connects. It does the one privileged step the
// user app can't — add the MITM CA cert to the System keychain — and nothing
// more. Trust stays in the app behind a Touch ID prompt (see HelperProtocol.swift).

private let log = Logger(subsystem: AppIdentifiers.helper, category: "main")

// Held for the process lifetime — the listener retains neither.
private let server = XPCServer()
private let listener = NSXPCListener(machServiceName: AppIdentifiers.helperMachService)
listener.delegate = server

// launchd sends SIGTERM under resource pressure and on bootout; exit cleanly so
// it can relaunch us on the next connection. Ignore the default disposition and
// handle it on the main queue.
signal(SIGTERM, SIG_IGN)
private let sigterm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
sigterm.setEventHandler {
    log.notice("received SIGTERM — exiting")
    exit(0)
}
sigterm.resume()

log.notice("helper starting; listening on \(AppIdentifiers.helperMachService, privacy: .public)")
listener.resume()
dispatchMain()
