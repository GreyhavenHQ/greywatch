import AppKit
import Foundation

// `ca-set-trust`: mint the MITM CA if needed, have the privileged helper add it to
// the System keychain (root, silent), then set admin trust (Touch ID). Reuses the
// app's MitmCA + MitmTrust so the CA + trust are identical to the app-driven path;
// the CA key lands in the shared keychain-access-group and the cert in the shared
// app-group container, so the main app adopts both. Requires the helper to be
// installed (the postinstall does this) and to accept the launcher's signature
// (PeerAuth allows the launcher bundle id).
//
// Exit: 0 ok, 2 user cancelled the trust prompt, 1 other error.
func runCaSetTrust() -> Never {
    guard let container = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier: AppIdentifiers.appGroup) else {
        print("ca-set-trust: no app-group container")
        exit(1)
    }
    let stateDir = container.appendingPathComponent("data", isDirectory: true).path

    // Mint/load the CA (writes the public cert into the shared container).
    guard MitmCA.ensure(stateDir: stateDir) != nil else {
        print("ca-set-trust: could not prepare the CA")
        exit(1)
    }

    // The trust step raises a SecurityAgent dialog (Touch ID). This is a headless
    // --install-step run with no GUI, so unless we become the active app the dialog
    // opens *behind* the installer window and the user has to hunt for it. Promote
    // to an accessory app (no Dock icon) and run the main run loop so the activation
    // takes effect and the dialog comes to the front; run the blocking trust call
    // off-main, then stop the loop. activate() needs the loop running, so it (and
    // the work) are kicked off once run() has started.
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)

    var failure: Error?
    DispatchQueue.main.async {
        app.activate(ignoringOtherApps: true)
        Task {
            do { _ = try await MitmTrust.sync(stateDir: stateDir) }
            catch { failure = error }
            await MainActor.run {
                app.stop(nil)
                // stop() only takes effect after the next event — wake an idle loop.
                let wake = NSEvent.otherEvent(
                    with: .applicationDefined, location: .zero, modifierFlags: [],
                    timestamp: 0, windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0)
                if let wake { app.postEvent(wake, atStart: true) }
            }
        }
    }
    app.run()

    if let failure {
        if case MitmTrust.TrustError.cancelled = failure { exit(2) }
        print("ca-set-trust: \(failure)")
        exit(1)
    }
    exit(0)
}

/// `ca-check`: exit 0 if the CA is already in the keychain and trusted, else 2.
/// Lets the installer's TrustCert pane skip when there's nothing to do.
func runCaCheck() -> Never {
    guard let container = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier: AppIdentifiers.appGroup) else {
        exit(2)
    }
    let stateDir = container.appendingPathComponent("data", isDirectory: true).path
    exit(MitmTrust.isInstalled(stateDir: stateDir) ? 0 : 2)
}
