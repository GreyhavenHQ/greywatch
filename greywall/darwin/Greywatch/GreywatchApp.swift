import AppKit
import SwiftUI

/// Program entry. Handle the headless entry point before any GUI starts —
/// `--install-step` (one operation, run by the installer's Setup section; it
/// always exits) — then launch the app.
@main
enum AppMain {
    static func main() {
        InstallStep.handleIfRequested() // exits if an install step was requested
        // A login agent that an earlier version installed starts the app with
        // this flag at each login. The installer removes that agent; until
        // then such a start does nothing.
        if CommandLine.arguments.contains("--headless-setup") { exit(0) }
        GreywatchApp.main()
    }
}

struct GreywatchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        MenuBarExtra {
            DashboardView(manager: appDelegate.manager, esf: appDelegate.esfManager)
        } label: {
            MenuBarLabel(manager: appDelegate.manager, esf: appDelegate.esfManager)
        }
        .menuBarExtraStyle(.window)
    }

}

/// The menu bar icon. A separate view so it observes the manager and updates as
/// the proxy state changes.
private struct MenuBarLabel: View {
    @ObservedObject var manager: ProxyManager
    @ObservedObject var esf: EndpointSecurityManager

    var body: some View {
        Image(systemName: esf.needsAttention
            ? "exclamationmark.shield" : manager.iconName)
    }
}

/// Ties the proxy lifetime to the app: start it on launch, stop it on quit.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let manager = ProxyManager()
    let esfManager = EndpointSecurityManager()

    func applicationDidFinishLaunching(_ notification: Notification) {
        EndpointIngest.installCallbacks()
        // The "Restart Now" button of the proxy's "off" notification.
        // Only for a proxy that failed, as "Restart Proxy" in the menu: a
        // second start while one runs can stop the first.
        ProxyNotifier.onRestart = { [manager] in
            if manager.failureMessage != nil { manager.start() }
        }
        // At the start, not at the first fault: a prompt that nobody answers
        // then would lose the notification about that fault. It also sets
        // the delegate, before anything can wait: a click on a notification
        // that launched the app is delivered to the delegate set here.
        ProxyNotifier.askPermission()
        // Launched by the installer's Setup section (`--wait-for-installer=<pid>`)?
        // Wait for the installer to exit before starting, so our own sysext/proxy
        // bring-up doesn't race the launcher's. Off the main thread; resume on main.
        if let pid = Self.installerPID() {
            DispatchQueue.global(qos: .userInitiated).async {
                Self.waitForExit(pid: pid, timeout: 60)
                DispatchQueue.main.async {
                    NSApp.activate(ignoringOtherApps: true)
                    self.beginStartup()
                    LocalLayer.openDesktopApp()
                }
            }
            return
        }
        beginStartup()
        // One macOS app: the user opened Greywatch, so the
        // window opens with the host. Not at a start with no user action.
        if Self.launchedByUser() { LocalLayer.openDesktopApp() }
    }

    /// A second open of the running app (Finder, Launchpad, Spotlight, the
    /// Dock): the host has no window of its own, so the desktop app opens
    /// or comes to the front.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        LocalLayer.openDesktopApp()
        return false
    }

    /// False for a start that no user asked for: a launch as a login item.
    private static func launchedByUser() -> Bool {
        if let event = NSAppleEventManager.shared().currentAppleEvent,
           event.eventID == kAEOpenApplication,
           event.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        {
            return false
        }
        return true
    }

    private func beginStartup() {
        // The local store comes up first, so the first
        // drained frames have somewhere to go.
        LocalLayer.startStore()
        manager.start()
        // Bring up filesystem monitoring alongside the proxy. Independent of the
        // tunnel — it activates its own ES system extension and drains fs events.
        esfManager.start()
    }

    /// Parse `--wait-for-installer=<pid>` from the launch arguments.
    private nonisolated static func installerPID() -> pid_t? {
        let prefix = "--wait-for-installer="
        for arg in CommandLine.arguments where arg.hasPrefix(prefix) {
            if let pid = pid_t(arg.dropFirst(prefix.count)) { return pid }
        }
        return nil
    }

    /// Block (caller is off-main) until `pid` exits or `timeout` seconds pass.
    private nonisolated static func waitForExit(pid: pid_t, timeout: TimeInterval) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if kill(pid, 0) != 0 { return } // gone (ESRCH) or not ours
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        // The desktop app quits with the host (its data
        // comes from this process).
        LocalLayer.quitDesktopApp()
        manager.stop()
        // No host reads the key file once we exit, so the
        // key-log variables go now (the store close deletes the file).
        KeylogEnv.suspend()
        // Write the open batch before the process exits.
        EndpointIngest.stopLocalStore()
    }
}
