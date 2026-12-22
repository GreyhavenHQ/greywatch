import AppKit
import Foundation
import NetworkExtension
import SystemExtensions

// Install-time setup operations: activate the system extension and add the
// NETransparentProxy configuration. Run headlessly by the app itself via the
// `--install-step` entry (see InstallStep), which the installer's Setup section
// shells out to. Because the app is the calling process, OSSystemExtensionManager
// resolves the app's embedded extension and the NE config is owned by the app's
// identity — so the app reuses (not re-creates) the same config at normal launch.

private let stopTimeoutSeconds = 10.0
// Time for the user to answer the admin prompt that removes one extension.
private let deactivateTimeoutSeconds = 120.0

// MARK: - proxy lifecycle

func installProxy(_ done: @escaping (SetupError?) -> Void) {
    _installProxy { _, error in done(error) }
}

func checkProxy(_ done: @escaping (SetupError?) -> Void) {
    loadVPN { manager, error in
        guard error == nil else { done(error); return }
        done(manager != nil ? nil : .permissionDenied)
    }
}

func startProxy(_ done: @escaping (SetupError?) -> Void) {
    _installProxy(reinstall: false) { manager, error in
        guard error == nil, let manager else { done(error ?? .generic); return }
        startVPN(manager, done)
    }
}

func stopProxy(_ done: @escaping (SetupError?) -> Void) {
    loadVPN { manager, error in
        guard error == nil else { done(error); return }
        if let manager { stopVPN(manager, timeout: stopTimeoutSeconds, done) } else { done(nil) }
    }
}

private func _installProxy(reinstall: Bool = true,
                          _ done: @escaping (NEVPNManager?, SetupError?) -> Void) {
    activateSysex { error in
        guard error == nil else { done(nil, error); return }
        loadVPN { manager, error in
            guard error == nil else { done(nil, error); return }

            // Adopt a configuration that already points at our provider and is
            // enabled, instead of rewriting it: it is the config we saved on a
            // previous run, so the stop/save cycle is not necessary. A config
            // that exists but is misconfigured or disabled still falls through
            // and gets repaired.
            if let manager, isConfiguredForUs(manager) { done(manager, nil); return }
            guard reinstall || manager == nil else { done(manager, nil); return }

            let m = manager ?? NETransparentProxyManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = AppIdentifiers.networkExtension
            proto.serverAddress = "" // shown in System Settings; must be non-nil
            m.localizedDescription = "Greywatch"
            m.protocolConfiguration = proto
            saveVPN(m, allowPermDenied: manager == nil) { error in done(m, error) }
        }
    }
}

// MARK: - system extension (reuses the app's SystemExtensionRequest wrapper)

// Printed to stdout when the extension-approval alert appears, so the foreground
// installer (reading our stdout) opens System Settings in front. Must stay in sync
// with the literal matched in SetupPane.m runStep.
let openSettingsSignal = "\u{1}GREYWATCH-OPEN-NE-SETTINGS\n"

// Hold the request (its delegate) alive for the duration of the async call.
private var liveSysexRequests: [SystemExtensionRequest] = []

func installSysex(_ done: @escaping (SetupError?) -> Void) { activateSysex(done) }

/// Deactivate both extensions, the network one and the Endpoint Security one.
/// macOS does not remove either of them when the uninstaller deletes the app
/// with `rm`, so one that is left out here stays active and keeps running.
/// Each removal can show an admin prompt, so each has a time limit: without it
/// an unanswered prompt blocks the uninstaller forever.
func uninstallSysex(_ done: @escaping (SetupError?) -> Void) {
    runSteps([
        timeLimited(deactivateTimeoutSeconds) { deactivateSysex(AppIdentifiers.networkExtension, $0) },
        timeLimited(deactivateTimeoutSeconds) { deactivateSysex(AppIdentifiers.endpointSecurityExtension, $0) },
    ], done)
}

// The ES-extension analog of openSettingsSignal: printed when the ES approval
// alert appears, so the installer opens the Endpoint Security extensions sheet
// (not the Network Extensions one). Keep in sync with SetupPane.m's
// kOpenEsfSettingsSignal.
let openEsfSettingsSignal = "\u{1}GREYWATCH-OPEN-ESF-SETTINGS\n"

func installEsfSysex(_ done: @escaping (SetupError?) -> Void) { activateEsfSysex(done) }

/// Ask the running ES extension (over XPC) whether its ES client is healthy.
/// Returns nil when the client is up (Full Disk Access granted, status OK), and
/// .permissionDenied otherwise — the extension unreachable, or reporting it's
/// blocked on FDA / not-yet-restarted. The installer's Full Disk Access pane
/// polls this to know when to advance.
func checkEsfFda(_ done: @escaping (SetupError?) -> Void) {
    let conn = NSXPCConnection(machServiceName: AppIdentifiers.esfMachService, options: .privileged)
    conn.remoteObjectInterface = NSXPCInterface(with: GreywatchFsXPC.self)
    conn.resume()
    var finished = false
    let finish: (SetupError?) -> Void = { err in
        if finished { return }
        finished = true
        conn.invalidate()
        done(err)
    }
    let proxy = conn.remoteObjectProxyWithErrorHandler { _ in finish(.permissionDenied) } as? GreywatchFsXPC
    guard let proxy else { finish(.permissionDenied); return }
    proxy.fsStatus { code in finish(code == 0 ? nil : .permissionDenied) }
}

private func activateEsfSysex(_ done: @escaping (SetupError?) -> Void) {
    let req = SystemExtensionRequest(
        identifier: AppIdentifiers.endpointSecurityExtension,
        needsApproval: {
            FileHandle.standardOutput.write(Data(openEsfSettingsSignal.utf8))
        }
    ) { result in
        done(sysexSetupError(result, remove: false))
    }
    liveSysexRequests.append(req)
    req.activate()
}

private func activateSysex(_ done: @escaping (SetupError?) -> Void) {
    let req = SystemExtensionRequest(
        identifier: AppIdentifiers.networkExtension,
        // The OS shows a "would like to use a new network extension" alert whose
        // primary (blue) button is "OK" — which only dismisses, it doesn't open
        // Settings — so users miss the actual toggle. We can't tell which button
        // they pressed, but this callback fires when that alert appears. We're a
        // background --install-step process, so macOS won't let us raise System
        // Settings above the foreground installer (it opens behind). Signal the
        // installer (our parent, reading stdout) to do the focused, kill-first open
        // itself — see runStep in SetupPane.m.
        needsApproval: {
            FileHandle.standardOutput.write(Data(openSettingsSignal.utf8))
        }
    ) { result in
        done(sysexSetupError(result, remove: false))
    }
    liveSysexRequests.append(req)
    req.activate()
}

/// Open System Settings straight to the Network Extensions toggle sheet (where a
/// blocked extension is enabled). The system-extension UI is a sheet inside Login
/// Items & Extensions, not reachable by a pane id; only this ExtensionsPreferences
/// + extension-point URL navigates there. x-apple.systempreferences: won't
/// re-navigate when System Settings is already open, so quit it first.
func openNetworkExtensionSettings() {
    openExtensionSettings(pointIdentifier: "com.apple.system_extension.network_extension.extension-point")
}

/// Open System Settings → Login Items & Extensions at the Endpoint Security
/// extensions sheet, where a blocked ES extension (ours) is approved. Same
/// navigation as the network-extension opener, only the extension-point
/// identifier differs.
func openEndpointSecurityExtensionSettings() {
    openExtensionSettings(pointIdentifier: "com.apple.system_extension.endpoint_security.extension-point")
}

/// Navigate System Settings to the Extensions sheet for a given extension-point
/// identifier. The sheet lives inside Login Items & Extensions and isn't
/// reachable by a pane id; only the ExtensionsPreferences host + point
/// identifier navigates to it. x-apple.systempreferences: won't re-navigate when
/// System Settings is already open, so quit it first.
private func openExtensionSettings(pointIdentifier: String) {
    guard let url = URL(string: "x-apple.systempreferences:com.apple.ExtensionsPreferences"
        + "?extensionPointIdentifier=" + pointIdentifier)
    else { return }
    let running = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.systempreferences")
    guard !running.isEmpty else {
        NSWorkspace.shared.open(url)
        return
    }
    running.forEach { $0.terminate() }
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
        NSWorkspace.shared.open(url)
    }
}

private func deactivateSysex(_ identifier: String, _ done: @escaping (SetupError?) -> Void) {
    let req = SystemExtensionRequest(identifier: identifier) { result in
        let error = sysexSetupError(result, remove: true)
        if error != nil {
            FileHandle.standardError.write(Data("could not deactivate \(identifier)\n".utf8))
        }
        done(error)
    }
    liveSysexRequests.append(req)
    req.deactivate()
}

// sysexSetupError lives in SysexResult.swift (dependency-free, unit-tested).

// MARK: - VPN/proxy preferences

/// Whether `manager` is already a usable configuration for our provider (one
/// we saved earlier). It is adopted as-is; see the call site in `_installProxy`.
private func isConfiguredForUs(_ manager: NEVPNManager) -> Bool {
    guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
          proto.providerBundleIdentifier == AppIdentifiers.networkExtension
    else { return false }
    return manager.isEnabled
}

private func loadVPN(_ done: @escaping (NEVPNManager?, SetupError?) -> Void) {
    NETransparentProxyManager.loadAllFromPreferences { list, error in
        guard error == nil else {
            NSLog("loadAllFromPreferences: \(error!)")
            done(nil, .generic)
            return
        }
        done(list?.first, nil)
    }
}

private func saveVPN(_ manager: NEVPNManager, allowPermDenied: Bool,
                     _ done: @escaping (SetupError?) -> Void) {
    stopVPN(manager, timeout: stopTimeoutSeconds) { error in
        guard error == nil else { done(error); return }
        manager.isEnabled = true
        manager.saveToPreferences { error in
            guard error == nil else {
                let nserr = error! as NSError
                if allowPermDenied, nserr.domain == NEVPNErrorDomain,
                   nserr.code == NEVPNError.configurationReadWriteFailed.rawValue,
                   nserr.localizedDescription.lowercased().contains("permission denied") {
                    done(.permissionDenied)
                    return
                }
                NSLog("saveToPreferences: \(error!)")
                done(.generic)
                return
            }
            done(nil)
        }
    }
}

private func startVPN(_ manager: NEVPNManager, _ done: @escaping (SetupError?) -> Void) {
    if manager.connection.status != .invalid, manager.connection.status != .disconnected {
        done(nil)
        return
    }
    // New configs must be reloaded after save or startVPNTunnel errors with "(null)".
    manager.loadFromPreferences { error in
        guard error == nil else { NSLog("reloadFromPreferences: \(error!)"); done(.generic); return }
        do {
            try manager.connection.startVPNTunnel(options: nil)
            done(nil)
        } catch {
            NSLog("startVPNTunnel: \(error)")
            done(.generic)
        }
    }
}

private func stopVPN(_ manager: NEVPNManager, timeout: TimeInterval,
                     _ done: @escaping (SetupError?) -> Void) {
    if manager.connection.status == .invalid || manager.connection.status == .disconnected {
        done(nil)
        return
    }
    final class State { var stopped = false; var observer: NSObjectProtocol? }
    let state = State()
    state.observer = NotificationCenter.default.addObserver(
        forName: .NEVPNStatusDidChange, object: manager.connection, queue: nil) { _ in
        if manager.connection.status == .invalid || manager.connection.status == .disconnected, !state.stopped {
            state.stopped = true
            if let o = state.observer { NotificationCenter.default.removeObserver(o) }
            done(nil)
        }
    }
    manager.connection.stopVPNTunnel()
    DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
        if !state.stopped {
            state.stopped = true
            if let o = state.observer { NotificationCenter.default.removeObserver(o) }
            done(.timeout)
        }
    }
}
