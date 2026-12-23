import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import os.log
import Security

/// The user's local layer. The app runs as the
/// user, so it reads the user's file and pushes it, with the uid and home the
/// extensions need to compile it, to both extensions (profile.Push JSON).
enum LocalLayer {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "local-layer")

    /// The user's local layer file. Absent = defaults only (the default
    /// profile with no user profiles).
    static var filePath: String? {
        guard let stateDir = AppState.stateDir else { return nil }
        return (stateDir as NSString).appendingPathComponent("local-layer.json")
    }

    /// The local store directory (one per user: the app-group container is
    /// per user). The ES extension already mutes the whole container, so the
    /// store's own writes never come back as events.
    ///
    /// Keep the folder name "local" equal to `StoreFolder` in
    /// internal/local/profile/fsrules.go: the built-in read rule guards the folder
    /// of that name. If the two differ, the rule guards a folder that is not
    /// the store.
    static var storeDir: String? {
        guard let stateDir = AppState.stateDir else { return nil }
        return (stateDir as NSString).appendingPathComponent("local")
    }

    /// Open the local store, sealing to the Keychain-held store key. No key,
    /// no store: content is never written unsealed. A first run shows the new
    /// recovery code; a missing key with a recovery file asks for the code.
    @MainActor
    static func startStore() {
        guard let dir = storeDir else {
            log.error("no app-group container; local store not started")
            return
        }
        switch StoreKey.prepare(storeDir: dir) {
        case .ready(let pub):
            openStore(dir: dir, publicKey: pub)
        case .created(let pub, let code):
            openStore(dir: dir, publicKey: pub)
            if let code { RecoveryWindow.shared.showCode(code) }
        case .needsRecovery:
            log.notice("local store key missing; asking for the recovery code")
            RecoveryWindow.shared.showRecover(storeDir: dir)
        case .failed:
            log.error("no local store key; local store not started")
        }
    }

    static func openStore(dir: String, publicKey: Data) {
        if let err = EndpointIngest.startLocalStore(storeDir: dir, publicKey: publicKey) {
            log.error("local store: \(err, privacy: .public)")
            return
        }
        if let err = EndpointIngest.startLocalAPI() {
            log.error("local API: \(err, privacy: .public)")
        }
        KeylogEnv.apply() // the stored key-log switch
        RuntimeCAEnv.settingsChanged() // the stored certificate-variables switch
    }

    /// The desktop app's bundle id (app/src-tauri/tauri.conf.json).
    static let desktopAppID = "co.greywatch.desktop"

    /// The desktop app in this bundle (one macOS app), or nil
    /// in a host built alone (a dev build without DESKTOP_APP).
    static var bundledDesktopApp: URL? {
        let url = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/GreywatchUI.app")
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }

    /// Starts the desktop app (Tauri), or brings it to the front.
    /// The copy in this bundle, so an old copy elsewhere is never the one
    /// that opens; a host built alone looks the app up by its bundle id.
    @MainActor
    static func openDesktopApp() {
        guard let url = bundledDesktopApp ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: desktopAppID) else {
            log.error("desktop app \(desktopAppID, privacy: .public) is not installed")
            return
        }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration()) { _, err in
            if let err { log.error("open desktop app: \(err.localizedDescription, privacy: .public)") }
        }
    }

    /// Asks the desktop app to quit (the host quits: without it the app
    /// can only show "not reachable"). A normal quit, as Cmd-Q.
    @MainActor
    static func quitDesktopApp() {
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: desktopAppID) {
            app.terminate()
        }
    }

    /// Push the current layer to both extensions (after the desktop app
    /// changed it through the local API).
    @MainActor
    static func repush() {
        guard let blob = pushBlob() else { return }
        ProxyManager.pushLocalLayer(blob)
        EndpointSecurityManager.shared?.setLocalLayer(blob)
    }

    /// The push blob for this user, or nil when the state dir is unavailable.
    /// A file that is not valid JSON is reported and sent as null, so a typo
    /// never silently turns the default profile off.
    static func pushBlob() -> Data? {
        guard let path = filePath else { return nil }
        var file: Any = NSNull()
        if let data = FileManager.default.contents(atPath: path) {
            if let parsed = try? JSONSerialization.jsonObject(with: data) {
                file = parsed
            } else {
                log.error("local-layer.json is not valid JSON; using defaults")
            }
        }
        var push: [String: Any] = [
            "uid": getuid(),
            "home": NSHomeDirectory(),
            "file": file,
        ]
        // The state folder: the built-in rules (always in force) keep the user's programs from changing it, and from
        // reading the store in it.
        // The ES extension exempts this host app's process (its audit token,
        // its exact path with its team id and signing id); the
        // rule's except names the same signed identity (team id and signing
        // id together, as for the preset owners).
        if let stateDir = AppState.stateDir {
            push["layer_dir"] = stateDir
            push["host_app"] = [["team_id": AppIdentifiers.team, "signing_id": AppIdentifiers.app]]
        }
        // The learned MITM bypass the host persisted.
        if let dir = storeDir,
           let data = FileManager.default.contents(atPath: (dir as NSString).appendingPathComponent("learned-bypass.json")),
           let learned = try? JSONSerialization.jsonObject(with: data) as? [Any] {
            push["learned_bypass"] = learned
        }
        return try? JSONSerialization.data(withJSONObject: push)
    }
}

/// The local store's sealing key: an X25519 pair. The private
/// key is a Keychain item in the app's access group with a user-presence
/// access control, so only the signed host app reads it, and only after Touch
/// ID or the login password. The public key is a second item in the same
/// group, without that control: the writer seals with it at any time, and
/// another process of the user cannot swap it for its own.
enum StoreKey {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "store-key")
    static let service = "\(AppIdentifiers.bundlePrefix).local-store"

    private static func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: AppIdentifiers.keychainGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    enum Prepared {
        case ready(Data)
        /// A new pair; code is the recovery code to show once (nil when the
        /// recovery file could not be written).
        case created(Data, code: String?)
        /// The private key is gone and a recovery file exists.
        case needsRecovery
        case failed
    }

    /// The public key to seal to. A new pair is made only when the private key
    /// is certainly absent and there is no recovery file: a new pair cannot
    /// open rows sealed to the old one. Any other Keychain error, or a private
    /// key without its public key, fails and the store does not start.
    static func prepare(storeDir: String) -> Prepared {
        switch privateState() {
        case .present:
            if let pub = loadPublic() { return .ready(pub) }
            log.error("local store public key is missing; not replacing the private key")
            return .failed
        case .error(let status):
            log.error("local store key lookup: \(status)")
            return .failed
        case .absent:
            if EndpointIngest.localRecoveryExists(storeDir: storeDir) { return .needsRecovery }
            return create(storeDir: storeDir)
        }
    }

    /// A new pair and a new recovery file.
    static func create(storeDir: String) -> Prepared {
        log.notice("creating the local store key")
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let pub = priv.publicKey.rawRepresentation
        guard storePublic(pub), storePrivate(priv.rawRepresentation) else { return .failed }
        // 10 words of 8 bits: 80 bits, and every guess costs one Argon2id run.
        let code = Passphrase.generate(words: 10)
        if let err = EndpointIngest.writeLocalRecovery(storeDir: storeDir, privateKey: priv.rawRepresentation, code: code) {
            log.error("local store recovery file: \(err, privacy: .public)")
            return .created(pub, code: nil)
        }
        return .created(pub, code: code)
    }

    enum Restored { case ok(Data), wrongCode, failed }

    /// Opens the recovery file with code and puts the key back in the
    /// Keychain. Slow (Argon2id): call it off the main thread.
    static func restore(storeDir: String, code: String) -> Restored {
        guard var raw = EndpointIngest.openLocalRecovery(storeDir: storeDir, code: code) else { return .failed }
        defer { raw.resetBytes(in: 0..<raw.count) }
        if raw.isEmpty { return .wrongCode }
        guard let priv = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else { return .failed }
        let pub = priv.publicKey.rawRepresentation
        guard storePublic(pub), storePrivate(raw) else { return .failed }
        log.notice("local store key restored from the recovery code")
        return .ok(pub)
    }

    /// Gives up the old key: its recovery file is kept under its key id, and a
    /// new pair is made. Rows sealed to the old key stay closed.
    static func startFresh(storeDir: String) -> Prepared {
        if let err = EndpointIngest.retireLocalRecovery(storeDir: storeDir) {
            log.error("retire recovery file: \(err, privacy: .public)")
            return .failed
        }
        return create(storeDir: storeDir)
    }

    /// Asks the user to confirm one change of what Greywatch
    /// records or keeps (Touch ID or the login password). A new context
    /// each time, so an earlier check never counts. `reason` completes
    /// "… is trying to". Blocks: call it off the main thread.
    static func confirm(reason: String) -> Bool {
        let ctx = LAContext()
        let done = DispatchSemaphore(value: 0)
        var ok = false
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
            ok = success
            done.signal()
        }
        done.wait()
        return ok
    }

    /// Runs ONE user-presence check and returns the unlock reply for the
    /// local API: {"local": <base64 private key>}. nil when the
    /// user did not confirm. Blocks: call it off the main thread.
    static func unlockReply(reason: String) -> Data? {
        let ctx = LAContext()
        ctx.localizedReason = reason
        let done = DispatchSemaphore(value: 0)
        var ok = false
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
            ok = success
            done.signal()
        }
        done.wait()
        guard ok, var local = unlock(context: ctx) else { return nil }
        defer { local.resetBytes(in: 0..<local.count) }
        var reply = Data("{\"local\":\"".utf8)
        reply.append(Data(local.base64EncodedString().utf8))
        reply.append(Data("\"}".utf8))
        return reply
    }

    /// The private key, read with an authenticated context (no prompt), or
    /// nil.
    static func unlock(context ctx: LAContext) -> Data? {
        var q = query("private")
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data else {
            if status != errSecUserCanceled { log.error("unlock: \(status)") }
            return nil
        }
        return data
    }

    private static func loadPublic() -> Data? {
        var q = query("public")
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data, data.count == 32 else { return nil }
        return data
    }

    private enum State { case present, absent, error(OSStatus) }

    /// Existence only, never a prompt.
    private static func privateState() -> State {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var q = query("private")
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        switch SecItemCopyMatching(q as CFDictionary, &out) {
        case errSecSuccess, errSecInteractionNotAllowed: return .present
        case errSecItemNotFound: return .absent
        case let status: return .error(status)
        }
    }

    private static func storePrivate(_ data: Data) -> Bool {
        var err: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &err
        ) else {
            log.error("access control: \(String(describing: err?.takeRetainedValue()))")
            return false
        }
        return add("private", data, [kSecAttrAccessControl as String: acl])
    }

    private static func storePublic(_ data: Data) -> Bool {
        add("public", data, [kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly])
    }

    private static func add(_ account: String, _ data: Data, _ extra: [String: Any]) -> Bool {
        SecItemDelete(query(account) as CFDictionary) // replace, never merge ACLs
        var attrs = query(account).merging(extra) { $1 }
        attrs[kSecValueData as String] = data
        let status = SecItemAdd(attrs as CFDictionary, nil)
        if status != errSecSuccess { log.error("store \(account, privacy: .public) key: \(status)") }
        return status == errSecSuccess
    }
}
