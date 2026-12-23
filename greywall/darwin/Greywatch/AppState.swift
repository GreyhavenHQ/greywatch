import Foundation
import os.log

/// The shared app-group state: the container and the state folder in it.
enum AppState {
    static let appGroupID = AppIdentifiers.appGroup
    /// Team-prefixed keychain access group shared by app + extension (backs the
    /// keychain-access-groups entitlement).
    static let keychainGroup = AppIdentifiers.keychainGroup
    /// The endpoint library's lines (`just log::endpoint`).
    static let log = Logger(subsystem: AppIdentifiers.app, category: "endpoint")

    /// Root of the shared app-group container, or nil if the App Groups
    /// entitlement isn't provisioned.
    static var groupContainer: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID)
    }

    /// The state folder in the container (the MITM CA, the local store's
    /// folder). nil if the app-group container is unavailable.
    static var stateDir: String? {
        groupContainer?.appendingPathComponent("data", isDirectory: true).path
    }
}
