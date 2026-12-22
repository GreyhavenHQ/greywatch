import AppKit
import OSLog
import UserNotifications

/// System notifications for the proxy recovery (Shared/ProxyHealth.swift).
/// An automatic restart closes the connections through the proxy, which the
/// user sees with no cause; a proxy that could not recover is off, which
/// the user must know.
@MainActor
enum ProxyNotifier {
    private static let log = Logger(subsystem: AppIdentifiers.app, category: "manager")
    private static var authorizationAsked = false

    /// The thread of the proxy notifications.
    nonisolated static let threadID = "proxy"
    /// The "off" notification has a button that starts the proxy now.
    nonisolated static let offCategory = "proxy-off"
    nonisolated static let restartAction = "proxy-restart"
    /// Starts the proxy (ProxyManager.start), for the button.
    static var onRestart: (() -> Void)?
    private static var categoryAdded = false

    /// For the notification delegate: true if the response is the "Restart
    /// Now" button, which it then ran. A click on the notification itself is
    /// not: the delegate brings the app forward.
    static func handle(_ response: UNNotificationResponse) -> Bool {
        guard response.actionIdentifier == restartAction else { return false }
        log.log("proxy restart asked from the notification")
        onRestart?()
        return true
    }

    /// The proxy was started again and works.
    static func restarted() {
        post(id: "proxy-restarted",
             title: "Greywatch restarted its network proxy",
             body: "The proxy stopped taking connections. Some connections were closed.")
    }

    /// No automatic restart is left: the proxy is off.
    static func off(_ body: String) {
        post(id: "proxy-off",
             title: "Greywatch network monitoring is off",
             body: body,
             category: offCategory)
    }

    /// Asks the user for the permission to show notifications, if they did
    /// not decide yet. Without it nothing shows; the menu-bar icon and its
    /// menu have the same news (ProxyManager.statusText,
    /// lastAutomaticRestart).
    static func askPermission() {
        installDelegate()
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .notDetermined else { return }
            Task { @MainActor in
                guard !authorizationAsked else { return }
                authorizationAsked = true
                center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
            }
        }
    }

    /// With no delegate the system shows no banner while the app's window is
    /// in front, and a click on the "Restart Now" button that launched the
    /// app is lost. So it is set at the start of the app (askPermission).
    private static func installDelegate() {
        let center = UNUserNotificationCenter.current()
        if center.delegate == nil { center.delegate = ProxyNotificationDelegate.shared }
    }

    /// The proxy runs: the "off" notification and its button go away (a
    /// click on an old one would restart a proxy that works).
    static func clearOff() {
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["proxy-off"])
    }

    /// One notification for each id: a new one replaces the old one.
    private static func post(id: String, title: String, body: String, category: String? = nil) {
        let center = UNUserNotificationCenter.current()
        if !categoryAdded {
            categoryAdded = true
            // The app has no other notification category.
            let restart = UNNotificationAction(identifier: restartAction, title: "Restart Now", options: [])
            center.setNotificationCategories([
                UNNotificationCategory(identifier: offCategory, actions: [restart], intentIdentifiers: [], options: []),
            ])
        }
        installDelegate()
        let add = {
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            content.threadIdentifier = threadID
            if let category { content.categoryIdentifier = category }
            center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil)) { err in
                if let err { log.error("proxy notification: \(err.localizedDescription, privacy: .public)") }
            }
        }
        center.getNotificationSettings { settings in
            let status = settings.authorizationStatus
            Task { @MainActor in
                switch status {
                case .authorized, .provisional:
                    add()
                case .notDetermined where !authorizationAsked:
                    authorizationAsked = true
                    center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                        if granted { Task { @MainActor in add() } }
                    }
                default:
                    log.info("proxy notification not allowed: \(title, privacy: .public)")
                }
            }
        }
    }
}

/// Shows a notification also while the app is in front. A click brings the
/// app forward; the "Restart Now" button starts the proxy.
final class ProxyNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ProxyNotificationDelegate()

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .list, .sound])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        Task { @MainActor in
            if !ProxyNotifier.handle(response) {
                NSApp.activate(ignoringOtherApps: true)
            }
            completionHandler()
        }
    }
}
