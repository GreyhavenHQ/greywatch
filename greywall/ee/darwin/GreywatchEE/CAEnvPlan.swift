import Foundation

/// What RuntimeCAEnv does with one
/// session variable (SSL_CERT_FILE, REQUESTS_CA_BUNDLE), given its value in
/// the user's launchd session ("" = not set) and the value Greywatch sets.
/// Foundation only, so the tests compile it without the app.
enum CAEnvPlan {
    enum OnAction: Equatable {
        /// Set it (not set yet, or it already holds our value).
        case set
        /// It holds another value: that value stays.
        case keep
    }

    /// The switch is on: never set over another value.
    static func whenOn(current: String, ours: String) -> OnAction {
        current.isEmpty || current == ours ? .set : .keep
    }

    /// The switch is off, or the certificate is not trusted: unset only what
    /// we set.
    static func unsetWhenOff(current: String, ours: String) -> Bool {
        !ours.isEmpty && current == ours
    }
}
