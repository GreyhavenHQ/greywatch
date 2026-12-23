import Foundation
import os.log
import SystemExtensions

/// Thin wrapper around `OSSystemExtensionRequest` activation with a callback.
final class SystemExtensionRequest: NSObject, OSSystemExtensionRequestDelegate {
    static let log = Logger(subsystem: AppIdentifiers.app, category: "sysext")

    private let identifier: String
    private let completion: (Result<Void, Error>) -> Void
    private let needsApproval: () -> Void
    // Fire `completion` at most once so the caller's step chain advances
    // exactly once, whatever delegate callbacks the request delivers.
    private var finished = false

    init(identifier: String,
         needsApproval: @escaping () -> Void = {},
         completion: @escaping (Result<Void, Error>) -> Void) {
        self.identifier = identifier
        self.needsApproval = needsApproval
        self.completion = completion
    }

    private func finish(_ result: Result<Void, Error>) {
        guard !finished else { return }
        finished = true
        completion(result)
    }

    func activate() {
        submit(OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: identifier, queue: .main))
    }

    /// Deactivate (uninstall) the extension. Used by the install-time launcher's
    /// `sysex-uninstall`; the app only activates.
    func deactivate() {
        submit(OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: identifier, queue: .main))
    }

    private func submit(_ request: OSSystemExtensionRequest) {
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension extension: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        // User must approve the extension in System Settings (Login Items &
        // Extensions → Network Extensions). Surface it so the UI can prompt.
        Self.log.log("system extension needs user approval")
        needsApproval()
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        // .completed or .willCompleteAfterReboot — both treated as activated.
        finish(.success(()))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let ns = error as NSError
        Self.log.error("activation failed: domain=\(ns.domain, privacy: .public) code=\(ns.code) desc=\(ns.localizedDescription, privacy: .public) info=\(String(describing: ns.userInfo), privacy: .public)")
        finish(.failure(error))
    }
}
