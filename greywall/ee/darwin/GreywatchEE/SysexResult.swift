import Foundation
import SystemExtensions

// Pure result-mapping for system-extension activation, split out of ProxySetup
// so it carries no AppKit/NetworkExtension dependencies and can be unit-tested
// directly (see Tests/SysexResultTests.swift, which compiles this file into the
// dependency-free test bundle).

/// The setup step's outcome, as the `--install-step` launcher consumes it:
/// `nil` is success, `.permissionDenied` means the user refused, everything
/// else is a failure.
enum SetupError: Error {
    case generic
    case timeout
    case permissionDenied
}

/// Map a system-extension activation Result to the launcher's exit-code
/// semantics. `remove` is set for a deactivation (uninstall) request, where a
/// not-found extension is success rather than an error.
func sysexSetupError(_ result: Result<Void, Error>, remove: Bool) -> SetupError? {
    switch result {
    case .success:
        return nil
    case .failure(let error):
        guard let serr = error as? OSSystemExtensionError else { return .generic }
        switch serr.code {
        case .extensionNotFound: return remove ? nil : .generic
        case .requestCanceled, .requestSuperseded:
            // The user dismissed the flow, which is a permission denial.
            return .permissionDenied
        default: return .generic
        }
    }
}

/// One asynchronous setup operation.
typealias SetupStep = (@escaping (SetupError?) -> Void) -> Void

/// Run the steps one after the other and stop at the first error. The uninstall
/// uses it: after a refused removal it must not ask for the next one.
func runSteps(_ steps: [SetupStep], _ done: @escaping (SetupError?) -> Void) {
    guard let step = steps.first else { done(nil); return }
    step { error in
        guard error == nil else { done(error); return }
        runSteps(Array(steps.dropFirst()), done)
    }
}

/// `step`, but `.timeout` when it has no result after `seconds`. A result that
/// comes later is ignored. The step must call back on the main queue.
func timeLimited(_ seconds: TimeInterval, _ step: @escaping SetupStep) -> SetupStep {
    { done in
        var finished = false
        let finish: (SetupError?) -> Void = { error in
            guard !finished else { return }
            finished = true
            done(error)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { finish(.timeout) }
        step(finish)
    }
}
