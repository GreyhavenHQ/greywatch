import Foundation

/// Headless install-time entry. The installer's Setup section shells out to the
/// app binary with `--install-step <op>` (or `--install-check <op>`); we run that
/// single operation under the **app's own identity** and exit with a status code,
/// before any GUI starts. Running it as the app (not a separate launcher) means the
/// system-extension activation and the NE config are owned by the app, so the app
/// reuses them at normal launch instead of re-creating + re-prompting.
///
/// Exit codes (consumed by SetupPane.m): 0 ok, 2 permission denied / not-done, 1 error.
enum InstallStep {
    /// If a `--install-step` / `--install-check` argument is present, run it and
    /// exit (never returns). Otherwise return so the normal GUI launch proceeds.
    static func handleIfRequested() {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(where: { $0 == "--install-step" || $0 == "--install-check" }),
              i + 1 < args.count else { return }
        let check = args[i] == "--install-check"
        switch (args[i + 1], check) {
        case ("sysex", false): runVoid("sysex-install", installSysex)
        case ("esf", false): runVoid("esf-install", installEsfSysex)
        case ("esf-fda", true): runVoid("esf-fda-check", checkEsfFda)
        case ("sysex-uninstall", false):
            // Root-only: deactivating the extensions tears down inspection and
            // file monitoring, so no unprivileged user process may trigger it. The
            // uninstaller runs this as root inside the console user's session
            // (launchctl asuser).
            guard geteuid() == 0 else { fail("sysex-uninstall requires root") }
            runVoid("sysex-uninstall", uninstallSysex)
        case ("proxy", false): runVoid("proxy-install") { installProxy($0) }
        case ("proxy", true): runVoid("proxy-check", checkProxy)
        case ("ca", false), ("ca-trust", false): runCaSetTrust()
        case ("ca", true): runCaCheck()
        default:
            fail("unknown install step '\(args[i + 1])'")
        }
    }

    private static func runVoid(_ name: String,
                                _ cmd: (@escaping (SetupError?) -> Void) -> Void) -> Never {
        cmd { error in
            switch error {
            case .none: exit(0)
            case .permissionDenied?: exit(2)
            default: fail("\(name) failed")
            }
        }
        RunLoop.current.run()
        fail("run loop exited")
    }

    private static func fail(_ message: String) -> Never {
        FileHandle.standardError.write(Data((message + "\n").utf8))
        exit(1)
    }
}
