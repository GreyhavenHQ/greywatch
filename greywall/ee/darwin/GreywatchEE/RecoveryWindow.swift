import AppKit
import SwiftUI

/// The local store's recovery code: shown once after the key
/// is made, and asked for when the key is gone from the Keychain.
@MainActor
final class RecoveryWindow {
    static let shared = RecoveryWindow()
    private var window: NSWindow?

    func showCode(_ code: String) {
        present(RecoveryCodeView(code: code) { [weak self] in self?.close() })
    }

    func showRecover(storeDir: String) {
        present(RecoverView(storeDir: storeDir, showCode: { [weak self] code in
            self?.showCode(code)
        }, done: { [weak self] in self?.close() }))
    }

    private func present<V: View>(_ view: V) {
        close()
        let hosting = NSHostingController(rootView: view)
        hosting.sizingOptions = [] // fixed size; see PassphraseWindowController
        let w = NSWindow(contentViewController: hosting)
        w.title = "Greywatch — Local data recovery code"
        w.styleMask = [.titled, .closable]
        w.isReleasedWhenClosed = false
        w.level = .floating
        w.setContentSize(NSSize(width: 460, height: 300))
        w.center()
        window = w
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
    }

    func close() {
        window?.close()
        window = nil
    }
}

private struct RecoveryCodeView: View {
    let code: String
    let done: () -> Void
    @State private var saved = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Save your recovery code").font(.headline)
            Text("Captured conversations and request bodies on this Mac are encrypted. You need this code to open them on a new Mac or after a Keychain reset. It is shown only once.")
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(code)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.secondary.opacity(0.12)))
            Button("Copy") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(code, forType: .string)
            }
            Toggle("I saved the code in a safe place", isOn: $saved)
            Spacer()
            HStack {
                Spacer()
                Button("Done", action: done).keyboardShortcut(.defaultAction).disabled(!saved)
            }
        }
        .padding(20)
    }
}

private struct RecoverView: View {
    let storeDir: String
    let showCode: (String) -> Void
    let done: () -> Void
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?
    @State private var confirmFresh = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Enter your recovery code").font(.headline)
            Text("The key for the encrypted local data is not in this Mac's Keychain. Enter the recovery code you saved to open the existing data. Greywatch does not record locally until you choose.")
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            SecureField("recovery code", text: $code)
                .disabled(busy)
            if let error {
                Text(error).font(.callout).foregroundStyle(.red)
            }
            Spacer()
            HStack {
                Button("Start fresh…") { confirmFresh = true }.disabled(busy)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button("Recover", action: recover)
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy || code.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(20)
        .alert("Start with a new key?", isPresented: $confirmFresh) {
            Button("Start fresh", role: .destructive, action: startFresh)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Existing encrypted data stays closed until you enter its recovery code. Its recovery file is kept.")
        }
    }

    private func recover() {
        busy = true
        error = nil
        let dir = storeDir, entered = code
        Task.detached {
            let result = StoreKey.restore(storeDir: dir, code: entered)
            await MainActor.run {
                busy = false
                switch result {
                case .ok(let pub):
                    LocalLayer.openStore(dir: dir, publicKey: pub)
                    done()
                case .wrongCode:
                    error = "That code does not open the data."
                case .failed:
                    error = "Recovery failed. See the Greywatch log."
                }
            }
        }
    }

    private func startFresh() {
        switch StoreKey.startFresh(storeDir: storeDir) {
        case .created(let pub, let newCode):
            LocalLayer.openStore(dir: storeDir, publicKey: pub)
            if let newCode { showCode(newCode) } else { done() }
        default:
            error = "Could not make a new key. See the Greywatch log."
        }
    }
}
