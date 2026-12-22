import AppKit
import SwiftUI

struct DashboardView: View {
    @ObservedObject var manager: ProxyManager
    @ObservedObject var esf: EndpointSecurityManager
    @Environment(\.openWindow) private var openWindow

    /// The Greywatch version (scripts/version.sh, Info.plist GreywatchVersion):
    /// X.Y.Z for a release, with "+main.<run>.g<sha>" or "+dev.g<sha>" for
    /// other builds; the bundle's short version if the key is not there.
    static let version: String = {
        let info = Bundle.main.infoDictionary
        let full = info?["GreywatchVersion"] as? String ?? ""
        return full.isEmpty ? (info?["CFBundleShortVersionString"] as? String ?? "") : full
    }()


    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                Text("Greywatch")
                    .font(.headline)
                Spacer(minLength: 8)
                Text(Self.version)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .help("Greywatch \(Self.version)")
            }

            Text(manager.statusText)
                .font(.callout)
                .foregroundStyle(manager.failureMessage == nil ? .secondary : .primary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)

            if let restart = manager.lastAutomaticRestart, manager.failureMessage == nil {
                Text("Greywatch restarted the proxy at \(restart.formatted(date: .omitted, time: .shortened)): it stopped taking connections. Some connections were closed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if manager.needsApproval {
                Button("Approve Extension…") { manager.openExtensionSettings() }
            } else if manager.failureMessage != nil {
                Button("Restart Proxy") { manager.start() }
            }

            if manager.isActive {
                Divider()
                interceptionSection
            }

            Divider()

            esfSection


            Divider()

            // The desktop app.
            Button("Open Greywatch…") { LocalLayer.openDesktopApp() }

            Button("Quit Greywatch") {
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q")
        }
        .padding(14)
        .frame(width: 260, alignment: .leading)
    }

    /// Filesystem-monitoring status + its own approval affordance. The ES
    /// system extension is independent of the proxy, so it surfaces its own
    /// approval prompt (the two extensions are approved separately in System
    /// Settings).
    @ViewBuilder
    private var esfSection: some View {
        HStack(spacing: 6) {
            Image(systemName: esf.state == .active
                ? "externaldrive.badge.checkmark" : "externaldrive.badge.exclamationmark")
                .foregroundStyle(esf.state == .active ? Color.secondary : Color.orange)
            Text("Filesystem monitoring")
                .font(.callout)
            Spacer()
        }
        Text(esf.statusText)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        if esf.needsApproval {
            Button("Approve Filesystem Extension…") { esf.openExtensionSettings() }
        } else if esf.needsFullDiskAccess {
            Button("Grant Full Disk Access…") { esf.openFullDiskAccessSettings() }
            Text("Enable “Greywatch Filesystem Monitor,” then it starts automatically.")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        } else if esf.failureMessage != nil {
            Button("Retry Filesystem Extension") { esf.start() }
        }
    }

    @ViewBuilder
    private var interceptionSection: some View {
        if manager.interceptionRunning {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "lock.shield.fill")
                        .foregroundStyle(.green)
                    Text("HTTPS inspection active")
                        .font(.callout)
                }
                Text("Full request URLs are logged for the apps that a profile captures.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else if manager.interceptionTrusted {
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Starting HTTPS inspection…")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        } else {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .foregroundStyle(.orange)
                    Text("Certificate needed")
                        .font(.callout)
                }
                Text("HTTPS inspection needs a local certificate. You'll be asked to approve it with Touch ID.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if manager.installingTrust {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Installing… approve the system prompt.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Button("Install Certificate…") { manager.ensureInterception() }
                }
                if let trustError = manager.trustError {
                    Text(trustError)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if manager.needsHelperApproval {
                    Button("Open Login Items…") { manager.openLoginItems() }
                }
            }
        }
    }


    private var dotColor: Color {
        if manager.failureMessage != nil { return .red }
        if manager.needsApproval { return .orange }
        return manager.isActive ? .green : .yellow
    }
}

