# Greywatch - macOS flow proxy (SNI-sourced)

| Field | Details |
|-------|---------|
| **Last revised** | June 15, 2026 |
| **Version** | 0.1 (draft) |
| **Status** | Experiment |
| **Purpose** | Define the macOS endpoint: how flows are intercepted, identified, and logged |

## Goal

Stand up a macOS endpoint that transparently proxies every TCP flow on
the device, identifies the binary behind each flow, and reads the destination
hostname from the connection itself (TLS SNI or HTTP `Host`) rather than from
DNS. The first version only **logged** what it discovered. The same data path
now also applies the user's rules and captures bodies (MITM); see `RULES.md`.

This replaces the earlier DNS-proxy design. We get the destination hostname by
peeking the first client bytes of each connection, so we do not need an
`NEDNSProxyProvider`, an IP↔hostname cache, or to control resolution.

This doc covers the macOS data path and the Swift/Go split that implements
it.

Security: see `THREAT-MODEL.md` (adversaries, defenses, residual risks). The
rule model (the user's profiles, the local layer) is in `RULES.md`.

## Why SNI instead of DNS

Policy is expressed over hostnames, but an intercepted TCP flow only carries an
IP. The DNS design recovered the name by intercepting resolution and caching
IP→hostname. The SNI design reads the name straight from the connection:

- TLS: parse the `ClientHello` `server_name` extension.
- Plaintext HTTP: parse the `Host:` request header.
- Neither: no hostname; the flow is identified by IP:port only.

Trade-offs (see also the architecture discussion that produced this doc):

- **Pro**: no IP↔name reconciliation, no DNS side-channel to manage, the name
  is authoritative for *this* connection.
- **Con**: only TLS/HTTP carry a readable name; Encrypted ClientHello (ECH)
  degrades SNI visibility over time; DNS remains an uncontrolled channel.
  Host-based matching and DoH/DoT/ECH handling are explicitly out of scope.

## Responsibility split

Hard constraint: only Swift/ObjC can subclass an `NEProvider` and call
`Security.framework` with the kernel audit token. So Swift stays a thin shim
("bootstrap") and all proxy/sniff/cache/logging logic lives in Go.

### Greywatch.app — Swift / SwiftUI (control plane)

- Activate and manage the system extension (`OSSystemExtensionRequest`).
- Dashboard UI; start/stop; configuration.

### ProxyExtension — Swift NE system extension (thin shim)

Two jobs only:

1. **NE plumbing**: subclass `NETransparentProxyProvider`, configure
   `NETransparentProxyNetworkSettings`, implement `handleNewFlow`.
2. **Audit-token extraction**: read `flow.metaData.sourceAppAuditToken` and pass
   the raw `audit_token_t` bytes to Go. (Only the NE provider can reach this
   API; everything downstream of the token lives in Go — see below.)

It then pumps flow bytes across the cgo boundary and writes Go's return bytes
back into the flow.

### libgreywatchcore — Go, built as a static c-archive (`.a`) (the brains)

- Per-flow relay state machine.
- SNI/Host sniffer.
- Upstream dial (direct to the original destination).
- **Identity resolution**: from the audit token Swift hands over, call
  `Security.framework` via cgo — `SecCodeCopyGuestWithAttributes`
  (`kSecGuestAttributeAudit`) → `SecCodeCheckValidity`
  (`kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode`)
  → `SecCodeCopySigningInformation` / `SecCodeCopyPath` →
  `{path, signing_id, team_id, cdhash}`. No field is trusted unless validity
  passes. CoreFoundation memory management
  is isolated in a small C helper (`identity_darwin.c`).
- `ApplicationProfile` dedupe cache (by cdhash) + structured logging of
  discovered apps.
- Flow-event logging (destination host/ip:port), joined to profiles by cdhash.
- The local layer (`internal/local/profile`): one compiled layer per user, pushed by
  the host app. It decides which flows are reported, intercepted or refused.
- MITM (the embedded `internal/greyproxy/engine`) for the flows a profile wants bodies
  for; each captured transaction goes to the host app as a frame.

Built with `go build -buildmode=c-archive` and linked directly into the
extension binary: one signed Mach-O, no dylib rpath/codesign friction inside
the extension sandbox.

## The Swift↔Go boundary

NE flows are object-based (`NEAppProxyTCPFlow.readData` / `write`); there is no
file descriptor to hand to Go. So Swift pumps the client side and Go owns the
upstream socket natively.

C ABI exported by Go (`//export`):

| Function | Purpose |
|----------|---------|
| `gw_init(configJSON)` | Start the Go runtime, logger, caches. |
| `gw_flow_open(flowID, auditToken, tokenLen, dstHost, dstPort)` | Register a new flow with its audit token (Go resolves identity) and original destination; allocate per-flow state + goroutine. |
| `gw_flow_inbound(flowID, ptr, len)` | Deliver client→server bytes read off the NE flow. |
| `gw_flow_write_done(flowID)` | Swift signals a `flow.write` completion so Go can throttle. |
| `gw_flow_close(flowID)` | Tear down per-flow state. |
| `gw_set_write_cb(fn)` | Register the Swift callback Go uses to push server→client bytes into the flow. |

Swift provides one C callback, `write_to_flow(flowID, ptr, len)`, which calls
`flow.write(_:completionHandler:)`.

Data path per TCP flow:

```
client → NE flow (Swift readData) → gw_flow_inbound → Go buffer
       → [sniff SNI/Host on first bytes] → Go upstream socket
upstream → Go → write_to_flow callback → Swift flow.write → client
```

Go owns the upstream socket (ordinary `net.Dial`); Swift owns the client side.

### Primary risk: backpressure across async writes

`flow.write` is async with a completion handler. Go must not outrun it. Model:
one goroutine per flow with bounded buffers; `gw_flow_write_done` gates further
writes. Prototype this first (milestone 2) before adding any sniffing logic.

### Secondary risk: Go runtime footprint in the extension

NE system extensions run under a memory budget. The Go runtime (threads + GC)
adds overhead. Set `GOGC` low and `GOMAXPROCS` small; measure early.

## SNI / Host sniffing (Go)

- Buffer initial client bytes (cap ~8 KB, with a timeout).
- First byte `0x16` (TLS handshake) → parse the TLS record → `ClientHello` →
  extension `0` (`server_name`). Minimal hand-written parser, no TLS
  termination; handle a `ClientHello` spanning multiple TCP segments.
- Else an HTTP method token → parse the `Host:` header.
- Else → no hostname; IP:port only.
- After sniffing, re-inject the buffered bytes upstream (transparent splice);
  never consume them.

## Logging model (v0)

Two decoupled streams, joined by `cdhash`:

```
ApplicationProfile event   (dedup by cdhash, emitted on first sighting only)
  { path, signing_id, team_id, cdhash }

FlowEvent                  (per flow)
  { flow_id, profile_cdhash, dst_host (SNI|Host|null), dst_ip, dst_port, proto, ts }
```

`ApplicationProfile` stays identity-only. The sniffed destination lives on
`FlowEvent` — it is **not** folded into the profile.

## v0 behavior ("just log")

- `handleNewFlow` returns `true` for all TCP; broad include rule on 80/443 in
  `NETransparentProxyNetworkSettings`.
- Per flow: Swift builds the validated profile, Go sniffs the destination, Go
  relays straight through to the original destination so connectivity is
  unaffected.
- Go emits an `ApplicationProfile` event on first unique sighting (dedup by
  `cdhash`) and a `FlowEvent` per flow.
- No MITM in v0. It was added later with no boundary changes.

## Frames to the local store

The extensions are root processes and cannot write the user's files. Each
one buffers its frames in memory and the host app takes them:

- **Network extension**: the host app polls over the provider-message channel
  and gets the net events (one frame per connection at its close, and "open" and
  "update" frames before it for a connection that stays open), the HTTP
  transactions, the audit events and the TLS chunks for the key-log tier.
- **Endpoint Security extension**: the host app drains the fs frames over
  XPC. A drained batch is delivered again until the host app acks it
  (at-least-once); the host app recognizes a batch it already stored.

The host app writes the frames to the local store on the device. The store
seals its content columns with the user's own key, which stays in the
Keychain. Frames are tagged with the local profile and the uid of the
process; a host app keeps only the frames of its own user.

## Milestones

1. **Swift NE skeleton** — activate the extension, `handleNewFlow → true`,
   direct-relay everything in Swift, log flow open/close. Proves the data path
   with zero Go. (Local testing needs `systemextensionsctl developer on`.)
2. **cgo boundary** — link `libgreywatchcore.a`; move the relay into Go; solve
   the async-write backpressure; passthrough still works.
3. **SNI/Host sniffer** in Go → emit `FlowEvent`.
4. **Identity resolution** — Swift hands the audit token to Go; Go validates via
   `Security.framework` (cgo) → dedupe cache → emit `ApplicationProfile` events.
5. **Ancestry walk** — from the socket binary's pid, walk parents via
   `proc_pidinfo` (`PROC_PIDT_SHORTBSDINFO` for ppid) and resolve each by pid
   (`kSecGuestAttributePid`), so intermediate binaries (e.g. claude-code → curl)
   are also discovered. Bounded depth.
   - **Reuse defense**: pids are reusable, so the walk is validated against the
     kernel's monotonic unique ids (`PROC_PIDUNIQIDENTIFIERINFO` →
     `p_uniqueid` / `p_puniqueid`). Each process records its parent's unique id;
     after following a ppid we confirm that pid's current unique id matches, and
     re-check after the `SecCode` call to close the resolution TOCTOU. A
     mismatch stops the walk rather than misattributing the flow. (The leaf is
     already reuse-safe — resolved from the audit token, which encodes pid +
     pidversion.) The unique-id flavor is a stable-but-private `proc_pidinfo`
     API, declared locally as Santa/osquery do; fine for a Developer ID
     sysext.
6. **Later (done)** — rules and MITM from the local layer (`RULES.md`).

## Signing

Two methods, keyed to build configuration. They differ because the
NetworkExtension entitlement *value* depends on signing type.

| | Dev (`just build` / `just run`) | Prod (`just dist`) |
|---|---|---|
| Configuration | Debug | Release |
| Identity | Apple Development (automatic) | Developer ID Application (manual) |
| Profiles | Mac Team Provisioning Profile (auto) | `greywatch-app-developerid`, `greywatch-ne-developerid` |
| NE entitlement | `app-proxy-provider` | `app-proxy-provider-systemextension` |
| Entitlements file | `*.dev.entitlements` | `*.release.entitlements` |
| Run locally | `systemextensionsctl developer on` | notarize, install to /Applications |

The `-systemextension` suffix is required for Developer ID distribution but is
*not* present in development profiles — signing dev with the suffixed value
fails with an entitlement mismatch, hence the split.

Prod prerequisites (one-time): create **Developer ID** provisioning profiles for
both bundle IDs (with the Network Extensions capability — already enabled on the
App IDs), named `greywatch-app-developerid` / `greywatch-ne-developerid` (or edit
`PROVISIONING_PROFILE_SPECIFIER` in `project.yml`), and install them.

This step *is* scriptable, but needs credentials — it can't run unattended
without them:
- **Scripted (`just profiles`)**: runs `scripts/mkprofiles` (self-contained Go,
  no third-party deps) against the App Store Connect API — ensures both bundle
  IDs exist, enables the Network Extensions capability, and creates + installs a
  Developer ID (`MAC_APP_DIRECT`) profile for each. Needs an ASC API key
  exported as `ASC_KEY_ID` / `ASC_ISSUER_ID` / `ASC_KEY_PATH`.
- **Manual**: create the two profiles once in Xcode / the Developer portal.

The automatic archive-and-export route (`signingStyle: automatic` +
`-allowProvisioningUpdates`) does *not* work for an NE system extension: at
archive time automatic signing selects the development profile (non-suffixed NE
value), which mismatches the Release entitlements before export can mint the
Developer ID profile.

After the profiles exist: `just dist`, then notarize (`xcrun notarytool submit`
+ `xcrun stapler staple`) before distributing.

## MITM CA trust install (`MitmTrust` + privileged helper)

The app mints the MITM CA (key in the keychain, public cert written to the shared
container — see `MitmCA`) and installs that cert as a trusted root so the proxy's
forged per-SNI leaves validate in the user's apps. Making it a trusted system root
is **split in two** so the only user-facing prompt is **Touch ID**:

1. **Keychain add (silent, root).** A user-context app can't write the System
   keychain (`SecItemAdd` → `errSecWrPerm` -61), so a root **LaunchDaemon helper**
   (`GreywatchHelper`) does it. Running already-root, the add is silent — no prompt.
   The helper is reachable only over XPC and exposes exactly three ops: add a cert
   (DER) to the System keychain, remove certs by CN, report its version.
2. **Trust (Touch ID, app-side).** The app marks the cert a trusted root via
   `SecTrustSettingsSetTrustSettings(cert, .admin, [BasicX509, SSL(true)])`, whose
   dialog offers Touch ID (password fallback). This is the one prompt.

**The helper never sets trust.** Keeping the trusted-root step in the app behind
live user presence is the security invariant (see THREAT-MODEL.md): defeating the
helper's XPC peer auth at worst adds an *untrusted* cert (inert); a system-wide
trusted MITM root always requires a Touch ID. (A root daemon *can* set trust
silently — verified — but we deliberately don't, for exactly this reason.)

**XPC peer authentication — two independent layers** (`Helper/PeerAuth.swift`):
- **SR1** — `NSXPCConnection.setCodeSigningRequirement("anchor apple generic and
  certificate leaf[subject.OU] = \"<team>\" and identifier \"…app\"")`; the OS
  validates the peer's **audit token** against it per message.
- **SR2** — an independent *synchronous* check: resolve the peer's `SecCode` from
  its audit token (via the private-but-stable `auditToken` property, `Bridging.h`),
  `SecCodeCheckValidity` against the same requirement, and (Release only) reject
  debug/injection entitlements + require the hardened runtime.

The app pins the helper symmetrically (**SR3**) before trusting replies. The helper
holds no key material — the CA private key stays in the app's keychain.

**Reconcile / de-dup.** `install` enumerates other-DER `Greywatch MITM CA` certs,
untrusts them (`SecTrustSettingsRemoveTrustSettings(.admin)`), has the helper
delete them by CN, then re-adds + trusts the current cert. The admin-trust right
caches its credential, so a migration from an older build is ~1 prompt; steady
state is exactly 1.

**`isInstalled` requires keychain-presence *and* a trusted-anchor evaluation** —
the cert must exist in a search-list keychain (`SecItemCopyMatching`, satisfied by
the helper's System-keychain add) **and** evaluate as an anchor
(`SecTrustEvaluateWithError`, satisfied by the admin trust). Both together guard
against a half-installed state that an older `add-trusted-cert` path could leave.

**Packaging & registration.** The signed helper + two LaunchDaemon plists ship
inside the app bundle (`Contents/Library/PrivilegedHelperTools/` +
`…/LaunchDaemons/`, sealed and notarized with the app). There are two ways the
daemon gets registered:

- **`.pkg` install (primary):** the postinstall copies the helper to
  `/Library/PrivilegedHelperTools/` and the absolute-`Program` plist
  (`…helper.plist`) to `/Library/LaunchDaemons/`, then `launchctl bootstrap
  system`s it — no user-facing approval.
- **Drag / `cp` install (fallback):** there is no `/Library` daemon and the app
  can't write there, so on first install `MitmTrust` calls
  `HelperManager.ensure()`, which registers the `BundleProgram` plist
  (`…helper.app.plist`) via `SMAppService.daemon`. This runs the helper in place
  from the app bundle after a one-time approval in **System Settings > Login
  Items**. `ensure()` is a no-op when the `/Library` daemon already exists (the
  two share a `Label`, so only one is ever active).

Launch-on-demand in both cases.

## Installer-driven setup (Setup section + app `--install-step`)

The `.pkg` walks the user through bringing the proxy fully online — **approve the
system extension, add the proxy configuration, trust the MITM CA** — then launches
the app, all inside Installer.app.

The sandboxed installer pane can't activate a system extension or add an NE config
itself (those need the NE + `system-extension.install` entitlements and must run
from the app bundle that contains the extension). So the pane shells out to **the
app itself** running headlessly:

- **App `--install-step` mode** (`Greywatch/InstallStep.swift`) — `AppMain.main`
  checks the launch args before any GUI starts; `--install-step sysex|proxy|ca`
  (and `--install-check proxy|ca`) runs that one operation and `exit`s with a
  status code (0 ok, 2 permission-denied, 1 error). The operations live in
  `ProxySetup.swift` (sysext via `SystemExtensionRequest`, NE config via
  `NETransparentProxyManager`) and `CATrust.swift` (`MitmCA` + `MitmTrust` +
  `HelperClient`) — the same code the app uses at runtime. Because the **app** is
  the calling process, the activated extension and the NE config are owned by the
  app's identity, so normal launch **reuses** them (no second prompt) and the
  extension shows as "Greywatch".
- **Setup section** (`InstallerSetupPane/SetupPane.m`, `SetupPane.bundle`) — a
  post-`Install` Installer section whose panes (HeadsUp → ApproveSysex →
  ApproveProxy → TrustCert → Final) `NSTask` the app binary with the verbs above,
  skip steps already satisfied, refocus Installer after each, and the Final pane
  launches the app with `--wait-for-installer=<pid>`. Ordered after `Install` in
  `InstallerSections.plist` (the app must be on disk first).

The app honors `--wait-for-installer=<pid>`: it waits (bounded) for the installer
to exit before its own bring-up, so the install-step runs and the normal launch
don't race on sysext/NE activation.

No separate launcher tool: the app already holds every needed entitlement and does
these operations at runtime, so it serves as the install-time tool too. (The
reference uses a separate launcher app only because its main app is Electron and
can't be the native process that activates the extension / owns the NE config.)

## Open items (do not block the plan)

- Exact `NETransparentProxyNetworkSettings` include rules (all-ports vs 80/443).
- Extension entitlements + provisioning profile.
- `GOGC` / `GOMAXPROCS` tuning for the extension memory budget.
- Where logs go in v0 (unified logging / file / app IPC).
- MITM CA trust install is now Touch ID via the `GreywatchHelper` root daemon (see
  "MITM CA trust install" above).
