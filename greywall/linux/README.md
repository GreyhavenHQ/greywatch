# Greywatch — Linux endpoint

`greywatchd` is the Linux counterpart of the macOS app + extensions: one root
daemon that transparently proxies the host's TCP traffic and diverts QUIC
(UDP 443), with per-process attribution, inspects HTTPS for the selected hosts with a
locally minted CA, monitors filesystem access, enforces the local file rules,
and records net / http / fs events in each user's local store.

```
cmd/greywatchd      the daemon (systemd service)
cmd/greywatchctl    operator CLI (status, ca, fs, logs, uninstall)
internal/config     the daemon's paths and options (greywatchd.json)
internal/netcap     nftables redirect (TCP) and packet queue (QUIC), flow attribution + sniff + relay / MITM
internal/attrib     flow 4-tuple → pid (eBPF, with sock_diag + /proc fallback)
internal/proc       /proc identity: exe, content hash, package, script, ancestry
internal/fsmon      fanotify + BPF LSM + process tree + file rules
internal/catrust    CA trust: system anchors, NSS, Firefox policy, env
internal/ctl        control socket API
packaging/          nfpm (.deb/.rpm), systemd unit, scripts
```

## Quick start (dev box)

```sh
cd greywall/linux
just build                      # out/greywatchd-{amd64,arm64}, out/greywatchctl-*
sudo out/greywatchd-amd64 &     # or install the package: just pkg
greywatchctl status
```

## Desktop

There is no separate tray package. The desktop app (the combined `greywatch`
package) has the tray: the capture's state, "Open Greywatch" and
"Quit Greywatch".

`greywatchctl status` as a desktop user needs the local `greywatch` group:
`sudo gpasswd -a USER greywatch`, then sign out and in. The group grants read
access only; daemon mutations still require root.

## Daemon tests

`just test` runs the portable unit tests; `just docker-test` runs everything in
a privileged container with host PID and cgroup namespaces, with an isolated network
(nftables, fanotify on a tmpfs, forced eBPF and sock_diag attribution,
the flow state machine end to end, CA trust against a fake distro layout).

## eBPF

Linux 5.8+ with cgroup v2 and sched tracepoints uses eBPF by default. Kernel
BTF is not required. Set `attribution` in `greywatchd.json` to `"auto"` for eBPF
with sock_diag fallback, `"ebpf"` to require eBPF with no fallback, or
`"sockdiag"` to force the netlink resolver. Status reports the selected backend.
Process events independently fall back to the proc connector, then a `/proc`
sweep if BPF cannot attach. The service runs in the host PID namespace because
BPF reports host PIDs.

### File rules

The local file rules (the **Rules** page of the desktop app) are enforced in
the kernel by a BPF LSM program (`internal/fsmon/bpf/localfs.bpf.c`). A Block
rule refuses the operation (`EPERM`) and reports it; a Watch rule only reports
it. The program covers opens for read or write, create, delete, rename, link,
truncate, chmod and chown. It needs `bpf` in the active LSM list
(`/sys/kernel/security/lsm`); installation does not change the host's boot
configuration.

Run `just bpf-gen` after changing a `.bpf.c` source. Commit both generated Go
bindings and `.o` files. The compiler and UAPI headers live in the test image,
which pins the clang/LLVM packages; CI regenerates the objects with
`greywall/linux/testing/bpf-generate-check.sh` and fails if they differ. Normal
`just build` remains pure Go. Enable `GREYWATCH_NET_TESTS=1` when running
`just docker-test` to include both redirected-traffic attribution backends.
The attribution object also has the UDP hooks (`cgroup/sendmsg4`, `sendmsg6`,
and UDP in the connect hooks) that record the owner of a QUIC socket.

## Install and upgrade

Build packages with `VERSION=0.1.0 just pkg`, or download a release. The
release of a tag `vVERSION` has one zip for each system and architecture, for
example `greywatch-server-ubuntu-debian-amd64-0.1.0.zip`. A server zip holds
the `greywatch-server` package, `install.sh`, and a `SHA256SUMS` file.

```sh
unzip greywatch-server-ubuntu-debian-amd64-0.1.0.zip
cd greywatch-server-ubuntu-debian-amd64
sha256sum -c SHA256SUMS
sudo ./install.sh --package ./greywatch-server_0.1.0_amd64.deb
```

`install.sh --version` downloads a package by itself, but only from a signed
release (see "Release trust and image preparation"). The release workflow does
not sign, so its releases need `--package`.

```sh
# A signed release: install minisign and obtain the trusted public key first.
sudo GREYWATCH_RELEASE_PUBLIC_KEY="$GREYWATCH_RELEASE_PUBLIC_KEY" ./install.sh \
    --version 0.1.0 --base-url https://github.com/GreyhavenHQ/greywatch/releases/download
```

For private releases, supply `GREYWATCH_RELEASE_TOKEN` in the installer's environment.
The installer uses HTTPS, chooses the native architecture and package manager,
and verifies the manifest signature before checking the selected package checksum.
Package installation starts the service. Updates preserve the CA key and the
local store, restart a running service, and leave an operator-disabled
service disabled. Remove with `apt purge greywatch-server` or `dnf remove greywatch-server`.
Removal stops interception and removes managed trust entries; purge also
removes daemon state.

The service bounds Linux capabilities and disables privilege acquisition,
SUID/SGID creation, personality changes, realtime scheduling, module writes,
kernel-log access, clock changes and writes to the cgroup hierarchy. It retains
host process and filesystem visibility for capture and writes to trust stores.
Private state and keys use explicit 0700/0600 modes; public CA files stay readable.

## Package validation

For package validation, build versions 0.0.1, 0.0.2 and 0.0.3, then run
`sudo GREYWATCH_VM_TESTS=1 greywall/linux/testing/package-lifecycle.sh` **inside a
disposable systemd VM**. The script installs packages, changes trust stores,
creates a test user, runs a one-minute request workload, upgrades, kills the
daemon to test recovery, checks sock_diag fallback, checks disabled-service
preservation, and purges the package. Artifacts go to
`/var/tmp/greywatch-validation`. Run `testing/installer-download.sh` under the
same VM guard to verify HTTPS downloads and checksum rejection against a local
test release server.

## Capture limits

Capture is asynchronous. Very short-lived processes can exit before `/proc`
identity is read, and abandoned connections can close before attribution.
These are reported as untracked/unattributed rather than assigned another
process's identity. The proxy recovers the original source through conntrack
before lookup because nftables can remap a source port during redirection.

V1 covers the host network namespace: TCP, and QUIC on UDP port 443 (see
"QUIC" below). Capture inside containers and TPM-backed keys remain outside
V1.

## QUIC (UDP 443)

Browsers send HTTP/3 (QUIC) to most AI hosts. The `greywatch` nft table has
two more chains for it, at the output hook (locally generated traffic only,
as for TCP):

- `udp_divert` sends each UDP datagram to port 443 to a kernel packet queue
  (`queue num 18263 bypass`, module `nfnetlink_queue`). The kernel holds the
  datagram until the daemon gives a verdict.
- The daemon reads the flow's first datagrams, takes the server name from the
  QUIC Initial, finds the owning process and decides the flow as it decides a
  TCP connection.
- A flow that is not rejected is released: the held datagrams continue
  from the client's own socket, unchanged, and the flow's addresses go into
  an nft set (`udp_released4` / `udp_released6`, 2 minutes). Datagrams that
  match the set skip the queue, so only the opening of a flow goes through
  the daemon. A flow that stays in use sends one datagram through the daemon
  each 2 minutes; the daemon ends a flow after 150 seconds without one.
- A flow that is denied, or whose bodies a local profile wants, is rejected
  (ICMP port unreachable). A client with a connected socket (Chromium) gets
  the error at once and uses TCP, where the redirect and the MITM apply.

Not queued: packets that already have a mark (the daemon's own sockets, and
traffic that other software marked, for example a VPN's split tunnel),
loopback and local addresses, and `exclude_cidrs`. A released datagram passes
the host firewall's own output rules after the queue, as it does without
Greywatch.

With no daemon on the queue (stopped, crashed), the kernel accepts the
datagrams (`bypass`). With a daemon, a full queue or a full socket buffer
drops them, so a process cannot fill the queue to send QUIC that gets no
verdict; clients then use TCP. A daemon that hangs but keeps the queue has
the same effect. A
kernel without `nfnetlink_queue`, or an `nft` that refuses the rules, gives a
log line ("udp diversion unavailable") and TCP-only capture; status shows
`udp_diversion: false`. `"quic_capture": false` in `greywatchd.json` turns
the diversion off.

Refused, so the client uses TCP (a rejected flow, as above):

- A flow with no owner: the socket was closed after the first datagram, more
  than one process has it open (found only with eBPF), or the identity did
  not come in time. Released, its addresses would carry QUIC with no rule and
  no record. Status counts these in `udp_unowned`. A socket of the kernel (a
  WireGuard tunnel to port 443: uid 0, no process) is let through.
- A flow with no server name (it does not open with a QUIC version 1 Initial:
  QUIC version 2, DTLS, a VPN on UDP 443), when the owner's local profile
  has network rules in enforce mode or captures bodies. The host rules and
  body hosts cannot be applied to it. Status counts these in `udp_hostless`.

Only UDP port 443 is diverted. TCP capture covers all ports; QUIC to another
port (an `Alt-Svc` port, 8443) goes out directly, with no record.

Limits: a client with an unconnected UDP socket does not see the ICMP error
of a rejected flow; it uses TCP after its own handshake timeout. Linux gives
no event when a UDP socket closes, so a flow's end is recorded up to 150
seconds late. Owner lookup: the socket is found with sock_diag (`udp_diag`)
when the flow opens; with eBPF the process comes from the connect and sendmsg
hooks, without eBPF from a `/proc` scan (about 8 ms more on the first
datagram).

`testing/quic-e2e.sh` runs real HTTP/3 through the diversion between two
network namespaces (a released flow, IPv4 and IPv6).

## Recovery

`greywatchctl ca remove` is intentionally rejected while the daemon runs. Use
`greywatchctl uninstall` or package removal to stop interception before removing
trust. The daemon disables interception when its periodic check finds system
trust missing, before attempting repair.

Filesystem monitoring keeps a process in the profile of its parent when it
execs a program that no user profile owns. It uses a bounded kernel event
queue with overflow counts. Filesystems
are discovered at startup; restart monitoring after mounting a new filesystem.
The desktop app's tray is tested on Ubuntu GNOME with AppIndicator support.
Other desktops need a compatible indicator host; installing a recommended
extension does not guarantee that an arbitrary GNOME session has enabled it.
Without one the app runs without a tray.

## Attribution and host firewall compatibility

A TCP flow whose executable identity is not resolved within 250 ms is
relayed with no interception. A flow that a rule on method or path covers,
and that is not intercepted, gets `deny_unenforceable`. With `strict` and
`enforce`, that flow is refused. A QUIC flow with no owner is refused. A QUIC
flow with no server name is refused when the owner's local profile has
network rules in `enforce` or captures bodies (see "QUIC" above). Test
application compatibility before you set network rules to `enforce`.

The eBPF backend validates an execution generation before and after executable
resolution. Sockdiag identifies a unique current socket holder and cannot prove
connect-time identity; use eBPF when historical attribution is required. Shared
socket ownership is reported as unattributed.

Transparent redirection changes the packet destination before normal output
filtering, and upstream sockets belong to the daemon. Existing UID/cgroup egress
rules therefore need deployment-specific validation. Do not assume the proxy
inherits those rules; retain controls outside the proxy where required. QUIC
is different: a released flow's datagrams stay the client's own and pass the
output rules after the queue. Only a flow that the daemon relays itself goes
out from the daemon's socket. Other software that uses a netfilter queue
(OpenSnitch, an IPS) is not affected: the queue number is Greywatch's own.

## Release trust and image preparation

Downloaded releases require `minisign` and `GREYWATCH_RELEASE_PUBLIC_KEY`, obtained
through an independent trusted channel. A checksum downloaded beside a package is
not proof of who built it. Keep a trusted copy of the installer; downloading and
executing an unchecked installer defeats manifest verification. `GREYWATCH_RELEASE_TOKEN`, if
needed for downloads, must be read-only and scoped to the release repository.
`--package` installs an explicitly selected local artifact; the operator supplies
its provenance. No signed apt/dnf repository is currently published.

No workflow holds the minisign key, so a workflow does not sign a release.
To publish a signed release, use an isolated trusted release machine: check out
the release tag, extract the tested build artifact to `greywall/linux/out`, compare
its manifest with the build output, verify `sha256sum -c SHA256SUMS`, sign the
manifest with `minisign -Sm greywall/linux/out/SHA256SUMS -s /path/to/release.key`,
then attach the packages, `SHA256SUMS`, `SHA256SUMS.minisig` and `install.sh` to
the `vVERSION` release. Do not rebuild between testing and signing.
Base container images are digest-pinned; apt dependencies still come from distro
repositories, so privileged jobs must run on disposable runners.

The daemon binds its CA to `/etc/machine-id` and rotates legacy or copied CAs when
that identity differs. New CAs permit TLS server authentication and no subordinate
CAs. Before capturing a golden image, stop the daemon, remove `/var/lib/greywatch`,
remove installed Greywatch trust,
and reset the image's machine ID using the distribution's image-building process.
Clones sharing a machine ID cannot be distinguished by this check.

Status access for a desktop user (`greywatchctl status`) requires membership in
the local `greywatch` group: an administrator runs `sudo gpasswd -a USER
greywatch`, and the user signs out and back in. If your directory policy
prohibits local membership changes, an administrator must configure the
equivalent group mapping. This group grants status read access; mutations still
require administrator approval.

Keep release secrets outside the repository's shared Actions secret scope.
