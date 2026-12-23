# Rules: the local layer on macOS

| Field | Details |
|-------|---------|
| **Spans** | `internal/local/profile` (the model) · `core/` (network extension) · `esfcore/` (Endpoint Security extension) |

## Model

The rules are the user's own **profiles**, plus a built-in **default profile**
that owns every process no user profile owns. Together they are the **local
layer** (`internal/local/profile`). There is one layer file per user. The desktop app
edits it.

A profile is defined by **match rules over binary identity**, not by
destination host:

```json
{ "id": "claude-code", "name": "Claude Code", "rules": [
  { "team_id": "Q6L2SF6YDW", "signing_id": "com.anthropic.claude-code" },
  { "team_id": "Q6L2SF6YDW", "signing_id_prefix": "com.anthropic.claudefordesktop." },
  { "cdhash": "..." },
  { "path": "/usr/bin/*" }
],
  "monitor_hosts": ["claude.ai", "*.claude.ai"],
  "exclude_hosts": ["telemetry.claude.ai"],
  "capture_bodies": true }
```

- **Within a match rule**: the present fields are AND'd (an empty rule matches
  nothing). `signing_id_prefix` is a prefix match on `signing_id`; `path` and
  `script_glob` are globs; `cdhash` is case-insensitive.
- **Across match rules**: any rule that matches gives the process to the
  profile.
- **Order**: the user's profiles first; the first identity match wins, with no
  fall-through. A process that no user profile matches goes to the default
  profile (unless the default profile is off or skips that process).
- **Host scope** (`monitor_hosts`, `exclude_hosts`): which destinations of the
  profile's processes are reported. An empty `monitor_hosts` means every
  destination. A bare hostname matches only that exact host; a leading `*.`
  matches subdomains at any depth, not the apex. `exclude_hosts` always wins.
- **Path scope** (`monitor_paths`, `exclude_paths`): the same for file events.
  Patterns are absolute or home-relative (`~/`).

## Delivery

The host app (`GreywatchEE`) runs as the user. It pushes the user's layer
(`profile.Push`: uid, home, the layer file, the learned bypass) to both
extensions:

- to the network extension over the provider-message channel
  (`gw_set_local_layer`);
- to the Endpoint Security extension over XPC (`gwfs_set_local_layer`). The
  extension accepts a push only for the uid of the XPC caller. It keeps the
  last layer of each user in its own storage and applies it at start.

The extensions hold one compiled layer per uid. A flow or a file operation is
decided by the layer of the uid of its process. A uid with no layer has no
capture.

## Network

Per flow, the network extension resolves the identity of the process, reads
the destination name (TLS SNI or HTTP `Host`), and asks the layer
(`Layer.Flow`):

- **Report**: each matched flow gives one net event when the connection
  closes (metadata: destination, bytes, duration, result).
- **Bodies** (`capture_bodies`, `body_hosts`): the flow is intercepted (MITM)
  and each request and response is recorded. The default profile captures
  bodies only for the AI hosts, unless the user adds hosts or turns on all
  hosts. Interception needs the MITM CA to be trusted. A plain HTTP flow is
  read off the relay with no interception.
- **Network rules** (`access_rules`, `default_action`, `enforcement_mode`,
  `strict`): an ordered, first-match-wins list of allow/deny rules over host,
  method and path.
  - `enforcement_mode` `off`: the rules are not in force. `shadow`: the result
    is reported (`would_deny`), the flow continues. `enforce`: a deny blocks.
  - A host-level deny closes the flow before a byte is sent.
  - A rule on method or path can be decided only on an intercepted flow. The
    request is held, and a denied request gets a refusal. If the flow cannot
    be intercepted, the result is `deny_unenforceable` and the flow continues;
    with `strict` and `enforce`, the flow is refused.
- **Learned bypass**: when a client rejects the forged certificate, or a
  server wants a client certificate, the extension records the (program,
  host) pair and relays later flows of that pair with no interception. The
  entries are per user. The host app stores them and sends them with each
  push.

## Files

The Endpoint Security extension tracks the processes that a profile owns, and
their children. A child that runs a program no user profile owns stays in the
profile of its parent.

- **Report**: file changes in the profile's path scope. Read-only opens are
  reported only with `fs_reads`.
- **Sensitive reads** (`sensitive_paths`, plus built-in defaults): a read
  under a sensitive location is recorded for every process.
- **File rules**, two chains:
  - the profile's chain (`fs_rules`, `fs_presets`, `fs_enforcement_mode`);
  - the **all-programs** chain (`all_programs`), for every process. A rule of
    this chain can have `except` (programs it does not apply to).

  The stronger outcome of the two chains wins (deny > would_deny > allow >
  observe). In the desktop app the two modes are **Watch** (`shadow`: report
  `would_deny`) and **Block** (`enforce`: the AUTH client refuses the
  operation).
- A built-in rule protects the layer file: only the host app can change it.

## Tests

- `internal/local/profile`: matching, scopes, network rules, file rules, presets.
- `core/`: `local_*_test.go`, the relay, MITM, QUIC and net event tests.
- `esfcore/`: `local_*_test.go`, the process tree, AUTH and fs event tests.
