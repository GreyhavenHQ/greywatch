# Greywatch

**See what your AI agents do on your computer.** Greywatch records what
Claude Code, Codex, Cursor and other programs send, read, run and change, and
keeps the record on the same computer.

No server. No account. The captured data stays on the device, unless you
connect an AI model to it (see **Ask** below).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/agent-timeline-dark.png">
  <img src="docs/images/agent-timeline-light.png" alt="A Claude Code session as a timeline: the prompt, the reply, the command that the agent ran, and its processes and connections">
</picture>

*One agent session, step by step: each model call, and the commands, file
changes and connections that followed it. The screenshots show sample data.*

[Install](#install) · [What it records](#what-it-records) · [Build from source](#build-from-source) · [License](#license)

## Why

An AI agent runs with your rights. It can read your SSH keys, change your
shell profile and send data to any host. Greywatch answers three questions:

- **What did the agent do?** Its commands, files, hosts and model calls, in
  order.
- **Did it touch something it should not?** Reads of keys and credentials,
  and changes outside its project folder, get a flag.
- **Can I stop it?** File rules deny reads and changes, for one program or
  for all.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/sensitive-files-dark.png">
  <img src="docs/images/sensitive-files-light.png" alt="The Files page: reads of AWS credentials, an SSH key and other sensitive files, with the program and the result; one read is denied">
</picture>

*Sensitive files: which program read or changed a key, a credential or a
startup file, and if a rule denied it. "Block this" starts a new rule.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/file-rules-dark.png">
  <img src="docs/images/file-rules-light.png" alt="The Rules page: presets for Claude Code that block reading secrets, changes to shell and startup files, and deletes outside a chosen folder">
</picture>

*File rules: turn on a preset, or write your own rule. "Watch" only reports,
"Block" stops the operation.*

## Features

- **Browse.** The desktop app shows activity, files, AI conversations,
  destinations and a timeline for each agent session.
- **Set rules.** A file rule can deny reads or changes of a path for a
  program. Greywatch asks for your password or biometrics before a rule or a
  setting changes.
- **Ask.** An AI agent on the same computer can read the record through the
  local MCP server `greywatch-ai`. Its tools are read-only, and it is off
  until you turn it on. The app can also run an analysis with a model that
  you configure (any OpenAI-compatible URL).
- **Check.** The capture audit lists what Greywatch could not record, and
  why.

### Every connection

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/activity-dark.png">
  <img src="docs/images/activity-light.png" alt="The Activity page: connections of Claude Code, Codex, node and npm with host, encryption and bytes">
</picture>

*The Activity page: which program connected to which host, how much it sent,
and if the key exchange is post-quantum.*

### Every conversation

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/conversation-dark.png">
  <img src="docs/images/conversation-light.png" alt="An AI conversation: the prompt of the user, the replies of the assistant, and its tool calls with token counts">
</picture>

*A conversation, read from the captured requests: prompts, replies, tool calls
and token counts.*

## Install

Get the package for your system from the [Releases](../../releases) page. If
there is no release for your system yet, [build from source](#build-from-source).

**macOS 15 or later.** Open the `.pkg` file. The installer guides you
through the approvals that macOS needs: two system extensions, Full Disk
Access, the proxy configuration and the certificate.

**Linux** (`amd64` and `arm64`). Unpack the zip for your distribution, then
install the package in it:

```sh
sudo apt install ./greywatch_*.deb   # Ubuntu, Debian
sudo dnf install ./greywatch_*.rpm   # Fedora, RHEL
```

The `greywatch-server-…` zips have the service without the desktop app.

## Platforms

| Platform | Network capture | File capture | Status |
|---|---|---|---|
| macOS | Network Extension | Endpoint Security | Main platform |
| Linux | nftables and eBPF | fanotify and BPF LSM | In test |

## What it records

| Activity | Recorded by default |
|---|---|
| Network connections | Every connection of every program: program, host, bytes, times |
| HTTP requests and responses | The bodies of requests to AI services. You select other hosts in the settings |
| AI conversations | Prompts, replies, tool calls, model and token counts, read from the captured requests |
| File changes | Every create, write, rename and delete, with the program that made it |
| File reads | Reads of sensitive files (SSH and GPG keys, cloud credentials, browser logins). Reads of all files are optional |
| Processes | The process tree, command lines and exits of each agent session |

To read HTTPS bodies, Greywatch makes a certificate authority on the device
and decrypts only the connections that the settings select. The private key
of this authority does not leave the device.

## How the data is stored

- One SQLite file for each day and each kind of event, in a store for each
  user.
- Bodies, headers and conversation text are encrypted. The key stays on the
  device (on macOS, in the Keychain).
- Credential headers (`Authorization`, cookies, API keys) are removed before
  an event is stored.
- You set how many days to keep and how much disk space to use.

## Build from source

### Prerequisites

| Tool | Necessary for | Version |
|---|---|---|
| [Go](https://go.dev/dl/) | All builds | The `go` line in `go.mod`. Go downloads the `toolchain` release of that file itself. |
| [`just`](https://github.com/casey/just) | The recipes in the sections below | A current release |
| [Node.js](https://nodejs.org/) | Desktop app | 22 (the version that CI uses) |
| [Rust](https://rustup.rs/) | Desktop app | 1.80 or later |

The Go code needs only Go: `go build ./... && go test ./...`.

Install the tools:

```sh
# macOS (Homebrew)
brew install go just node@22 rustup
brew link node@22 && rustup default stable

# Linux: Go and Node.js from their sites or your distribution, then
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo install just
```

Some builds need more:

| Build | Also install |
|---|---|
| macOS app and extensions | Xcode, and `brew install xcodegen` |
| Desktop app on Linux (Debian, Ubuntu) | `sudo apt-get install libwebkit2gtk-4.1-dev librsvg2-dev libayatana-appindicator3-dev` |
| Linux packages (`just linux pkg`) | [nfpm](https://nfpm.goreleaser.com/): `go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest` |
| Linux tests in a container (`just linux docker-test`) | Docker |

### Build

Run `just` in the repository root. It lists the recipes for all components.

```sh
just app deps        # one time: the desktop app's Node.js packages
just build           # the agent and the desktop app of this computer's OS, not signed
just test            # the Go tests, then the tests of this OS's agent

just mac compile     # macOS app and extensions, not signed (Xcode, xcodegen)
just linux build     # Linux daemon and CLI
just app build       # desktop app, not signed
```

`just mac`, `just linux` and `just app` without a recipe list
the recipes of that component. Each component has its own justfile, so `just`
in its directory gives the same recipes.

To run the desktop app without the capture service, start a test store and
the app in two terminals:

```sh
just app devapi
just app dev
```

The macOS system extensions run only with a signature from an Apple
developer team that has the Network Extension and Endpoint Security
entitlements. The README in each
platform directory has the details.

## Layout

| Path | Content |
|---|---|
| `greywall/ee/darwin` | macOS app, system extensions, installer |
| `greywall/ee/linux` | Linux daemon `greywatchd`, packages |
| `greywall/internal/ee` | Shared capture code |
| `greyproxy/` | Rule engine, event format, protocol dissectors |
| `local/` | Local store, writer, local API, MCP helper `greywatch-ai` |
| `app/` | Desktop app (Tauri 2 and React) |

## More documentation

- The **Docs** page of the desktop app: profiles, AI agents (MCP), capture
  audit. The source is in `app/src/docs`.
- `greywall/ee/linux/README.md`
- `greywall/ee/darwin/DESIGN.md`, `RULES.md`, `THREAT-MODEL.md`

## License

Apache License 2.0, see [LICENSE](LICENSE). The BPF programs have a dual
license (BSD-2-Clause or GPL-2.0), and the code from GOST keeps its MIT
License. See [NOTICE](NOTICE).

The installers also contain code from other projects. Their licenses are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt), which
`scripts/third-party-licenses.py` generates.
