# Greywatch

Greywatch is a desktop app that shows you what AI coding agents do on your
computer. You run Claude Code, Codex or Cursor as you normally would, and it
keeps a log of the commands they run, the files they change, the hosts they
connect to and what they send to the model. File and process activity is
recorded at the kernel level, so the log doesn't depend on what the agent says
it did.

The log stays on your computer. There is no account to create and no server
behind it. Nothing in it goes to an AI model unless you connect one yourself
(see "Ask" under [Features](#features)).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/agent-timeline-dark.png">
  <img src="docs/images/agent-timeline-light.png" alt="A Claude Code session as a timeline: the prompt, the reply, the command that the agent ran, and its processes and connections">
</picture>

*A Claude Code session in the timeline. All screenshots on this page use
sample data.*

## Why

Coding agents run under your user account, so they can read whatever you can:
SSH keys, cloud credentials, your shell config. Usually that's fine. But it's
hard to tell afterwards what an agent actually touched, because its own output
only shows part of the story.

Greywatch gets its information from the operating system instead. On macOS, the
kernel reports file and process events through Apple's Endpoint Security
framework, and a Network Extension sees the connections. On Linux, eBPF
programs in the kernel do most of this work, together with fanotify and
nftables.

That means you see the agent's commands and also what those commands did, like
a test run that reads `~/.aws/credentials` or an install script that connects
to a host you've never heard of.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/sensitive-files-dark.png">
  <img src="docs/images/sensitive-files-light.png" alt="The Files page: reads of AWS credentials, an SSH key and other sensitive files, with the program and the result; one read is denied">
</picture>

*Who read or changed a sensitive file. At the top, a rule has blocked a second
read of the AWS credentials.*

If you'd rather not have that happen again, you can block it. The check happens
in the same place, before the file is opened, so the program gets an error and
not the contents.

File rules apply to one program or to all of them, and there are presets for
the common cases, such as secrets and shell startup files. If you're not sure
about a rule, set it to "Watch" first and see what it would have caught.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/file-rules-dark.png">
  <img src="docs/images/file-rules-light.png" alt="The Rules page: presets for Claude Code that block reading secrets, changes to shell and startup files, and deletes outside a chosen folder">
</picture>

*File rules for Claude Code.*

The Activity page lists network connections, with the program that made each
one and how much it sent:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/activity-dark.png">
  <img src="docs/images/activity-light.png" alt="The Activity page: connections of Claude Code, Codex, node and npm with host, encryption and bytes">
</picture>

And because Greywatch reads the requests to the AI services, you can go back to
any conversation with its prompts, replies and tool calls:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/conversation-dark.png">
  <img src="docs/images/conversation-light.png" alt="An AI conversation: the prompt of the user, the replies of the assistant, and its tool calls with token counts">
</picture>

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
