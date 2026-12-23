# Greywatch

Greywatch records what the programs on your computer do on the network and
in the file system, and keeps the record on the same computer. It is made
for people who run AI agents (Claude Code, Codex, Cursor and others) and want
to see what these agents send, read and change.

Greywatch has no server and no account. The captured data stays on the
device.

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

## What you can do with it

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

## How the data is stored

- One SQLite file for each day and each kind of event, in a store for each
  user.
- Bodies, headers and conversation text are encrypted. The key stays on the
  device (on macOS, in the Keychain).
- Credential headers (`Authorization`, cookies, API keys) are removed before
  an event is stored.
- You set how many days to keep and how much disk space to use.

## Platforms

| Platform | Network capture | File capture | Status |
|---|---|---|---|
| macOS | Network Extension | Endpoint Security | Main platform |
| Linux | nftables and eBPF | fanotify and BPF LSM | In test |

## Layout

| Path | Content |
|---|---|
| `greywall/darwin` | macOS app, system extensions, installer |
| `greywall/linux` | Linux daemon `greywatchd`, packages |
| `greywall/internal` | Shared capture code |
| `internal/greyproxy/` | Rule engine, event format, protocol dissectors |
| `internal/local/` | Local store, writer, local API, MCP helper `greywatch-ai` |
| `app/` | Desktop app (Tauri 2 and React) |

## Prerequisites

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

## Build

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

## More documentation

- The **Docs** page of the desktop app: profiles, AI agents (MCP), capture
  audit. The source is in `app/src/docs`.
- `greywall/linux/README.md`
- `greywall/darwin/DESIGN.md`, `RULES.md`, `THREAT-MODEL.md`

## License

Apache License 2.0, see [LICENSE](LICENSE). The BPF programs have a dual
license (BSD-2-Clause or GPL-2.0), and the code from GOST keeps its MIT
License. See [NOTICE](NOTICE).

The installers also contain code from other projects. Their licenses are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt), which
`scripts/third-party-licenses.py` generates.
