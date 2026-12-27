# Development

How to build Greywatch from source, and where the code is. The checks that CI
runs on a pull request are in [CONTRIBUTING.md](../CONTRIBUTING.md).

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
| Desktop app on Linux | WebKitGTK 4.1, GTK 3 and librsvg (development packages), a C compiler and `pkg-config`. `just build` installs them with `apt-get` or `dnf` if they are missing: it shows the command and asks for the `sudo` password. |
| Linux packages (`just pkg`) | [nfpm](https://nfpm.goreleaser.com/): `go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest` |
| Linux tests in a container (`just linux docker-test`) | Docker |

## Build

Run `just` in the repository root. Five commands are the same on macOS and on
Linux. `just` finds the system of this computer and runs the recipes for it.

```sh
just build    # build the agent and the desktop app, not signed
just run      # build, then start Greywatch on this computer
just pkg      # build the installer (macOS) or the packages (Linux)
just test     # run the Go tests, then the tests of this system's agent
just check    # typecheck, lint and test the desktop app
```

| Command | macOS | Linux |
|---|---|---|
| `just build` | The agent (app and extensions) and the desktop app | The daemon, the command-line tool and the desktop app |
| `just run` | Builds the agent with the desktop app inside, installs it in `/Applications` and starts it. Needs `APPLE_SIGNING_IDENTITY`. | Opens the desktop app with the `greywatchd` service of this computer |
| `just pkg` | The development installer, with the desktop app inside. Needs `APPLE_SIGNING_IDENTITY`. | The `greywatch` package (desktop app and agent, this computer's architecture) and the `greywatch-server` package |

The first build also makes the computer ready for the desktop app: it
installs the Node.js packages of `app/package-lock.json` and, on Linux, the
system libraries. A later build does this again only after
`package-lock.json` changes.

On Linux, the install of the system libraries changes the system packages:
the build shows the `apt-get` or `dnf` command and runs it with `sudo`.

The commands do not install Go, Rust, Node.js, Xcode, xcodegen or nfpm. If
one is missing, the command stops before the build and names each missing
tool with the command that installs it. Each command checks only the tools
it uses: `just test` needs Go (and Xcode and xcodegen on a Mac), not Node.js
or Rust.

On Linux, `just run` and `just app dev` first quit a Greywatch app that is
in operation (the installed one in the tray). The app permits one instance
for each user, so the new build cannot start beside it.

On a Mac, `just run` and `just pkg` sign the desktop app, so they need
`APPLE_SIGNING_IDENTITY`: an Apple Development identity of the Greywatch
team. Without it they stop and show how to set it. `just build` needs no
signature.

For one component only, use its name:

```sh
just mac      # list the recipes of the macOS agent (also: just macos)
just linux    # list the recipes of the Linux agent
just app      # list the recipes of the desktop app

just mac compile     # macOS app and extensions, not signed (Xcode, xcodegen)
just linux build     # Linux daemon and CLI
just app build       # desktop app, not signed
```

Each list shows only the recipes that you start yourself. The steps that
they run (for example `just app helper` or `just mac gen`) are not in the
list, but `just` still runs them by name. Each component has its own
justfile, so `just` in its directory gives the same recipes.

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
| `greywall/darwin` | macOS app, system extensions, installer |
| `greywall/linux` | Linux daemon `greywatchd`, packages |
| `greywall/internal` | Shared capture code |
| `internal/greyproxy/` | Rule engine, event format, protocol dissectors |
| `internal/local/` | Local store, writer, local API, MCP helper `greywatch-ai` |
| `app/` | Desktop app (Tauri 2 and React) |

## More documentation

- The **Docs** page of the desktop app: profiles, AI agents (MCP), capture
  audit. The source is in `app/src/docs`.
- [`greywall/linux/README.md`](../greywall/linux/README.md)
- [`DESIGN.md`](../greywall/darwin/DESIGN.md), [`RULES.md`](../greywall/darwin/RULES.md) and [`THREAT-MODEL.md`](../greywall/darwin/THREAT-MODEL.md) in `greywall/darwin`
