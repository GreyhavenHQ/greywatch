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
| Linux packages (`just linux pkg`) | [nfpm](https://nfpm.goreleaser.com/): `go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest` |
| Linux tests in a container (`just linux docker-test`) | Docker |

## Build

Run `just` in the repository root. It lists the recipes for all components.

```sh
just build           # the agent and the desktop app of this computer's OS, not signed
just test            # the Go tests, then the tests of this OS's agent

just mac compile     # macOS app and extensions, not signed (Xcode, xcodegen)
just linux build     # Linux daemon and CLI
just app build       # desktop app, not signed
```

The first `just build` (and `just app build`, `dev` or `check`) also makes the
computer ready for the desktop app: it installs the Node.js packages of
`app/package-lock.json` and, on Linux, the system libraries. A later build does
this again only after `package-lock.json` changes. `just app ready` does only
this step.

Some recipes exist on one system only. The list of `just app` puts them under
"macOS only" or "Linux only", and shows only those of this computer's system.
For example, `just app run` on a Mac builds with an Apple signature and opens
the app with the installed Greywatch; on Linux it runs the app with the
`greywatchd` of the computer. `just macos` is the same as `just mac`.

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
