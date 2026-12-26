# Greywatch: one place to run the recipes of all components.
#
#   just                 list the recipes of this file
#   just build           the agent and the desktop app for this computer's OS
#   just mac             list the recipes of the macOS agent (also: just macos)
#   just mac compile     run one of them (same as `just compile` in its folder)
#   just linux           list the recipes of the Linux agent
#   just app             list the recipes of the desktop app
#
# `just mac` is for a Mac. `just linux` is for a Linux computer, or for a Mac
# with Docker (docker-test). In `just app`, the list shows the recipes of this
# computer's system only.
#
# Each component keeps its own justfile, and `just` in its folder works as
# before. The component recipes below pass all their arguments to it.

set positional-arguments := true

just := quote(just_executable())

# List the recipes of this file.
default:
    @{{ just }} --list --unsorted

# --- Components: `just <component>` lists its recipes -------------------------

# macOS agent: host app, system extensions, installer (greywall/darwin).
[group('component')]
[working-directory('greywall/darwin')]
mac *args:
    @{{ just }} "$@"

alias macos := mac

# Linux agent: daemon, CLI, packages (greywall/linux).
[group('component')]
[working-directory('greywall/linux')]
linux *args:
    @{{ just }} "$@"


# Desktop app (app, Tauri).
[group('component')]
[working-directory('app')]
app *args:
    @{{ just }} "$@"

# --- All components of this computer's OS -------------------------------------

# Build the agent and the desktop app, unsigned (a check that all compiles).
[group('all')]
[macos]
build: (mac "compile") (app "build")

# Build the agent and the desktop app (a check that all compiles).
[group('all')]
[linux]
build: (linux "build") (app "build")


# Build the development installer: the agent with the desktop app inside.
[group('all')]
[macos]
pkg: (mac "pkg-local")

# Build the Linux packages (deb, rpm).
[group('all')]
[linux]
pkg: (linux "pkg")


# macOS: build the agent with the desktop app inside, install it and start it.
[group('all')]
[macos]
run: (mac "run-local")

# Linux: run the desktop app with the greywatchd of this computer.
[group('all')]
[linux]
run: (app "run")

# Run the Go tests of all packages, then the tests of this OS's agent.
[group('all')]
[macos]
test: go-test (mac "test-swift")

# Run the Go tests of all packages.
[group('all')]
[linux]
test: go-test


# Typecheck the desktop app's UI, lint and test its Rust shell.
[group('all')]
check: (app "check")

# The Go tests of all packages (agent cores, proxy, local store and API).
[group('all')]
go-test:
    go test ./...
