# Greywatch: one place to run the recipes of all components.
#
#   just                 list the recipes of this file
#   just build           the agent and the desktop app for this computer's OS
#   just mac             list the recipes of the macOS agent
#   just mac compile     run one of them (same as `just compile` in its folder)
#
# Each component keeps its own justfile, and `just` in its folder works as
# before. The component recipes below pass all their arguments to it.

set positional-arguments := true

just := quote(just_executable())

# List the recipes of this file.
default:
    @{{ just }} --list --unsorted

# --- Components: `just <component>` lists its recipes -------------------------

# macOS agent: host app, system extensions, installer (greywall/ee/darwin).
[group('component')]
[working-directory('greywall/ee/darwin')]
mac *args:
    @{{ just }} "$@"

# Linux agent: daemon, CLI, packages (greywall/ee/linux).
[group('component')]
[working-directory('greywall/ee/linux')]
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

[group('all')]
[linux]
build: (linux "build") (app "build")


# Build the development installer: the agent with the desktop app inside.
[group('all')]
[macos]
pkg: (mac "pkg-local")

[group('all')]
[linux]
pkg: (linux "pkg")


# macOS: build the agent with the desktop app inside, install it and start it.
[group('all')]
[macos]
run: (mac "run-local")

# Run the Go tests of all packages, then the tests of this OS's agent.
[group('all')]
[macos]
test: go-test (mac "test-swift")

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
