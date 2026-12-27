# Greywatch: one place to run the recipes of all components.
#
# The five commands below are the same on macOS and on Linux. `just` finds the
# system of this computer and runs the recipes for it:
#
#   just build    build the agent and the desktop app, not signed
#   just run      build, then start Greywatch on this computer
#   just pkg      build the installer (macOS) or the packages (Linux)
#   just test     run the tests
#   just check    typecheck, lint and test the desktop app
#
# For one component only:
#
#   just mac      list the recipes of the macOS agent (also: just macos)
#   just linux    list the recipes of the Linux agent
#   just app      list the recipes of the desktop app
#   just mac compile     run one of them (same as `just compile` in its folder)
#
# Each component keeps its own justfile, and `just` in its folder works as
# before. The component recipes below pass all their arguments to it.

set positional-arguments := true

just := quote(just_executable())

# List the recipes of this file.
[private]
default:
    @{{ just }} --list --unsorted

# Stop with the list of the build tools that are not installed (and how to
# install each), before a build starts.
[private]
tools *kinds:
    @scripts/check-tools.sh "$@"

# --- All components of this computer's OS -------------------------------------

# Build the agent and the desktop app, unsigned (a check that all compiles).
[group('this computer')]
[doc('Build the agent and the desktop app, not signed')]
[macos]
build: (tools "agent" "app") (mac "compile") (app "build")

# Build the agent and the desktop app (a check that all compiles).
[group('this computer')]
[doc('Build the agent and the desktop app, not signed')]
[linux]
build: (tools "agent" "app") (linux "build") (app "build")


# Build the development installer: the agent with the desktop app inside.
[group('this computer')]
[doc('Build the installer (macOS) or the packages (Linux), with the desktop app inside')]
[macos]
pkg: (tools "agent" "app") (mac "pkg-local")

# Build the Linux packages (deb, rpm): `greywatch` (the desktop app with the
# agent, for this computer's architecture) and `greywatch-server`. Needs nfpm.
[group('this computer')]
[doc('Build the installer (macOS) or the packages (Linux), with the desktop app inside')]
[linux]
pkg: (tools "agent" "app" "nfpm") (app "linux-binary") (linux "pkg")


# macOS: build the agent with the desktop app inside, install it and start it.
[group('this computer')]
[doc('Build, then start Greywatch on this computer')]
[macos]
run: (tools "agent" "app") (mac "run-local")

# Linux: run the desktop app with the greywatchd of this computer.
[group('this computer')]
[doc('Build, then start Greywatch on this computer')]
[linux]
run: (app "run")

# Run the Go tests of all packages, then the tests of this OS's agent.
[group('this computer')]
[doc('Run the Go tests, then the tests of the agent of this system')]
[macos]
test: (tools "agent") go-test (mac "test-swift")

# Run the Go tests of all packages.
[group('this computer')]
[doc('Run the Go tests, then the tests of the agent of this system')]
[linux]
test: (tools "agent") go-test


# Typecheck the desktop app's UI, lint and test its Rust shell.
[group('this computer')]
[doc('Typecheck, lint and test the desktop app')]
check: (app "check")

# The Go tests of all packages (agent cores, proxy, local store and API).
[private]
go-test:
    go test ./...

# --- Components: `just <component>` lists its recipes -------------------------

# macOS agent: host app, system extensions, installer (greywall/darwin).
[doc('macOS agent: `just mac` lists its recipes')]
[group('one component')]
[working-directory('greywall/darwin')]
mac *args:
    @{{ just }} "$@"

alias macos := mac

# Linux agent: daemon, CLI, packages (greywall/linux).
[doc('Linux agent: `just linux` lists its recipes')]
[group('one component')]
[working-directory('greywall/linux')]
linux *args:
    @{{ just }} "$@"


# Desktop app (app, Tauri).
[doc('Desktop app: `just app` lists its recipes')]
[group('one component')]
[working-directory('app')]
app *args:
    @{{ just }} "$@"
