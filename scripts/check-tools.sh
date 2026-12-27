#!/usr/bin/env bash
# Checks that the build tools are installed, before a build starts. It names
# each missing tool with the command that installs it, then stops. It installs
# nothing: these tools are a one-time setup (docs/development.md).
#
#   check-tools.sh [agent] [nfpm]
#
# Always: go, cargo (Rust) and npm (Node.js), for the desktop app and its
# helper. `agent` adds the tools of this system's agent (macOS: Xcode and
# xcodegen). `nfpm` adds nfpm (Linux packages).
set -euo pipefail
os=$(uname -s)
missing=0
need() { # need <command> <name> <how to install>
    command -v "$1" >/dev/null 2>&1 && return 0
    [ "$missing" = 1 ] || echo "These build tools are not installed:" >&2
    missing=1
    printf '  %-10s %s\n' "$2" "$3" >&2
}
if [ "$os" = Darwin ]; then
    need go Go "brew install go"
    need cargo Rust "brew install rustup && rustup-init"
    need npm Node.js "brew install node@22"
else
    need go Go "https://go.dev/doc/install (the version in go.mod)"
    need cargo Rust "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    need npm Node.js "version 22: https://nodejs.org/en/download"
fi
for arg in "$@"; do
    case "$arg" in
        agent)
            if [ "$os" = Darwin ]; then
                # With only the Command Line Tools, xcodebuild is there but refuses to run.
                if ! xcodebuild -version >/dev/null 2>&1; then
                    need xcodebuild-missing Xcode "install Xcode from the App Store, then: sudo xcode-select -s /Applications/Xcode.app"
                fi
                need xcodegen xcodegen "brew install xcodegen"
            fi
            ;;
        nfpm) need nfpm nfpm "go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest (and put \$(go env GOPATH)/bin in PATH)" ;;
        *) echo "check-tools.sh: unknown argument $arg" >&2; exit 2 ;;
    esac
done
if [ "$missing" = 1 ]; then
    echo "Install them, open a new terminal, then run the command again. See docs/development.md." >&2
    exit 1
fi
