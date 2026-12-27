#!/usr/bin/env bash
# Checks that the build tools are installed, before a build starts. It names
# each missing tool with the command that installs it, then stops. It installs
# nothing: these tools are a one-time setup (docs/development.md).
#
#   check-tools.sh <part>...
#
#   agent   this system's agent: Go; on macOS also Xcode and xcodegen
#   app     the desktop app and its helper: Go, cargo (Rust), npm (Node.js)
#   nfpm    the Linux packages: nfpm
#
# Each recipe names only the parts it builds, so a person who works on the
# agent only needs no Node.js and no Rust for `just test`.
set -euo pipefail
os=$(uname -s)
missing=0
seen=" "
need() { # need <command> <name> <how to install>
    case "$seen" in *" $2 "*) return 0 ;; esac
    seen="$seen$2 "
    command -v "$1" >/dev/null 2>&1 && return 0
    [ "$missing" = 1 ] || echo "These build tools are not installed:" >&2
    missing=1
    printf '  %-10s %s\n' "$2" "$3" >&2
}
need_go() {
    if [ "$os" = Darwin ]; then
        need go Go "brew install go"
    else
        need go Go "https://go.dev/doc/install (the version in go.mod)"
    fi
}
[ "$#" -gt 0 ] || { echo "check-tools.sh: give agent, app or nfpm" >&2; exit 2; }
for arg in "$@"; do
    case "$arg" in
        agent)
            need_go
            if [ "$os" = Darwin ]; then
                # With only the Command Line Tools, xcodebuild is there but refuses to run.
                if ! xcodebuild -version >/dev/null 2>&1; then
                    need xcodebuild-missing Xcode "install Xcode from the App Store, then: sudo xcode-select -s /Applications/Xcode.app"
                fi
                need xcodegen xcodegen "brew install xcodegen"
            fi
            ;;
        app)
            need_go
            if [ "$os" = Darwin ]; then
                need cargo Rust "brew install rustup && rustup-init"
                need npm Node.js "brew install node@22"
            else
                need cargo Rust "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
                need npm Node.js "version 22: https://nodejs.org/en/download"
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
