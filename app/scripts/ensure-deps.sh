#!/usr/bin/env bash
# Makes this computer ready for a build of the desktop app. The build recipes
# of the justfile run it first, so that one command is enough:
#
#   1. Linux: the system libraries that the Rust shell links (WebKitGTK,
#      GTK 3, librsvg) and a C compiler. If one is missing, this installs the
#      packages with apt-get or dnf. That needs root: it shows the command and
#      runs it with sudo.
#   2. The Node.js packages of package-lock.json (npm ci), if node_modules is
#      missing, not complete (no tauri or tsc command) or older than
#      package-lock.json.
#
# It does nothing when all is there. It does not install Go, Node.js or Rust:
# ../../scripts/check-tools.sh names the ones that are missing, first.
set -euo pipefail
app=$(cd "$(dirname "$0")/.." && pwd)
"$app/../scripts/check-tools.sh" app

if [ "$(uname -s)" = Linux ]; then
    missing=()
    command -v cc >/dev/null 2>&1 || missing+=("a C compiler")
    if command -v pkg-config >/dev/null 2>&1; then
        for lib in webkit2gtk-4.1 gtk+-3.0 librsvg-2.0; do
            pkg-config --exists "$lib" || missing+=("$lib")
        done
    else
        missing+=(pkg-config)
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        if command -v apt-get >/dev/null 2>&1; then
            # A new computer can have old package lists: install fails without this.
            update=(apt-get update)
            install=(apt-get install -y pkg-config build-essential libwebkit2gtk-4.1-dev librsvg2-dev libayatana-appindicator3-dev)
        elif command -v dnf >/dev/null 2>&1; then
            # No tray library here: RHEL has it in EPEL only, and the build
            # does not need it (the app loads it when it starts).
            install=(dnf install -y pkgconf-pkg-config gcc webkit2gtk4.1-devel gtk3-devel librsvg2-devel)
        else
            echo "The desktop app needs these, and they are not installed: ${missing[*]}" >&2
            echo "Install the development packages of WebKitGTK 4.1, GTK 3 and librsvg, a C compiler and pkg-config." >&2
            exit 1
        fi
        echo "The desktop app needs these, and they are not installed: ${missing[*]}"
        if [ "$(id -u)" = 0 ]; then
            [ -z "${update+x}" ] || { echo "Running: ${update[*]}"; "${update[@]}"; }
            echo "Running: ${install[*]}"
            "${install[@]}"
        elif [ -t 0 ] || sudo -n true 2>/dev/null; then
            [ -z "${update+x}" ] || { echo "Running: sudo ${update[*]}"; sudo "${update[@]}"; }
            echo "Running: sudo ${install[*]}"
            sudo "${install[@]}"
        else
            echo "Run this, then build again: ${update+sudo ${update[*]} && }sudo ${install[*]}" >&2
            exit 1
        fi
    fi
fi

# npm writes node_modules/.package-lock.json when it installs. The commands
# are there only after a complete install: an interrupted one can leave the
# file without them.
if [ ! -f "$app/node_modules/.package-lock.json" ] ||
    [ "$app/package-lock.json" -nt "$app/node_modules/.package-lock.json" ] ||
    [ ! -x "$app/node_modules/.bin/tauri" ] || [ ! -x "$app/node_modules/.bin/tsc" ]; then
    echo "Installing the Node.js packages of package-lock.json (npm ci)"
    (cd "$app" && npm ci --no-audit --no-fund)
fi
