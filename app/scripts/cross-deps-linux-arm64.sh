#!/usr/bin/env bash
# Installs what an amd64 Debian/Ubuntu host needs to cross-build the desktop
# app for arm64 (prod-linux.yml): the arm64 builds of WebKitGTK and the other
# C libraries the app links (multiarch), and the aarch64 C toolchain. Run as
# root or with sudo. Build afterwards with the variables in
# cross-env-linux-arm64.sh.
#
# Ubuntu serves arm64 from ports.ubuntu.com, not from the amd64 archive, so
# the existing sources are limited to amd64 and a ports source is added.
# Debian serves every architecture from the same mirror.
set -euo pipefail
[ "$(dpkg --print-architecture)" = amd64 ] || { echo "cross-deps: run on an amd64 host" >&2; exit 2; }
sudo=; [ "$(id -u)" -eq 0 ] || sudo=sudo
. /etc/os-release
if [ "${ID:-}" = ubuntu ]; then
    codename=${VERSION_CODENAME:?no VERSION_CODENAME in /etc/os-release}
    # deb822 sources (Ubuntu 24.04 and later)
    for f in /etc/apt/sources.list.d/*.sources; do
        [ -e "$f" ] || continue
        grep -q '^Architectures:' "$f" || $sudo sed -i '/^Types:/a Architectures: amd64' "$f"
    done
    # one-line sources (Ubuntu 22.04)
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
        [ -e "$f" ] || continue
        $sudo sed -i -E -e 's/^deb (https?:)/deb [arch=amd64] \1/' \
            -e '/^deb \[/{/arch=/!s/^deb \[/deb [arch=amd64 /}' "$f"
    done
    $sudo tee /etc/apt/sources.list.d/ubuntu-ports-arm64.sources >/dev/null <<SRC
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports
Suites: $codename $codename-updates $codename-security
Components: main restricted universe multiverse
Architectures: arm64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SRC
fi
$sudo dpkg --add-architecture arm64
$sudo apt-get update
# --force-overwrite: some arm64 -dev packages (libpango1.0-dev on Ubuntu
# 24.04) ship a GObject introspection file (/usr/share/gir-1.0) that differs
# from the amd64 package's copy, and dpkg refuses the second one. The app
# build does not read those files.
$sudo apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-overwrite \
    gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross pkg-config file \
    libwebkit2gtk-4.1-dev:arm64 librsvg2-dev:arm64 libdbus-1-dev:arm64
