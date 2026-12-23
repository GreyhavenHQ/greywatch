#!/bin/sh
# Split the Linux packages that greywall/linux/packaging/build.sh made into
# one folder per system, for one download each (prod-linux.yml uploads each
# folder as its own artifact):
#
#   greywatch-ubuntu-debian-amd64          desktop .deb, Intel/AMD
#   greywatch-ubuntu-debian-arm64          desktop .deb, ARM
#   greywatch-fedora-rhel-amd64            desktop .rpm, Intel/AMD
#   greywatch-fedora-rhel-arm64            desktop .rpm, ARM
#   greywatch-server-ubuntu-debian-amd64   server .deb, Intel/AMD
#   ... and the same three more for servers.
#
# A desktop folder holds only the combined package (greywatch: the service
# and the desktop app), so a user cannot double-click the wrong file. A
# server folder holds only greywatch-server (the service, no desktop libraries)
# and install.sh. Each has its own SHA256SUMS and a README.txt.
#
# Usage: split-linux-packages.sh OUT_DIR DIST_DIR
set -eu
out=${1:?usage: split-linux-packages.sh OUT_DIR DIST_DIR}
dist=${2:?usage: split-linux-packages.sh OUT_DIR DIST_DIR}

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# one prints the single file that matches a pattern; no match or two
# matches (stale outputs) are an error.
one() {
    set -- $1
    [ -e "$1" ] || { echo "no $1: run build.sh (with the desktop app binaries) first" >&2; exit 1; }
    [ $# -eq 1 ] || { echo "more than one $1" >&2; exit 1; }
    printf '%s\n' "$1"
}

[ -f "$out/install.sh" ] || { echo "no $out/install.sh: run build.sh first" >&2; exit 1; }
rm -rf "$dist"
for target in "ubuntu-debian deb amd64 Ubuntu/Debian" "ubuntu-debian deb arm64 Ubuntu/Debian" \
    "fedora-rhel rpm amd64 Fedora/RHEL" "fedora-rhel rpm arm64 Fedora/RHEL"; do
    # shellcheck disable=SC2086 # split on purpose
    set -- $target
    name=$1 fmt=$2 arch=$3 system=$4
    combined=$(one "$out/greywatch_*_$arch.$fmt")
    daemon=$(one "$out/greywatch-server_*_$arch.$fmt")
    case $arch in amd64) cpu="Intel/AMD (x86_64)" ;; *) cpu="ARM (aarch64)" ;; esac
    case $fmt in deb) store="App Center" pm="sudo apt install" ;; *) store="GNOME Software or Discover" pm="sudo dnf install" ;; esac

    desk="$dist/greywatch-$name-$arch"
    mkdir -p "$desk"
    cp "$combined" "$desk/"
    (cd "$desk" && sum ./*."$fmt" | sed 's#  \./#  #' > SHA256SUMS)
    {
        echo "Greywatch for $system, $cpu (desktop)"
        echo
        echo "Check the file: sha256sum -c SHA256SUMS"
        echo
        echo "Install $(basename "$combined") (the service and the desktop app)."
        echo "Double-click it (it opens in $store), or:"
        echo "  $pm ./$(basename "$combined")"
        echo
        echo "For a server without a desktop, use the download"
        echo "greywatch-server-$name-$arch."
    } > "$desk/README.txt"

    srv="$dist/greywatch-server-$name-$arch"
    mkdir -p "$srv"
    cp "$daemon" "$out/install.sh" "$srv/"
    (cd "$srv" && sum ./*."$fmt" install.sh | sed 's#  \./#  #' > SHA256SUMS)
    {
        echo "Greywatch for $system, $cpu (server, no desktop app)"
        echo
        echo "Check the files: sha256sum -c SHA256SUMS"
        echo
        echo "Install $(basename "$daemon") (the service only):"
        echo "  sudo ./install.sh --package ./$(basename "$daemon")"
        echo "or:"
        echo "  $pm ./$(basename "$daemon")"
        echo
        echo "Do not install it on a computer that has the desktop package (greywatch)."
        # apt removes greywatch (it conflicts with greywatch-server); dnf installs
        # both side by side (same files, same content).
        [ "$fmt" = rpm ] || echo "apt removes the desktop package and its app to install it."
        echo "For a desktop, use the download greywatch-$name-$arch."
    } > "$srv/README.txt"

    for d in "$desk" "$srv"; do echo "$d: $(cd "$d" && ls | tr '\n' ' ')"; done
done
