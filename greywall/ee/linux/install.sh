#!/bin/sh
# Install a local package or a versioned Linux EE release.
set -eu
usage() { echo "usage: $0 --package PATH | --version VERSION [--base-url URL]"; }
package= version= base_url=${GREYWATCH_RELEASE_URL:-}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --package) package=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --base-url) base_url=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo 'Run this installer as root.' >&2; exit 1; }
[ "$(uname -s)" = Linux ] || { echo 'Linux is required.' >&2; exit 1; }
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo 'Unsupported architecture.' >&2; exit 1 ;; esac
if command -v apt-get >/dev/null 2>&1; then format=deb
elif command -v dnf >/dev/null 2>&1; then format=rpm
else echo 'Use a Debian/Ubuntu or RPM package manager to install the package.' >&2; exit 1
fi
if [ -z "$package" ]; then
    case "$version" in ''|*[!0-9A-Za-z.+-]*) usage >&2; exit 2 ;; esac
    temp_dir=$(mktemp -d)
    trap 'rm -rf "$temp_dir"' EXIT HUP INT TERM
    name="greywatch-ee_${version}_${arch}.${format}"
    [ -n "$base_url" ] || { echo 'Set --base-url or GREYWATCH_RELEASE_URL to the release download URL.' >&2; exit 2; }
    release_url="${base_url%/}/linux-ee-v$version"
    : "${GREYWATCH_RELEASE_PUBLIC_KEY:?Set the independently obtained minisign public key}"
    command -v minisign >/dev/null 2>&1 || { echo 'Install minisign before downloading a release.' >&2; exit 1; }
    header="$temp_dir/download.headers"
    : > "$header"
    chmod 600 "$header"
    if [ -n "${GREYWATCH_RELEASE_TOKEN:-}" ]; then
        # Keep the download-only credential out of process arguments.
        printf 'Authorization: token %s\n' "$GREYWATCH_RELEASE_TOKEN" > "$header"
    fi
    unset GREYWATCH_RELEASE_TOKEN
    fetch() {
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            -H "@$header" "$1" -o "$2"
    }
    fetch "$release_url/SHA256SUMS.minisig" "$temp_dir/SHA256SUMS.minisig"
    fetch "$release_url/$name" "$temp_dir/$name"
    fetch "$release_url/SHA256SUMS" "$temp_dir/SHA256SUMS"
    minisign -Vm "$temp_dir/SHA256SUMS" -P "$GREYWATCH_RELEASE_PUBLIC_KEY"
    (cd "$temp_dir" && awk -v name="$name" '$2 == name {print}' SHA256SUMS > selected.sha256 && test -s selected.sha256 && sha256sum --check selected.sha256)
    package="$temp_dir/$name"
fi
package=$(realpath "$package")
case "$package" in *."$format") ;; *) echo "Expected a .$format package." >&2; exit 1 ;; esac
if [ "$format" = deb ]; then apt-get install -y "$package"
else dnf install -y "$package"
fi
