#!/bin/sh
# The Greywatch version, from the git tags. One source for every build:
# the macOS app and pkg, the desktop app, the Linux packages.
#
#   version.sh            the full version, for people and for packages
#   version.sh --numeric  X.Y.Z only, for fields that take numbers only
#                         (CFBundleShortVersionString, pkg, Tauri)
#
# Full version:
#   build of a tag vX.Y.Z (CI)  X.Y.Z
#   CI build of main            <base>+main.<run>.g<sha>
#   other CI build              <base>+ci.<run>.g<sha>
#   local build                 <base>+dev.g<sha>
# <base> is the highest vX.Y.Z tag in the history of HEAD, or, with no such
# tag, the version in app/src-tauri/tauri.conf.json. Other v* tags
# (v0.4.0-rc1, v0.4.0rc1, v1.2.3.4) are not releases: they are ignored, so
# a stray one cannot send the version back to the fallback. A build after a tag sorts
# above that tag in dpkg and rpm ("+" sorts after the end of a string).
#
# To release, tag a commit on main (main builds read the tags in their own
# history): git tag vX.Y.Z && git push origin vX.Y.Z (prod-macos.yml and
# prod-linux.yml build the tag and attach the files to its release).
set -eu

numeric=0
case "${1:-}" in
'') ;;
--numeric) numeric=1 ;;
*) echo "usage: version.sh [--numeric]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)

is_xyz() { printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; }

# A tag build: the tag is the version, and it must be vX.Y.Z.
if [ "${GITHUB_REF_TYPE:-}" = tag ] || case "${GITHUB_REF:-}" in refs/tags/*) true ;; *) false ;; esac; then
    tag=${GITHUB_REF_NAME:-${GITHUB_REF#refs/tags/}}
    v=${tag#v}
    if [ "$v" = "$tag" ] || ! is_xyz "$v"; then
        echo "version.sh: tag $tag is not vX.Y.Z (numbers only)" >&2
        exit 1
    fi
    echo "$v"
    exit 0
fi

# A shallow clone has no tags to find: the version would fall back below the
# last release. An error in CI (check out with fetch-depth: 0), a warning in
# a local build.
if [ "$(git -C "$root" rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        echo "version.sh: shallow clone, no tags to read: fetch all history (fetch-depth: 0)" >&2
        exit 1
    fi
    echo "version.sh: warning: shallow clone, the version may be wrong" >&2
fi

base=$(git -C "$root" tag --merged HEAD --sort=-v:refname --list 'v*' 2>/dev/null |
    grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' | head -n 1 || true)
base=${base#v}
if ! is_xyz "$base"; then
    base=$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$root/app/src-tauri/tauri.conf.json")
    is_xyz "$base" || { echo "version.sh: no vX.Y.Z tag and no version in tauri.conf.json" >&2; exit 1; }
fi

if [ "$numeric" = 1 ]; then
    echo "$base"
    exit 0
fi

sha=$(git -C "$root" rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
if [ -n "${GITHUB_RUN_NUMBER:-}" ]; then
    kind=ci
    [ "${GITHUB_REF:-}" = refs/heads/main ] && kind=main
    echo "$base+$kind.$GITHUB_RUN_NUMBER.g$sha"
else
    echo "$base+dev.g$sha"
fi
