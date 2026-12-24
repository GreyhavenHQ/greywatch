#!/usr/bin/env bash
# Builds the greywatch-ai helper as the app's Tauri sidecar:
# src-tauri/binaries/greywatch-ai-<target triple>. tauri build / dev
# (and cargo build, through tauri-build) need it before they run; Tauri then
# ships it next to the app's executable (Greywatch.app/Contents/MacOS, the
# deb/rpm's /usr/bin) as greywatch-ai.
#
#   build-helper.sh [target triple] [version]
# The triple defaults to rustc's host (also when it is ""), the version to
# tauri.conf.json's. A release must give the version: `just helper` does.
set -euo pipefail
app=$(cd "$(dirname "$0")/.." && pwd)
triple=${1:-$(rustc -vV | sed -n 's/^host: //p')}
version=${2:-$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$app/src-tauri/tauri.conf.json")}
case $triple in
aarch64-apple-darwin) goos=darwin goarch=arm64 ;;
x86_64-apple-darwin) goos=darwin goarch=amd64 ;;
aarch64-unknown-linux-gnu) goos=linux goarch=arm64 ;;
x86_64-unknown-linux-gnu) goos=linux goarch=amd64 ;;
*) echo "build-helper.sh: unsupported target $triple" >&2; exit 2 ;;
esac
out="$app/src-tauri/binaries/greywatch-ai-$triple"
mkdir -p "$app/src-tauri/binaries"
# The repository root holds go.mod (internal/local/ai/cmd/greywatch-ai).
GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 go build -C "$app/.." -trimpath \
  -ldflags "-s -w -X main.version=$version" -o "$out" ./internal/local/ai/cmd/greywatch-ai
echo "$out"
