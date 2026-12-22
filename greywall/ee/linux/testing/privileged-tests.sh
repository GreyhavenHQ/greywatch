#!/usr/bin/env bash
# Build in the runner, execute with host PID visibility in an isolated network.
set -euo pipefail
cd "$(dirname "$0")/../../.."
export GOWORK=off
build_dir=$(mktemp -d)
image="greywatch-priv-$(basename "$build_dir" | tr '[:upper:].' '[:lower:]-')"
trap 'rm -rf "$build_dir"; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
for pkg in attrib fsmon netcap ctl catrust; do
    go test -race -c -o "$build_dir/$pkg.test" "./ee/linux/internal/$pkg"
done
docker build -t greywatch-ee-test ee/linux/testing
cat > "$build_dir/run.sh" <<'RUN'
#!/bin/sh
set -eu
for test in /tests/*.test; do
    "$test" -test.v -test.count=1 -test.timeout=3m -test.run='TestRuleset|TestRedirect|TestCaptureEndToEnd|TestSockDiag|TestEBPF|TestUDPKernel|TestUDPCapture|TestServerRoundTrip|TestNSSDirectoryCreation'
done
RUN
docker build -t "$image" -f ee/linux/testing/Dockerfile.tests "$build_dir"
docker run --rm --privileged --pid host --cgroupns host --tmpfs /mnt/fstest:rw,exec \
    -e GREYWATCH_PRIV_TESTS=1 -e GREYWATCH_NET_TESTS=1 -e GREYWATCH_FS_TEST_ROOT=/mnt/fstest \
    "$image" sh /tests/run.sh
docker run --rm --cap-drop ALL -e GREYWATCH_BPF_DENIED=1 \
    "$image" /tests/attrib.test -test.v -test.run=TestEBPFUnavailable
