#!/usr/bin/env bash
# A separate kernel is necessary: privileged Docker cannot enable an LSM that
# the host did not enable at boot. Run real enforcement tests in a disposable VM.
set -euo pipefail
repo_dir=$(cd "$(dirname "$0")/../../.." && pwd)
test_dir=${GREYWATCH_LSM_TEST_DIR:-$(mktemp -d)}
mkdir -p "$test_dir"
case "$(uname -m)" in
  x86_64) test_arch=amd64; qemu=qemu-system-x86_64; machine=q35; console=ttyS0; accelerator=tcg; cpu=max
    if [[ -r /dev/kvm ]]; then accelerator=kvm; cpu=host; fi ;;
  arm64|aarch64) test_arch=arm64; qemu=qemu-system-aarch64; machine=virt; console=ttyAMA0; accelerator=tcg; cpu=max
    if [[ $(uname -s) == Darwin ]]; then accelerator=hvf; cpu=host; fi ;;
  *) echo 'Unsupported BPF LSM test architecture' >&2; exit 1 ;;
esac
export GOWORK=off
CGO_ENABLED=0 GOOS=linux GOARCH="$test_arch" go test -c "$repo_dir/ee/linux/internal/fsmon" -o "$test_dir/fsmon.test"
# The CI worker and Docker daemon can have different filesystems. Copy inputs
# and outputs through the Docker API instead of binding worker-local paths.
image_container=$(docker create --platform "linux/$test_arch" \
  -e GREYWATCH_LSM_TEST_KERNEL="${GREYWATCH_LSM_TEST_KERNEL:-}" \
  -e GREYWATCH_BPF_LSM_EXPECT_UNSUPPORTED="${GREYWATCH_BPF_LSM_EXPECT_UNSUPPORTED:-0}" \
  -e GREYWATCH_LSM_TEST_ROOT="${GREYWATCH_LSM_TEST_ROOT:-initramfs}" \
  "${GREYWATCH_LSM_TEST_BASE_IMAGE:-ubuntu@sha256:a853f94d226358a79c740cfc7bce0c289748f3fe3488d921d038ccd752c61b60}" \
  sh /inputs/build.sh)
trap 'docker rm -f "$image_container" >/dev/null' EXIT
mkdir -p "$test_dir/inputs"
cp "$test_dir/fsmon.test" "$test_dir/inputs/fsmon.test"
cp "$repo_dir/ee/linux/testing/bpf-lsm-init.sh" "$test_dir/inputs/bpf-lsm-init.sh"
cp "$repo_dir/ee/linux/testing/bpf-lsm-image.sh" "$test_dir/inputs/build.sh"
docker cp "$test_dir/inputs" "$image_container:/inputs"
docker start -a "$image_container"
test "$(docker inspect --format '{{.State.ExitCode}}' "$image_container")" = 0
docker cp "$image_container:/output/." "$test_dir"
test -s "$test_dir/vmlinuz"
test -s "$test_dir/initrd"
"$qemu" -machine "$machine,accel=$accelerator" -cpu "$cpu" -smp 2 -m 2048 \
  -nographic -no-reboot -nic none \
  -kernel "$test_dir/vmlinuz" -initrd "$test_dir/initrd" \
  -append "console=$console rdinit=/init lsm=lockdown,capability,landlock,yama,apparmor,bpf,integrity" \
  2>&1 | tee "$test_dir/console.log"
if ! grep -Eq $'^GREYWATCH_LSM_TEST_EXIT=0\r?$' "$test_dir/console.log"; then
  echo "BPF LSM tests failed. Kernel output: $test_dir/console.log" >&2
  exit 1
fi
