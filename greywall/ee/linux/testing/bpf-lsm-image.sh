#!/bin/sh
# Runs inside a disposable Debian container. The output is a kernel plus a
# minimal test initramfs; no host boot configuration is changed.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
. /etc/os-release
test_arch=$(dpkg --print-architecture)
case "$test_arch" in
  amd64) kernel_package=linux-image-amd64 ;;
  arm64) kernel_package=linux-image-arm64 ;;
  *) echo 'Unsupported BPF LSM test architecture' >&2; exit 1 ;;
esac
if [ "$ID" = ubuntu ]; then
  # Resolve the concrete image dependency without the metapackage's firmware
  # bundle. This initramfs VM has no hardware that needs firmware.
  kernel_package=$(apt-cache depends linux-image-generic-hwe-24.04 | awk '/Depends: linux-image-[0-9]/{print $2; exit}')
  test -n "$kernel_package"
fi
apt-get install -y --no-install-recommends busybox-static cpio gzip
if [ "${GREYWATCH_LSM_TEST_KERNEL:-}" = 6.19 ]; then
  # Pin the minimum supported kernel so an HWE update cannot silently stop
  # testing it. Extract only the image; this disposable VM needs no modules.
  apt-get install -y --no-install-recommends ca-certificates curl
  case "$test_arch" in
    amd64) kernel_hash=bbc465b724484e7d70c0d104934b0a9b700f35faafc23ac3cf454d1efd3eb2fb ;;
    arm64) kernel_hash=ce5fe2fc54d355ea7dac58a0c03c1d08df5e22f55b589bd462274809dae3b188 ;;
  esac
  kernel_deb="linux-image-unsigned-6.19.0-061900-generic_6.19.0-061900.202602082231_${test_arch}.deb"
  curl --fail --location --retry 3 "https://kernel.ubuntu.com/mainline/v6.19/$test_arch/$kernel_deb" -o /tmp/kernel.deb
  printf '%s  /tmp/kernel.deb\n' "$kernel_hash" | sha256sum -c -
  mkdir -p /boot
  dpkg-deb --fsys-tarfile /tmp/kernel.deb | tar -x -C / ./boot
  # Btrfs and overlayfs are modules in this build.
  case "$test_arch" in
    amd64) modules_hash=974c0e688a8faf5ad6d20c6d0f283ca87e1cfa7681fb4c328de3bddf84a12c64 ;;
    arm64) modules_hash=fe142a18e5450d6a1168b5c3f53a64018975f8cfa8b6e4f2e51bfb9c72dab01b ;;
  esac
  modules_deb="linux-modules-6.19.0-061900-generic_6.19.0-061900.202602082231_${test_arch}.deb"
  curl --fail --location --retry 3 "https://kernel.ubuntu.com/mainline/v6.19/$test_arch/$modules_deb" -o /tmp/modules.deb
  printf '%s  /tmp/modules.deb\n' "$modules_hash" | sha256sum -c -
  dpkg-deb --fsys-tarfile /tmp/modules.deb | tar -x -C / ./lib/modules
  rm /tmp/modules.deb
elif [ -z "${GREYWATCH_LSM_TEST_KERNEL:-}" ]; then
  apt-get install -y --no-install-recommends "$kernel_package"
else
  echo 'Unsupported GREYWATCH_LSM_TEST_KERNEL' >&2
  exit 1
fi
root_dir=$(mktemp -d)
# mktemp creates 0700; this becomes / and tests run commands as other UIDs.
chmod 755 "$root_dir"
mkdir -p /output
mkdir -p "$root_dir/bin" "$root_dir/dev" "$root_dir/proc" "$root_dir/sys" "$root_dir/tmp"
chmod 1777 "$root_dir/tmp"
printf '%s\n' "${GREYWATCH_BPF_LSM_EXPECT_UNSUPPORTED:-0}" > "$root_dir/kernel-expectation"
cp /bin/busybox "$root_dir/bin/busybox"
for command in sh cat mount umount mkdir uname poweroff sleep insmod losetup cp switch_root truncate touch grep head; do
  ln -s busybox "$root_dir/bin/$command"
done
cp /inputs/fsmon.test "$root_dir/fsmon.test"
cp /inputs/bpf-lsm-init.sh "$root_dir/init"
chmod 755 "$root_dir/fsmon.test" "$root_dir/init"
printf '%s\n' "${GREYWATCH_LSM_TEST_ROOT:-initramfs}" > "$root_dir/root-variant"
mkdir -p "$root_dir/newroot" "$root_dir/modules"
if [ "${GREYWATCH_BPF_LSM_EXPECT_UNSUPPORTED:-0}" != 1 ]; then
  # Btrfs and overlayfs modules (with dependencies, in load order) and the
  # Btrfs tools let the tests mount subvolumes and boot other test roots.
  # Filesystem images are created sparse at boot; an initramfs cannot hold them.
  apt-get install -y --no-install-recommends kmod zstd btrfs-progs
  kernel_version=$(ls /lib/modules | head -n 1)
  depmod -a "$kernel_version"
  for module in overlay btrfs; do
    modprobe -S "$kernel_version" --show-depends "$module" | awk '$1 == "insmod" {print $2}'
  done | awk '!seen[$0]++' > /tmp/module-order
  i=0
  while read -r file; do
    i=$((i + 1))
    name=$(basename "$file" .zst)
    target="$root_dir/modules/$(printf '%03d' "$i")-$name"
    case "$file" in
      *.zst) zstd -q -d -o "$target" "$file" ;;
      *) cp "$file" "$target" ;;
    esac
  done < /tmp/module-order
  for tool in btrfs mkfs.btrfs; do
    binary=$(command -v "$tool")
    cp "$binary" "$root_dir/bin/$tool"
    ldd "$binary" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i}' | while read -r library; do
      cp -L --parents "$library" "$root_dir"
    done
  done
fi
cp /boot/vmlinuz-* /output/vmlinuz
cd "$root_dir"
find . -print0 | cpio --null -o --format=newc | gzip -1 > /output/initrd
