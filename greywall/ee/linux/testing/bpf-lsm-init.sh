#!/bin/sh
set -u
export PATH=/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t securityfs securityfs /sys/kernel/security
variant=$(cat /root-variant)
if [ ! -e /stage2 ]; then
  for module in /modules/*.ko; do
    [ -e "$module" ] || continue
    insmod "$module" || echo "insmod $module failed"
  done
  # Boot the same test root from another root filesystem.
  copy_root() {
    for entry in /*; do
      case "$entry" in
        /dev|/proc|/sys|/newroot|/stage) mkdir -p "$1$entry" ;;
        *) cp -a "$entry" "$1/" ;;
      esac
    done
    touch "$1/stage2"
  }
  case "$variant" in
    overlay)
      mkdir -p /stage
      mount -t tmpfs tmpfs /stage
      mkdir -p /stage/lower /stage/upper /stage/work
      copy_root /stage/lower
      mount -t overlay overlay -o lowerdir=/stage/lower,upperdir=/stage/upper,workdir=/stage/work /newroot
      ;;
    btrfs)
      # Like Fedora: the root is a subvolume, not the top-level tree.
      mkdir -p /stage
      mount -t tmpfs tmpfs /stage
      truncate -s 1G /stage/root.img
      mkfs.btrfs -q /stage/root.img
      losetup /dev/loop0 /stage/root.img
      mkdir -p /stage/top
      mount -t btrfs /dev/loop0 /stage/top
      btrfs -q subvolume create /stage/top/@
      copy_root /stage/top/@
      umount /stage/top
      mount -t btrfs -o subvol=@ /dev/loop0 /newroot
      ;;
  esac
  if [ "$variant" != initramfs ]; then
    umount /sys/kernel/security /sys /proc
    umount /dev
    exec switch_root /newroot /init
  fi
fi
echo "BPF LSM test kernel: $(uname -r)"
echo "Active LSMs: $(cat /sys/kernel/security/lsm)"
echo "Test root: $variant ($(grep ' / ' /proc/self/mountinfo | head -n 1))"
export GREYWATCH_BPF_LSM_EXPECT_UNSUPPORTED=$(cat /kernel-expectation)
GREYWATCH_BPF_LSM_TESTS=1 /fsmon.test -test.run '^TestBPFLSM' -test.v -test.timeout=900s
result=$?
echo "GREYWATCH_LSM_TEST_EXIT=$result"
# Give the virtual serial console time to drain before the VM powers down.
sleep 1
poweroff -f
