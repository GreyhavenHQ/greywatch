#!/bin/sh
set -eu
# Docker does not mount tracefs even in privileged containers. This mount is
# confined to the disposable container's mount namespace.
if [ "${GREYWATCH_PRIV_TESTS:-}" = 1 ] && ! mountpoint -q /sys/kernel/tracing; then
    mount -t tracefs tracefs /sys/kernel/tracing
fi
exec "$@"
