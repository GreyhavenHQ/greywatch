#!/bin/sh
set -eu
getent group greywatch >/dev/null 2>&1 || groupadd --system greywatch
install -d -m 0700 /var/lib/greywatch
install -d -m 0755 /etc/greywatch
warn() { echo "greywatchd: $*; check systemctl status greywatchd" >&2; }
case "${1:-}" in abort-*) exit 0 ;; esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || warn 'daemon-reload failed'
    if [ -e /var/lib/greywatch/.package-removed ]; then
        systemctl enable --now greywatchd.service && rm -f /var/lib/greywatch/.package-removed || warn 'reinstall startup failed'
    else
        case "${1:-}:${2:-}" in
            2:*|configure:?*) systemctl try-restart greywatchd.service || warn 'upgrade restart failed' ;;
            *) systemctl enable --now greywatchd.service || warn 'startup failed' ;;
        esac
    fi
fi
echo 'greywatchd installed.'
