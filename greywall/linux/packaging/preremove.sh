#!/bin/sh
set -eu
case "${1:-}" in
    1|upgrade|failed-upgrade) exit 0 ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    # Refuse to remove a daemon that could still be capturing traffic.
    systemctl stop greywatchd.service
    if systemctl is-active --quiet greywatchd.service; then exit 1; fi
    systemctl disable greywatchd.service || echo 'greywatchd: could not disable unit' >&2
fi
/usr/bin/greywatchd --uninstall || echo 'greywatchd: trust cleanup incomplete; see journal and remove remaining trust manually' >&2
# The marker restarts the service when a package is installed again (deb
# postinstall) or when the other Greywatch package replaced this one in the
# same rpm transaction (posttrans.sh: rpm runs this script after the new
# package's postinstall, with "0").
case "${1:-}" in
    remove|0)
        install -d -m 0700 /var/lib/greywatch
        touch /var/lib/greywatch/.package-removed
        ;;
esac
