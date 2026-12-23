#!/bin/sh
# rpm only: runs once the whole transaction is done. When greywatch replaced
# greywatch-server (Obsoletes), rpm ran the old package's preremove after this
# package's postinstall: it stopped and disabled greywatchd and removed its
# trust, and left the .package-removed marker. Start the service again; on
# start it installs the trust again.
set -u
[ -e /var/lib/greywatch/.package-removed ] || exit 0
[ -x /usr/bin/greywatchd ] || exit 0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if systemctl enable --now greywatchd.service; then
        rm -f /var/lib/greywatch/.package-removed
    else
        echo 'greywatchd: startup after the package change failed; check systemctl status greywatchd' >&2
    fi
fi
exit 0
