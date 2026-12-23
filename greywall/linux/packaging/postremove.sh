#!/bin/sh
set -e
# greywatch and greywatch-server use these same scripts and own the same data.
# When one replaces the other (deb Conflicts/Replaces, rpm Obsoletes), the old
# package's purge (deb: a later "apt purge" of its rc entry; rpm: the erase in
# the same transaction, "0") must not delete the data, the CA and the
# settings of the package that now runs. Its files are gone at this point,
# so a greywatchd that is still there belongs to the other package.
#
# Shared by both packages: the desktop package's postremove is this script
# with the app's quit before it (build.sh, quit-app.sh).
case "${1:-}" in
    purge|0)
        if [ -e /usr/bin/greywatchd ]; then
            echo 'greywatchd: another Greywatch package is installed; its data is kept' >&2
            exit 0
        fi
        ;;
esac
case "${1:-}" in
    purge)
        # Only known application files; preserve unrelated administrator data.
        rm -f /etc/greywatch/greywatchd.json
        # Files of an earlier Greywatch package that this one does not read.
        # One of them holds a secret.
        rm -f /etc/greywatch/enroll.json /etc/greywatch/enroll.mobileconfig \
            /etc/greywatch/applications.json
        ;;
esac
case "${1:-}" in
    purge|0)
        rm -rf /var/lib/greywatch /run/greywatch
        rm -f /etc/greywatch/mitm-ca.crt
        ;;
esac
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
