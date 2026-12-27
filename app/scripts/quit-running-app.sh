#!/usr/bin/env bash
# Linux: quits this user's Greywatch desktop app before a development build
# starts. The app permits one instance for each user (single-instance plugin,
# src-tauri/src/lib.rs): with the installed app in operation (the tray, from
# the login autostart), a new build only opens the window of the old app and
# then stops. The macOS `run` recipe quits the old app for the same reason.
#
# The installed app is not started again afterwards: start it from the menu,
# or it starts at the next login.
set -euo pipefail
[ "$(uname -s)" = Linux ] || exit 0
command -v pgrep >/dev/null 2>&1 || exit 0
uid=$(id -u)
pgrep -x -u "$uid" greywatch-app >/dev/null 2>&1 || exit 0
echo "Greywatch is in operation: quitting it, so that the new build can start."
echo "(Start the installed app again from the menu when you are done.)"
pkill -x -u "$uid" greywatch-app || true
for _ in $(seq 1 40); do
    pgrep -x -u "$uid" greywatch-app >/dev/null 2>&1 || exit 0
    sleep 0.25
done
echo "quit-running-app.sh: the Greywatch app did not quit" >&2
exit 1
