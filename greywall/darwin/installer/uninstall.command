#!/bin/sh
# Greywatch uninstaller. Double-click in Finder (or run from Terminal). Removes:
#   - the app at /Applications/Greywatch.app (the host, with the desktop app
#     inside it)
#   - /Applications/GreywatchEE.app of an install from before the one app
#   - the privileged helper LaunchDaemon (system daemon + SMAppService registration)
#   - the MITM CA: admin trust + the cert in the System keychain
#   - the network and Endpoint Security system extensions (the files go on reboot)
#   - per-user state (app-group container, preferences)
#
# Re-execs itself with sudo for the system-level steps. macOS asks for the
# password again to remove the extensions. That step comes first: if an extension
# stays active, the script stops there, with the app and its data still in place.
# Each later step is best-effort: a failure never aborts the rest of the teardown.

set -u

APP="/Applications/Greywatch.app"
# Before the one app the host was GreywatchEE.app, and
# Greywatch.app was the desktop app.
OLD_APP="/Applications/GreywatchEE.app"
# Where the installer can relocate the app on the first upgrade to the one app
# (see postinstall), when postinstall could not move it back.
MOVED_DIR="/Applications/Greywatch.localized"
MOVED_APP="$MOVED_DIR/Greywatch.app"
HELPER_PLIST="/Library/LaunchDaemons/co.greywatch.helper.plist"
HELPER_BIN="/Library/PrivilegedHelperTools/co.greywatch.helper"
HELPER_LABEL="co.greywatch.helper"
SETUP_AGENT_PLIST="/Library/LaunchAgents/co.greywatch.app.setup.plist"
SETUP_AGENT_LABEL="co.greywatch.app.setup"
CA_CN="Greywatch MITM CA"
# Pre-rename (Greywall EE) leftovers, still cleaned up on machines that
# installed an older build.
LEGACY_APP="/Applications/GreywallEE.app"
LEGACY_CA_CN="Greywall MITM CA"
TEAM="J3637Z43TR"
BUNDLE_PREFIX="co.greywatch"
NE_ID="co.greywatch.app.ne"
ESF_ID="co.greywatch.app.esf"
APP_GROUP="group.co.greywatch"
SYS_KEYCHAIN="/Library/Keychains/System.keychain"

# Confirm once (as the user), then re-exec with sudo carrying the confirmation so
# we don't ask twice.
if [ "${1:-}" != "--confirmed" ]; then
    printf "This removes Greywatch, its privileged helper, the inspection CA, and all its data.\nContinue? [y/N] "
    read -r ans
    case "$ans" in
        [yY] | [yY][eE][sS]) ;;
        *) echo "Cancelled."; exit 0 ;;
    esac
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Administrator access is required to remove the helper and the system CA."
    exec sudo "$0" --confirmed
fi

# Identify the logged-in (console) user. Several steps run inside their GUI +
# keychain session (deactivating the extensions, clearing preferences/keychain
# items) or clean up their home. 0/empty when no one is at the console.
console_uid="$(stat -f %u /dev/console 2>/dev/null || echo 0)"
user=""
home=""
if [ "$console_uid" -ne 0 ]; then
    user="$(id -un "$console_uid" 2>/dev/null)"
    home="$(dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null | sed 's/^NFSHomeDirectory: //')"
fi
# Run a command in the console user's GUI + keychain session.
as_user() { launchctl asuser "$console_uid" sudo -u "$user" "$@"; }

# Unload the setup LaunchAgent of an earlier version (this version installs
# none) before stopping the app.
if [ "$console_uid" -ne 0 ]; then
    launchctl bootout "gui/$console_uid/$SETUP_AGENT_LABEL" 2>/dev/null
fi

echo "==> Stopping the app"
pkill -x Greywatch 2>/dev/null
pkill -x GreywatchEE 2>/dev/null
pkill -x GreywallEE 2>/dev/null
pkill -x greywatch-app 2>/dev/null

echo "==> Deactivating the system extensions (macOS can ask for your password again)"
# First, before anything is deleted: the user can refuse it, and only the app can
# ask for it. Ask the app to deactivate its own two extensions via the
# SystemExtensions API. This is the only path that works with SIP enabled:
# `systemextensionsctl uninstall` needs developer mode (SIP disabled), so on a
# normal machine it's a no-op. We're already root here (the step is root-gated so
# no unprivileged process can trigger a teardown), and `asuser` without `sudo -u`
# keeps us root while joining the console user's GUI session so macOS can prompt
# them to authorize the removal. The step has its own time limit. Fall back to the
# CLI only when the app binary is already gone or no one is logged in.
host_exec=""
for app in "$APP" "$OLD_APP" "$MOVED_APP"; do
    # GreywatchEE: the executable's name in an old install.
    for exe in Greywatch GreywatchEE; do
        if [ -x "$app/Contents/MacOS/$exe" ]; then
            host_exec="$app/Contents/MacOS/$exe"
            break 2
        fi
    done
done
if [ -n "$host_exec" ] && [ "$console_uid" -ne 0 ]; then
    launchctl asuser "$console_uid" "$host_exec" --install-step sysex-uninstall
else
    systemextensionsctl uninstall "$TEAM" "$NE_ID" 2>/dev/null
    systemextensionsctl uninstall "$TEAM" "$ESF_ID" 2>/dev/null
fi
# Look at the real state, not at the exit code. macOS does not clear an active
# extension when the app is removed with rm: it stays active after a reboot.
sysex_left=0
if systemextensionsctl list 2>/dev/null | grep -F "$BUNDLE_PREFIX.app." | grep -q '\[activated'; then
    sysex_left=1
fi
# Stop while the app is still here to ask again. Without the app there is nothing
# to keep, so the rest of the teardown goes on and the last message reports it.
if [ "$sysex_left" -ne 0 ] && [ -n "$host_exec" ]; then
    echo ""
    echo "Greywatch was NOT removed: a system extension is still active, and macOS needs"
    echo "your approval to remove it. The app and its data are still on this Mac."
    if [ "$console_uid" -eq 0 ]; then
        echo "Log in to this Mac, then run this uninstaller again."
    else
        echo "Run this uninstaller again and approve each request. If that does not work,"
        echo "delete the extension in System Settings > General > Login Items & Extensions"
        echo "(Network Extensions and Endpoint Security Extensions), then run it again."
    fi
    exit 1
fi

rm -f "$SETUP_AGENT_PLIST"

echo "==> Removing the privileged helper"
# By path (the .pkg-installed daemon) and by label (an SMAppService registration).
launchctl bootout system "$HELPER_PLIST" 2>/dev/null
launchctl bootout "system/$HELPER_LABEL" 2>/dev/null
rm -f "$HELPER_PLIST" "$HELPER_BIN"

echo "==> Removing the MITM CA trust + certificate"
# Untrust (admin domain) first so no orphaned trust record is left, then delete
# every matching cert from the System keychain.
for cn in "$CA_CN" "$LEGACY_CA_CN"; do
    tmp="$(mktemp /tmp/greywatch-ca.XXXXXX 2>/dev/null)"
    if [ -n "$tmp" ] && security find-certificate -c "$cn" -p "$SYS_KEYCHAIN" > "$tmp" 2>/dev/null; then
        security remove-trusted-cert -d "$tmp" 2>/dev/null
    fi
    [ -n "$tmp" ] && rm -f "$tmp"
    while security delete-certificate -c "$cn" "$SYS_KEYCHAIN" 2>/dev/null; do :; done
done

# Per-user state, in the console user's home.
if [ -n "$home" ] && [ -d "$home" ]; then
    echo "==> Removing per-user data for $user"
    rm -rf "$home/Library/Group Containers/$APP_GROUP"
    rm -rf "$home/Library/Containers/co.greywatch.app"
    rm -rf "$home/Library/Application Support/Greywatch EE"
    rm -rf "$home/Library/Application Support/Greywall EE"

    # App preferences (defaults delete also flushes the cfprefsd cache).
    as_user defaults delete "$BUNDLE_PREFIX.app" >/dev/null 2>&1

    # Remove the app's generic-password keychain items (legacy file-keychain
    # MITM CA key, etc.). The current MITM CA key lives in the data-protection
    # keychain (entitlement-scoped, unreadable once the app is gone) and isn't
    # CLI-removable; a Secure Enclave key (kSecClassKey) is left intact.
    as_user security dump-keychain 2>/dev/null \
        | grep -oE "\"svce\"<blob>=\"$BUNDLE_PREFIX[^\"]*\"" \
        | sed -E 's/^.*<blob>="//; s/"$//' | sort -u \
        | while read -r svc; do
            while as_user security delete-generic-password -s "$svc" >/dev/null 2>&1; do
                echo "    removed keychain item: $svc"
            done
        done
fi
# Files the installer staged (root-owned).
rm -rf "/Library/Application Support/Greywatch EE"
rm -rf "/Library/Application Support/Greywall EE"
# The ES extension's kept local layers.
rm -rf "/Library/Application Support/co.greywatch.esf"

echo "==> Removing the app"
rm -rf "$APP" "$OLD_APP" "$LEGACY_APP"
if [ -d "$MOVED_APP" ]; then
    rm -rf "$MOVED_APP" "$MOVED_DIR/.localized"
    rmdir "$MOVED_DIR" 2>/dev/null
fi
pkgutil --forget co.greywatch.desktop.pkg >/dev/null 2>&1

echo ""
if [ "$sysex_left" -ne 0 ]; then
    echo "Greywatch has been removed, but a system extension is still active. Delete it in"
    echo "System Settings > General > Login Items & Extensions (Network Extensions and"
    echo "Endpoint Security Extensions), then reboot."
else
    echo "Greywatch has been removed. Reboot to finish removing the system extensions."
fi
