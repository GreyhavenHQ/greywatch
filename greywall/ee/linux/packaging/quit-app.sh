# Quits the installed desktop app (sourced by the desktop package's
# preinstall and postremove, which build.sh generates; not a script of its
# own). Only the host's own app from /usr/bin: not a dev build elsewhere, not
# an app in a container. The menu starts it as
# "greywatch-app", so its command line has no path: the executable and the
# PID namespace decide. GW_APP_EXE replaces the path in tests.

# app_pids prints the pids of the installed app.
app_pids() {
    command -v pgrep >/dev/null 2>&1 || return 0
    app_exe=${GW_APP_EXE:-/usr/bin/greywatch-app}
    self_ns=$(readlink /proc/self/ns/pid 2>/dev/null || true)
    for p in $(pgrep -x greywatch-app 2>/dev/null); do
        exe=$(readlink "/proc/$p/exe" 2>/dev/null) || continue
        # "(deleted)": an upgrade or a removal already replaced the file.
        case "$exe" in
        "$app_exe" | "$app_exe (deleted)") ;;
        *) continue ;;
        esac
        [ "$(readlink "/proc/$p/ns/pid" 2>/dev/null || true)" = "$self_ns" ] || continue
        echo "$p"
    done
}

# reopen_file lists the apps an upgrade quit, one per line: the user's uid
# and the app's flags; reopen_app starts them again.
reopen_file=/run/greywatch-reopen-app

# app_flags prints the process's flags that the new version gets too: only
# known ones (--tray, the login start), so a flag a later version dropped
# cannot make the reopen fail.
app_flags() {
    tr '\000' '\n' <"/proc/$1/cmdline" 2>/dev/null | sed 1d | grep -x -e '--tray' | tr '\n' ' ' || true
}

# quit_app sends TERM, waits up to 5 s, then KILL. With "record" it first
# notes each app's user and flags in reopen_file (an upgrade: postinstall
# starts them again). Never fails.
quit_app() {
    # A list an aborted or failed upgrade left would open the app for a
    # user who has since closed it: start empty.
    if [ "${1:-}" = record ]; then
        rm -f "$reopen_file"
    fi
    pids=$(app_pids)
    [ -n "$pids" ] || return 0
    if [ "${1:-}" = record ]; then
        (
            umask 077
            for p in $pids; do
                uid=$(awk '/^Uid:/ { print $2 }' "/proc/$p/status" 2>/dev/null) || continue
                [ -n "$uid" ] && echo "$uid $(app_flags "$p")"
            done | sort -u >"$reopen_file"
        ) 2>/dev/null || true
    fi
    # shellcheck disable=SC2086 # one pid per word
    kill -TERM $pids 2>/dev/null || true
    i=0
    while [ "$i" -lt 5 ]; do
        alive=
        for p in $pids; do
            if kill -0 "$p" 2>/dev/null; then alive="$alive $p"; fi
        done
        [ -n "$alive" ] || return 0
        sleep 1 # whole seconds: POSIX
        i=$((i + 1))
    done
    # shellcheck disable=SC2086
    kill -KILL $alive 2>/dev/null || true
}

# reopen_app starts the apps that quit_app recorded, each in its user's own
# session (systemd-run --user --machine: the user's manager has the
# session's display and bus), then forgets them. Without systemd-run the
# user opens the app from the menu. Never fails.
reopen_app() {
    [ -f "$reopen_file" ] || return 0
    if command -v systemd-run >/dev/null 2>&1; then
        while read -r uid flags; do
            user=$(getent passwd "$uid" 2>/dev/null | cut -d: -f1)
            [ -n "$user" ] || continue
            # shellcheck disable=SC2086 # plain --flags, one per word
            systemd-run --quiet --user --machine="$user@.host" --collect \
                "${GW_APP_EXE:-/usr/bin/greywatch-app}" $flags </dev/null >/dev/null 2>&1 || true
        done <"$reopen_file"
    fi
    rm -f "$reopen_file"
}
