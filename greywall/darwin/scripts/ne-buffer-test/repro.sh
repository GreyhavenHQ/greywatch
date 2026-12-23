#!/bin/sh
# Runs on the test VM, alone (nohup): downloads through the proxy, and the
# small-mbuf fill in steps. Stops at the first director abort or when the
# network is gone. All results go to /tmp/repro.log.
L=/tmp/repro.log
say() { echo "$(date +%H:%M:%S) $*" >> $L; sync; }
abort_seen() {
  # Only the extension process, and only since this run started: a restart
  # of the proxy also logs this line (the process stays the same).
  /usr/bin/log show --start "$T0" --style compact --predicate "processID == $NEPID AND eventMessage CONTAINS \"Aborting the director\"" 2>/dev/null | grep -c Aborting
}
: > $L
T0=$(date "+%Y-%m-%d %H:%M:%S")
NEPID=$(pgrep -f 'co.greywatch.app.ne.systemextension' | head -1)
[ -n "$NEPID" ] || { say "the proxy extension does not run"; exit 1; }
say "start; $(pgrep -lf co.greywatch.app.ne | cut -c1-12)"
/tmp/dl.sh 240 &
sleep 8
for mb in 2 4 6 8 10 12 16 20 24 32; do
  say "step ${mb}MB: $(netstat -m | grep 'mbufs in use' | tr -d '\n') $(netstat -m | grep denied)"
  python3 /tmp/mbuf_fill.py 1.5 $mb small >> $L 2>&1
  sleep 3
  a=$(abort_seen)
  net=$(ping -c 1 -t 2 192.168.64.1 >/dev/null 2>&1 && echo up || echo DOWN)
  code=$(curl -s -o /dev/null -m 6 -w '%{http_code}' http://192.168.64.1:8099/ 2>/dev/null)
  say "after ${mb}MB: abort_lines=$a net=$net new_conn_http=$code"
  [ "$a" != "0" ] && { say "DIRECTOR ABORTED"; break; }
  [ "$net" = "DOWN" ] && { say "network gone"; break; }
done
say "end"
