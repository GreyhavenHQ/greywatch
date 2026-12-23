#!/usr/bin/env bash
# Run only as root inside a disposable systemd VM.
set -euo pipefail
[[ ${GREYWATCH_VM_TESTS:-} == 1 && $EUID == 0 ]] || { echo 'Requires root and GREYWATCH_VM_TESTS=1 in a disposable VM'; exit 2; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
art=${GREYWATCH_TEST_ARTIFACTS:-/var/tmp/greywatch-validation}
mkdir -p "$art"
exec > >(tee "$art/package-lifecycle.log") 2>&1
trap 'rc=$?; if (( rc != 0 )); then journalctl -u greywatchd --no-pager -n 100; fi' EXIT
case $(uname -m) in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; *) exit 2 ;; esac
if command -v apt-get >/dev/null; then
    format=deb
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y nftables libnss3-tools python3 curl nodejs
else
    format=rpm
    dnf install -y nftables nss-tools python3 curl nodejs
fi
uname -a
cat /etc/os-release
id gwtest >/dev/null 2>&1 || useradd -m gwtest
install -d -m 0755 /etc/greywatch
cat > /etc/greywatch/greywatchd.json <<'JSON'
{"attribution":"ebpf","intercept_ports":[80,443],"package_identity":false}
JSON
install_pkg() { "$repo/linux/install.sh" --package "$repo/linux/out/greywatch-server_$1_$arch.$format"; }
wait_ready() {
    for _ in $(seq 1 120); do
        if greywatchctl status --json > "$art/status.json" 2>/dev/null && python3 - "$art/status.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
assert s['proxy']['phase']=='active' and s['proxy']['attribution']=='ebpf' and s['proxy']['mitm_running'],s
assert s['fs']['state']=='active',s
PY
        then return; fi
        sleep .5
    done
    return 1
}
install_pkg 0.0.1
wait_ready
systemctl is-enabled greywatchd
systemctl show greywatchd -p CapabilityBoundingSet -p NoNewPrivileges -p MainPID
key_before=$(sha256sum /var/lib/greywatch/mitm-ca.key)
pid_before=$(systemctl show greywatchd -p MainPID --value)
echo preserved > /var/lib/greywatch/upgrade-sentinel
runuser -u gwtest -- curl --fail --silent --show-error --max-time 15 https://example.com/ -o /home/gwtest/gw-test.html
runuser -u gwtest -- sh -c '. /etc/profile.d/greywatch-ca.sh; node -e '\''require("https").get("https://example.com/", r=>{r.resume(); if(r.statusCode!==200)process.exitCode=1}).on("error",e=>{console.error(e);process.exitCode=1})'\'''
certutil -L -d sql:/home/gwtest/.pki/nssdb -n 'Greywatch MITM CA' > "$art/nss-cert.txt"
[[ $(stat -c %U /home/gwtest/.pki/nssdb/cert9.db) == gwtest ]]
# Each client exits after one request. Track attribution and resource growth.
ps -p "$pid_before" -o pid,rss,%cpu > "$art/resources-before.txt"
greywatchctl status --json > "$art/status-before-workload.json"
end=$((SECONDS + ${GREYWATCH_WORKLOAD_SECONDS:-60}))
requests=0
while (( SECONDS < end || requests < 100 )); do
    runuser -u gwtest -- curl --silent --show-error --max-time 10 http://1.1.1.1/ -o /dev/null
    requests=$((requests + 1))
    sleep .1
done
printf "Completed %s requests\n" "$requests"
sleep 3
greywatchctl status --json > "$art/status-workload.json"
ps -p "$pid_before" -o pid,rss,%cpu > "$art/resources-after.txt"
python3 - "$art/status-workload.json" "$art/status-before-workload.json" <<'PY'
import json,sys
s=json.load(open(sys.argv[1]))
before=json.load(open(sys.argv[2]))
assert s['proxy']['accepted']-before['proxy']['accepted']>=100,s
assert s['proxy']['unattributed']==before['proxy']['unattributed'],s
assert s['fs']['emitted']>0,s
PY
install_pkg 0.0.2
wait_ready
[[ $(systemctl show greywatchd -p MainPID --value) != "$pid_before" ]]
[[ $(sha256sum /var/lib/greywatch/mitm-ca.key) == "$key_before" ]]
[[ $(cat /var/lib/greywatch/upgrade-sentinel) == preserved ]]
systemctl is-enabled greywatchd
# Crash recovery must restore a working service and ruleset.
kill -KILL "$(systemctl show greywatchd -p MainPID --value)"
sleep 3
wait_ready
# Explicit fallback remains operational under the installed unit.
python3 - <<'PY'
import json
p='/etc/greywatch/greywatchd.json'
s=json.load(open(p));s['attribution']='sockdiag';open(p,'w').write(json.dumps(s))
PY
systemctl restart greywatchd
for _ in $(seq 1 30); do
    if greywatchctl status --json | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["proxy"]["attribution"]=="sockdiag"'; then break; fi
    sleep .5
done
greywatchctl status --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["proxy"]["attribution"]=="sockdiag"'
runuser -u gwtest -- curl --silent --show-error --max-time 10 http://1.1.1.1/ -o /dev/null
# An operator-disabled service stays disabled across an upgrade.
systemctl disable --now greywatchd
install_pkg 0.0.3
! systemctl is-enabled --quiet greywatchd
! systemctl is-active --quiet greywatchd
[[ $(sha256sum /var/lib/greywatch/mitm-ca.key) == "$key_before" ]]
if [[ $format == deb ]]; then apt-get purge -y greywatch-server; else dnf remove -y greywatch-server; fi
! systemctl is-active --quiet greywatchd
! nft list table inet greywatch >/dev/null 2>&1
[[ ! -e /etc/greywatch/mitm-ca.crt && ! -e /etc/profile.d/greywatch-ca.sh && ! -e /var/lib/greywatch ]]
! certutil -L -d sql:/home/gwtest/.pki/nssdb -n 'Greywatch MITM CA' >/dev/null 2>&1
printf 'PACKAGE LIFECYCLE OK\n'
