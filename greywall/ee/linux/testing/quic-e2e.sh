#!/bin/sh
# Real QUIC (HTTP/3) through the UDP diversion, on this machine's kernel:
# an HTTP/3 server in one network namespace, the capture and a client in
# another, a veth between them (IPv4 and IPv6). Nothing outside the two
# namespaces changes: the nft table and the packet queue are per namespace,
# so an installed greywatchd is not disturbed.
#
#   go test -c -o /tmp/netcap.test ./ee/linux/internal/netcap
#   sudo ee/linux/testing/quic-e2e.sh /tmp/netcap.test
#
# Needs root, iproute2, util-linux (nsenter) and nftables. The test logs the
# cost of each path (no capture, released flow).
set -eu
bin=$(readlink -f "$1")
dir=$(mktemp -d)
client=gwq-client-$$
server=gwq-server-$$
cleanup() {
    touch "$dir/stop"
    [ -n "${server_pid:-}" ] && wait "$server_pid" 2>/dev/null || true
    ip netns del "$client" 2>/dev/null || true
    ip netns del "$server" 2>/dev/null || true
    rm -rf "$dir"
}
trap cleanup EXIT
ip netns add "$client"
ip netns add "$server"
ip link add gwq0 netns "$client" type veth peer name gwq1 netns "$server"
for ns in "$client" "$server"; do ip -n "$ns" link set lo up; done
ip -n "$client" addr add 10.99.1.2/24 dev gwq0
ip -n "$client" addr add fd99:1::2/64 dev gwq0 nodad
ip -n "$client" link set gwq0 up
ip -n "$server" addr add 10.99.1.1/24 dev gwq1
ip -n "$server" addr add fd99:1::1/64 dev gwq1 nodad
ip -n "$server" link set gwq1 up

# nsenter, not "ip netns exec": the eBPF attribution needs the real
# /sys/fs/cgroup, which "ip netns exec" hides behind a new /sys.
nsenter --net="/run/netns/$server" env \
    GREYWATCH_QUIC_E2E_LISTEN='10.99.1.1:443,[fd99:1::1]:443' GREYWATCH_QUIC_E2E_DIR="$dir" \
    "$bin" -test.run '^TestQUICE2EServer$' -test.timeout 10m >"$dir/server.log" 2>&1 &
server_pid=$!
i=0
while [ ! -f "$dir/upstream-ca.pem" ]; do
    i=$((i + 1))
    if [ "$i" -gt 100 ] || ! kill -0 "$server_pid" 2>/dev/null; then
        echo "the HTTP/3 server did not start:" >&2
        cat "$dir/server.log" >&2
        exit 1
    fi
    sleep 0.1
done
nsenter --net="/run/netns/$client" env \
    GREYWATCH_PRIV_TESTS=1 SSL_CERT_FILE="$dir/upstream-ca.pem" \
    GREYWATCH_QUIC_E2E_SERVER='10.99.1.1:443,[fd99:1::1]:443' \
    "$bin" -test.v -test.count=1 -test.timeout 10m -test.run '^TestUDPQUICEndToEnd$'
