package netcap

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"golang.org/x/sys/unix"
)

func TestRedirectSourcePortCollision(t *testing.T) {
	privileged(t)
	resolver, err := attrib.NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ApplyRuleset(RulesetOptions{ProxyPort: ln.Addr().(*net.TCPAddr).Port, InterceptPorts: []int{80}}); err != nil {
		t.Fatal(err)
	}
	defer TeardownRuleset()
	port := 0
	for _, host := range []string{"192.0.2.1", "192.0.2.2"} {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			t.Fatal(err)
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port}); err != nil {
			t.Fatal(err)
		}
		// These reserved addresses are redirected locally; no external server.
		if err := unix.Connect(fd, &unix.SockaddrInet4{Addr: netip.MustParseAddr(host).As4(), Port: 80}); err != nil {
			t.Fatal(err)
		}
		sa, err := unix.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		client := sa.(*unix.SockaddrInet4)
		port = client.Port
		_ = ln.SetDeadline(time.Now().Add(time.Second))
		accepted, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		dst, err := originalDst(accepted)
		if err != nil {
			t.Fatal(err)
		}
		src, err := originalSource(accepted, dst)
		if err != nil {
			t.Fatal(err)
		}
		want := netip.AddrPortFrom(netip.AddrFrom4(client.Addr), uint16(port))
		if src != want {
			t.Fatalf("source %s, want %s", src, want)
		}
		if host == "192.0.2.2" && accepted.RemoteAddr().(*net.TCPAddr).Port == port {
			t.Fatal("test did not force a source-port collision")
		}
		for _, r := range []attrib.Resolver{resolver, attrib.NewSockDiag()} {
			result, ok := r.Lookup(src, dst)
			if !ok || result.PID != os.Getpid() {
				t.Fatalf("%s: %+v, ok=%v", r.Name(), result, ok)
			}
		}
	}
}
