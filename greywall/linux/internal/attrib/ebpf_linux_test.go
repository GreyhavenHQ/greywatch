package attrib

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func requireEBPF(t *testing.T) {
	t.Helper()
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires privileged Linux with host PID/cgroup namespaces")
	}
}

func TestEBPFTuples(t *testing.T) {
	requireEBPF(t)
	r, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			ln, err := net.Listen("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var clients, servers []net.Conn
			for range 2 {
				c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				server, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				clients = append(clients, c)
				servers = append(servers, server)
			}
			for i, c := range clients {
				src := netip.MustParseAddrPort(c.LocalAddr().String())
				dst := netip.MustParseAddrPort(c.RemoteAddr().String())
				v, err := r.lookup(src, dst)
				if err != nil || int(v.Pid) != os.Getpid() {
					t.Fatalf("map %s -> %s: %+v, %v; want pid %d", src, dst, v, err, os.Getpid())
				}
				res, ok := r.Lookup(src, dst)
				if !ok || res.PID != os.Getpid() || res.UID != uint32(os.Geteuid()) || res.FullScans != 0 {
					t.Fatalf("lookup: %+v, ok=%v", res, ok)
				}
				// A stale PID entry must not claim a newer incarnation.
				stale := v
				stale.Ktime = 0
				if dst.Addr().Is4() {
					key := attribKey4{Saddr: src.Addr().As4(), Daddr: dst.Addr().As4(), Sport: src.Port(), Dport: dst.Port()}
					if err := r.objects.Flows4.Put(key, stale); err != nil {
						t.Fatal(err)
					}
					if _, ok := r.Lookup(src, dst); ok {
						t.Fatal("accepted stale process owner")
					}
					if err := r.objects.Flows4.Put(key, v); err != nil {
						t.Fatal(err)
					}
				}
				// CloseWait must remove the tuple without waiting for LRU eviction.
				_ = servers[i].Close()
				deadline := time.Now().Add(time.Second)
				for {
					_, err := r.lookup(src, dst)
					if err != nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("closed tuple still in map")
					}
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
}

func TestEBPFPredatingConnection(t *testing.T) {
	requireEBPF(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	r, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	src := netip.MustParseAddrPort(c.LocalAddr().String())
	dst := netip.MustParseAddrPort(c.RemoteAddr().String())
	if _, ok := r.Lookup(src, dst); ok {
		t.Fatal("forced mode used a fallback")
	}
	r.fallback = NewSockDiag()
	res, ok := r.Lookup(src, dst)
	if !ok || res.PID != os.Getpid() {
		t.Fatalf("fallback: %+v, ok=%v", res, ok)
	}
}

func TestBackendSelection(t *testing.T) {
	r, err := New("sockdiag")
	if err != nil || r.Name() != "sockdiag" {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := New("invalid"); err == nil {
		t.Fatal("accepted unknown backend")
	}
}

func TestEBPFMappedIPv4(t *testing.T) {
	requireEBPF(t)
	r, err := NewEBPF(false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	dst := netip.MustParseAddrPort(ln.Addr().String())
	if err := unix.Connect(fd, &unix.SockaddrInet6{Addr: dst.Addr().As16(), Port: int(dst.Port())}); err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	local := sa.(*unix.SockaddrInet6)
	src := netip.AddrPortFrom(netip.AddrFrom16(local.Addr).Unmap(), uint16(local.Port))
	res, ok := r.Lookup(src, dst)
	if !ok || res.PID != os.Getpid() || res.FullScans != 0 {
		t.Fatalf("mapped IPv4: %+v, ok=%v", res, ok)
	}
}

// Run in the unprivileged test container to exercise actual loader failure.
func TestEBPFUnavailable(t *testing.T) {
	if os.Getenv("GREYWATCH_BPF_DENIED") != "1" {
		t.Skip("requires a container with all capabilities dropped")
	}
	r, err := New("auto")
	if err != nil || r.Name() != "sockdiag" {
		t.Fatalf("auto fallback: %v, %v", r, err)
	}
	if r, err := New("ebpf"); err == nil || r != nil {
		t.Fatalf("forced eBPF unexpectedly succeeded: %v, %v", r, err)
	}
}
