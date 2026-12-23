package attrib

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

// TestSockDiagSelf attributes a loopback connection this test process opens to
// itself. Needs NETLINK_SOCK_DIAG (any user on most kernels) and /proc.
func TestSockDiagSelf(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	src := netip.MustParseAddrPort(c.LocalAddr().String())
	dst := netip.MustParseAddrPort(c.RemoteAddr().String())
	r := NewSockDiag()
	res, ok := r.Lookup(src, dst)
	if !ok {
		t.Fatalf("lookup failed: %+v", res)
	}
	if res.PID != os.Getpid() {
		t.Fatalf("attributed to pid %d, want %d", res.PID, os.Getpid())
	}
	// Recheck all owners even when the same process was found previously.
	res2, ok := r.Lookup(src, dst)
	if !ok || res2.FullScans != 1 {
		t.Fatalf("second lookup: ok=%v scans=%d", ok, res2.FullScans)
	}
}

func TestQueryInodeNoMatch(t *testing.T) {
	src := netip.MustParseAddrPort("127.0.0.1:1")
	dst := netip.MustParseAddrPort("127.0.0.1:2")
	if inode, _, err := QueryInode(src, dst); err == nil && inode != 0 {
		t.Fatalf("unexpected match inode=%d", inode)
	}
}
