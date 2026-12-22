package netcap

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
)

func privileged(t *testing.T) {
	t.Helper()
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("privileged test; set GREYWATCH_PRIV_TESTS=1 and run as root")
	}
	if err := NftAvailable(); err != nil {
		t.Skip(err)
	}
}

func TestRulesetLifecycle(t *testing.T) {
	privileged(t)
	_ = TeardownRuleset()
	if RulesetPresent() {
		t.Fatal("table should be absent before apply")
	}
	if err := ApplyRuleset(RulesetOptions{ProxyPort: 44399, InterceptPorts: []int{80, 443}, ExcludeCIDRs: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatal(err)
	}
	if !RulesetPresent() {
		t.Fatal("table should be present after apply")
	}
	// Re-apply must be atomic and idempotent.
	if err := ApplyRuleset(RulesetOptions{ProxyPort: 44399}); err != nil {
		t.Fatal(err)
	}
	if err := TeardownRuleset(); err != nil {
		t.Fatal(err)
	}
	if RulesetPresent() {
		t.Fatal("table should be gone after teardown")
	}
	if err := TeardownRuleset(); err != nil {
		t.Fatalf("teardown must be idempotent: %v", err)
	}
}

// TestRedirectRoundTrip drives the real path: nft redirect -> listener ->
// SO_ORIGINAL_DST -> sock_diag attribution -> relay to a real upstream. Needs
// outbound network (GREYWATCH_NET_TESTS=1) because locally-addressed
// destinations are deliberately never redirected.
func TestRedirectRoundTrip(t *testing.T) {
	privileged(t)
	if os.Getenv("GREYWATCH_NET_TESTS") == "" {
		t.Skip("set GREYWATCH_NET_TESTS=1 (needs outbound network)")
	}
	for _, mode := range []string{"sockdiag", "ebpf"} {
		t.Run(mode, func(t *testing.T) { testRedirectRoundTrip(t, mode) })
	}
}

func testRedirectRoundTrip(t *testing.T, mode string) {
	resolver, err := attrib.New(mode)
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := resolver.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	checked := &checkedResolver{Resolver: resolver, t: t, mode: mode}
	sink := &recSink{}
	c, err := New(Options{ProxyPort: 44398, InterceptPorts: []int{80}}, checked, proc.NewResolver(false), sink)
	if err != nil {
		t.Fatal(err)
	}
	useDefaultLayer(t, c)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()

	conn, err := net.DialTimeout("tcp", "1.1.1.1:80", 5*time.Second)
	if err != nil {
		t.Skipf("no network: %v", err)
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	body, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(body), "HTTP/1.1") {
		t.Fatalf("no HTTP response through the redirect: %q", body)
	}
	waitFor(t, func() bool { sink.mu.Lock(); defer sink.mu.Unlock(); return len(sink.net) >= 1 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	ev := sink.net[0]
	if ev.Local == nil || ev.Local.Profile != "default" || ev.Payload.Domain != "one.one.one.one" || ev.Payload.DestPort != 80 {
		t.Fatalf("net event %+v local %+v", ev, ev.Local)
	}
	st := c.Status()
	if st.Phase != "active" || st.Attributed == 0 {
		t.Fatalf("status %+v", st)
	}
}

// Check the actual redirected tuple on the asynchronous attribution path.
type checkedResolver struct {
	attrib.Resolver
	t    *testing.T
	mode string
}

func (r *checkedResolver) Lookup(src, dst netip.AddrPort) (attrib.Result, bool) {
	res, ok := r.Resolver.Lookup(src, dst)
	if !ok || res.PID != os.Getpid() || (r.mode == "ebpf" && res.FullScans != 0) {
		r.t.Errorf("%s redirected attribution: %+v, ok=%v", r.mode, res, ok)
	}
	return res, ok
}
