//go:build linux

package netcap

import (
	"net/netip"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// A watchdog tick after Stop neither touches nftables nor revives the state.
func TestStoppedWatchdogDoesNothing(t *testing.T) {
	c, err := core.New(Options{ProxyPort: 1}, noResolver{}, procs{proc.NewResolver(false)}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &nftPlatform{c: c}
	c.Stop()
	p.checkRuleset()
	if c.Status().Phase != "stopped" {
		t.Fatalf("state %+v", c.Status())
	}
}

type noResolver struct{}

func (noResolver) Lookup(_, _ netip.AddrPort) (attrib.Result, bool) { return attrib.Result{}, false }
func (noResolver) Name() string                                     { return "none" }
