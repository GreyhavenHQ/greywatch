package netcap

import (
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

type recSink struct {
	mu   sync.Mutex
	net  []endpointwire.NetEventFrame
	http []endpointwire.HTTPTxnFrame
}

func (s *recSink) NetEvent(f endpointwire.NetEventFrame) {
	s.mu.Lock()
	s.net = append(s.net, f)
	s.mu.Unlock()
}

func (s *recSink) HTTPTxn(f endpointwire.HTTPTxnFrame) {
	s.mu.Lock()
	s.http = append(s.http, f)
	s.mu.Unlock()
}

// useDefaultLayer gives every owner the built-in default local profile, so
// each attributed flow is reported.
func useDefaultLayer(t *testing.T, c *Capture) {
	t.Helper()
	l, err := profile.Compile(nil, profile.Options{Home: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	c.SetLocalLayers(func(uint32) *profile.Layer { return l })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
