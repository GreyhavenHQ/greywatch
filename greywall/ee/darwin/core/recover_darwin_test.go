package main

import (
	"net"
	"sync"
	"testing"
	"time"
)

// closes records the host close callbacks.
type closes struct {
	mu  sync.Mutex
	ids []uint64
}

func (c *closes) add(id uint64) {
	c.mu.Lock()
	c.ids = append(c.ids, id)
	c.mu.Unlock()
}

func (c *closes) has(id uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.ids {
		if x == id {
			return true
		}
	}
	return false
}

func registerUDP(fs *udpFlow) {
	udpFlowsMu.Lock()
	udpFlows[fs.id] = fs
	udpFlowsMu.Unlock()
}

// A panic in the QUIC classifier (under
// fs.mu, on the host's thread through cgo) drops that flow and asks the host
// to close it; the call returns and the lock is free.
func TestUDPPanicWhileClassifying(t *testing.T) {
	var c closes
	withHostHooks(t, func(uint64, []byte) {}, c.add)
	fs := &udpFlow{id: 801, done: make(chan struct{}), identityDone: make(chan struct{})}
	fs.classify = func([]byte) (string, bool) { panic("classify fault") }
	fs.relayStarter = func(*udpFlow, [][]byte) { t.Error("a dropped flow was relayed") }
	registerUDP(fs)

	udpDatagram(fs.id, []byte("dg1")) // must return
	waitFor(t, "host close", func() bool { return c.has(fs.id) })
	if lookupUDP(fs.id) != nil {
		t.Fatal("flow still registered")
	}
	if !fs.mu.TryLock() {
		t.Fatal("fs.mu left held")
	}
	fs.mu.Unlock()
}

// A panic outside fs.mu (here in the relay starter, on the same cgo call)
// ends the flow too.
func TestUDPPanicInStarter(t *testing.T) {
	var c closes
	withHostHooks(t, func(uint64, []byte) {}, c.add)
	fs := &udpFlow{id: 802, done: make(chan struct{}), identityDone: make(chan struct{})}
	fs.classify = func([]byte) (string, bool) { return "", true }
	fs.relayStarter = func(*udpFlow, [][]byte) { panic("starter fault") }
	registerUDP(fs)

	udpDatagram(fs.id, []byte("dg1"))
	waitFor(t, "host close", func() bool { return c.has(fs.id) })
	if !fs.mu.TryLock() {
		t.Fatal("fs.mu left held")
	}
	fs.mu.Unlock()
}

// panicReadConn panics on Read (the upstream side of the TCP relay).
type panicReadConn struct{ net.Conn }

func (panicReadConn) Read([]byte) (int, error) { panic("upstream read fault") }

// A panic in the TCP relay's inbound pump closes the flow and asks the host
// to close its side.
func TestTCPPumpPanicClosesFlow(t *testing.T) {
	var c closes
	withHostHooks(t, func(uint64, []byte) {}, c.add)
	a, b := net.Pipe()
	defer b.Close()
	fs := newTestFlow(panicReadConn{a})
	fs.id = 803
	done := make(chan struct{})
	go func() {
		defer close(done)
		fs.pumpInbound()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pumpInbound did not return")
	}
	waitFor(t, "host close", func() bool { return c.has(fs.id) })
	select {
	case <-fs.done:
	default:
		t.Fatal("flow not closed")
	}
}

// resolveToken gives its slot back even when identity lookup panics: more
// panics than there are slots, and a lookup still gets one.
func TestResolveTokenReleasesSlot(t *testing.T) {
	fault := func([]byte) (appProfile, string) { panic("lookup fault") }
	identityLookup.Store(&fault)
	t.Cleanup(func() { identityLookup.Store(nil) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range cap(identitySem) + 1 {
			func() {
				defer func() { _ = recover() }()
				resolveToken([]byte{1})
			}()
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("resolveToken blocked: %d of %d identity slots held after panics", len(identitySem), cap(identitySem))
	}
	if len(identitySem) != 0 {
		t.Fatalf("%d slots held", len(identitySem))
	}
}
