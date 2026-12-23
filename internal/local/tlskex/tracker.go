package tlskex

import (
	"sync"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Tracker follows one passthrough TCP connection: the client's hello from the
// sniffed bytes and the server's from a copy of the first inbound bytes. The
// relay calls Server from its read loop; frames read Info from another
// goroutine. A nil *Tracker is a no-op.
type Tracker struct {
	mu     sync.Mutex
	client *Client
	server ServerParser
	done   atomic.Bool
	info   atomic.Pointer[endpointwire.TLSInfo]
}

// NewTracker starts tracking a connection whose first client bytes are
// sniffed. It returns nil when they are not a whole ClientHello (not TLS, or
// cut short): nothing to track.
func NewTracker(sniffed []byte) *Tracker {
	c, ok := ClientHelloRecords(sniffed)
	if !ok {
		return nil
	}
	t := &Tracker{client: c}
	t.info.Store(Info(c, nil, LegPassthrough))
	return t
}

// Server feeds a copy of the next server bytes. Cheap once the handshake was
// read.
func (t *Tracker) Server(b []byte) {
	if t == nil || t.done.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.server.Done() {
		return
	}
	// A versioned record is published only when the parse is done: a TLS
	// 1.2 ServerHello comes before the certificate and the
	// ServerKeyExchange (the group), and a frame in between must not store
	// a record without them, since the store keeps the first versioned one.
	// An unversioned one (a HelloRetryRequest alone)
	// stays unknown, which the store replaces later.
	done := t.server.Feed(b)
	if r := t.server.Result(); done || (r != nil && r.Version == 0) {
		t.info.Store(Info(t.client, r, LegPassthrough))
	}
	if done {
		t.done.Store(true)
	}
}

// Info is the connection's record so far (the client's offer alone until the
// server's hello was read); nil for a nil tracker.
func (t *Tracker) Info() *endpointwire.TLSInfo {
	if t == nil {
		return nil
	}
	return t.info.Load()
}
