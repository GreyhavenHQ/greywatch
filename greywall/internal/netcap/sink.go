package netcap

import (
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Sink receives what the capture discovers: net events and HTTP
// transactions (the daemon's local sink stores them for their owner).
// Frames arrive seq-less; the sink stamps them. Calls must be cheap and
// non-blocking (the sink batches to disk).
type Sink interface {
	NetEvent(endpointwire.NetEventFrame)
	HTTPTxn(endpointwire.HTTPTxnFrame)
}

// NopSink discards everything (tests, dry runs).
type NopSink struct{}

func (NopSink) NetEvent(endpointwire.NetEventFrame) {}
func (NopSink) HTTPTxn(endpointwire.HTTPTxnFrame)   {}
