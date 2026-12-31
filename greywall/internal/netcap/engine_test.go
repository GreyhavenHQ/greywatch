package netcap

import (
	"bytes"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// A cut request keeps its end: without it a long conversation loses its
// session id and newest turns.
func TestTxnFrameKeepsTheRequestTail(t *testing.T) {
	local := &endpointwire.LocalTag{Profile: "default"}
	f := txnFrame(engine.Transaction{
		SessionID: "b:1:1", RequestBody: []byte("head"), RequestBodyTruncated: true,
		RequestBodyTail: []byte("tail"), ResponseBody: []byte("resp"), ResponseBodyTruncated: true,
	}, local)
	p := f.Payload
	if !bytes.Equal(p.RequestBodyTail, []byte("tail")) || !p.RequestBodyTruncated {
		t.Errorf("tail %q truncated %v, want the request tail", p.RequestBodyTail, p.RequestBodyTruncated)
	}
	if string(p.RequestBody) != "head" || string(p.ResponseBody) != "resp" || !p.ResponseBodyTruncated || f.SessionID != "b:1:1" || f.Local != local {
		t.Errorf("frame = %+v", f)
	}
}
