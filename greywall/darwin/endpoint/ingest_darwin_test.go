package main

import (
	"encoding/json"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A batch with a frame whose bodies are at the largest limit is read whole:
// a line over the scanner's limit would end the batch and lose what follows.
func TestScanFramesLargestBodies(t *testing.T) {
	big := endpointwire.HTTPTxnFrame{Payload: endpointwire.HTTPTxnPayload{
		RequestBody: make([]byte, profile.LimitMaxBodyBytes), RequestBodyTail: make([]byte, 128<<10),
		ResponseBody: make([]byte, profile.LimitMaxBodyBytes),
	}}
	var batch []byte
	for _, f := range []endpointwire.HTTPTxnFrame{big, {SessionID: "next"}} {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		batch = append(append(batch, b...), '\n')
	}
	var got []endpointwire.HTTPTxnFrame
	if err := scanFrames(batch, "http", func(f endpointwire.HTTPTxnFrame, _ []byte) error {
		got = append(got, f)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0].Payload.ResponseBody) != profile.LimitMaxBodyBytes || got[1].SessionID != "next" {
		t.Fatalf("read %d frames", len(got))
	}
}
