package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	xrecorder "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/recorder"
)

func TestRefusesUpgrade(t *testing.T) {
	for host, want := range map[string]bool{
		"chatgpt.com": true, "chatgpt.com:443": true, "ChatGPT.com.": true,
		"ab.chatgpt.com": false, "api.openai.com": false, "": false,
	} {
		if got := refusesUpgrade(host, "/backend-api/codex/responses"); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
	for _, path := range []string{
		"/backend-api/conversation", "/",
		// The path is exact: these only start the same.
		"/backend-api/codex/responses-preview", "/backend-api/codex/responses/compact", "/backend-api/codex/responses/",
	} {
		if refusesUpgrade("chatgpt.com", path) {
			t.Errorf("%s is refused", path)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("connection gone") }

// A client that is gone: the error comes back, and the round trip is
// reported all the same.
func TestRefuseUpgradeWriteError(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/backend-api/codex/responses", nil)
	ro := &xrecorder.HandlerRecorderObject{HTTP: &xrecorder.HTTPRecorderObject{}}
	reported := 0
	h := &Sniffer{OnHTTPRoundTrip: func(HTTPRoundTripInfo) { reported++ }}
	if err := h.refuseUpgrade(context.Background(), failWriter{}, req, ro, "id"); err == nil || !strings.Contains(err.Error(), "connection gone") {
		t.Fatalf("err = %v", err)
	}
	if reported != 1 {
		t.Fatalf("reported %d times", reported)
	}
}

// countWriter counts the writes: each is a TLS record for the client, and
// the client's library counts its reads of the answer.
type countWriter struct {
	bytes.Buffer
	n int
}

func (c *countWriter) Write(p []byte) (int, error) { c.n++; return c.Buffer.Write(p) }

func TestRefuseUpgradeOneWrite(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://chatgpt.com/backend-api/codex/responses", nil)
	ro := &xrecorder.HandlerRecorderObject{HTTP: &xrecorder.HTTPRecorderObject{}}
	var w countWriter
	var got *HTTPRoundTripInfo
	h := &Sniffer{OnHTTPRoundTrip: func(i HTTPRoundTripInfo) { got = &i }}
	if err := h.refuseUpgrade(context.Background(), &w, req, ro, "id"); err != nil {
		t.Fatal(err)
	}
	if w.n != 1 {
		t.Fatalf("%d writes, want 1", w.n)
	}
	resp, err := http.ReadResponse(bufio.NewReader(&w.Buffer), req)
	if err != nil || resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("answer: %v %v", resp, err)
	}
	if got == nil || got.StatusCode != http.StatusUpgradeRequired || got.RequestID != "id" {
		t.Fatalf("round trip = %+v", got)
	}
	if resp.Header.Get("Upgrade") == "" || !resp.Close {
		t.Fatalf("headers = %v", resp.Header)
	}
	if ro.HTTP.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("handler record status = %d", ro.HTTP.StatusCode)
	}
}
