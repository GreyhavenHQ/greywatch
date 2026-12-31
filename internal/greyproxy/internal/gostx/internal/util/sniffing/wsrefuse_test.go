package sniffing

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	xio "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/io"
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
	// ReadResponse removes a Connection header that has close.
	if raw := w.String(); !strings.Contains(raw, "\r\nConnection: Upgrade, close\r\n") {
		t.Fatalf("no Upgrade connection option:\n%s", raw)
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

// A refused request that names a body and does not send it: the drain ends
// at its time limit. The round trip gets the connection in this wrapper,
// which had no read deadline to set.
func TestDrainDeniedTimeLimit(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	br := bufio.NewReader(server)
	rw := xio.NewReadWriteCloser(br, server, server)
	done := make(chan struct{})
	go func() {
		drainDenied(rw, io.NopCloser(io.LimitReader(br, 10)))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(denyDrainTime + 3*time.Second):
		t.Fatal("the drain did not end at its time limit")
	}
}
