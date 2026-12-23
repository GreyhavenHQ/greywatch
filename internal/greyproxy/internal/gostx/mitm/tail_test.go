package mitm

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	xhttp "github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/net/http"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/internal/gostx/internal/util/sniffing"
)

func infoWith(body, tail []byte, enc string) sniffing.HTTPRoundTripInfo {
	h := http.Header{}
	if enc != "" {
		h.Set("Content-Encoding", enc)
	}
	return sniffing.HTTPRoundTripInfo{RequestHeaders: h, RequestBody: body, RequestBodyTail: tail}
}

func TestTailBody_IdentityBody_SlicedFromHead(t *testing.T) {
	// Body fit the sniffer budget (no ring tail) but exceeds the mitm cap:
	// tail comes from the end of info.RequestBody.
	body := make([]byte, 1000)
	for i := range body {
		body[i] = byte(i % 251)
	}
	cap := CaptureConfig{Bodies: true, MaxBodyBytes: 300, TailBodyBytes: 100}
	got := tailBody(infoWith(body, nil, ""), cap)
	if !bytes.Equal(got, body[900:]) {
		t.Errorf("tailBody = %d bytes, want body[900:1000]", len(got))
	}
}

func TestTailBody_PrefersRecorderRing(t *testing.T) {
	ring := []byte("the true final bytes of a >2MB body")
	cap := CaptureConfig{Bodies: true, MaxBodyBytes: 10, TailBodyBytes: 100}
	got := tailBody(infoWith(make([]byte, 50), ring, ""), cap)
	// The ring is the true ENDING of the body, so it must terminate the tail.
	// It is shorter than the budget here, so the head — the contiguous bytes
	// just before it — tops the result up rather than being discarded (see
	// TestTailBody_UnderfilledRing_SupplementedFromHead for why that matters).
	if !bytes.HasSuffix(got, ring) {
		t.Errorf("tailBody must end with the recorder ring tail")
	}
	if len(got) != 50+len(ring) {
		t.Errorf("tailBody = %d bytes, want the ring supplemented from the head (%d)", len(got), 50+len(ring))
	}
}

func TestTailBody_ContentEncoded_Nil(t *testing.T) {
	cap := CaptureConfig{Bodies: true, MaxBodyBytes: 10, TailBodyBytes: 100}
	if got := tailBody(infoWith(make([]byte, 50), nil, "gzip"), cap); got != nil {
		t.Errorf("tailBody must be nil for Content-Encoded bodies, got %d bytes", len(got))
	}
}

func TestTailBody_CapsToTailBudget(t *testing.T) {
	ring := make([]byte, 500)
	for i := range ring {
		ring[i] = byte(i % 251)
	}
	cap := CaptureConfig{Bodies: true, MaxBodyBytes: 10, TailBodyBytes: 100}
	got := tailBody(infoWith(make([]byte, 50), ring, ""), cap)
	if !bytes.Equal(got, ring[400:]) {
		t.Errorf("tailBody must keep only the LAST TailBodyBytes")
	}
}

// TestTailBody_UnderfilledRing_SupplementedFromHead covers the head/ring
// boundary the reviewer found. The recorder's ring holds only bytes PAST the
// head budget, so a body of head+1 produces a ONE-BYTE ring. Any non-nil ring
// used to replace the head outright, so the recorded tail was that
// single byte and the trailing threading metadata (Anthropic's
// metadata.user_id) was lost — the conversation was split by process tag,
// exactly the failure this feature exists to prevent.
//
// Driven through the real recorder with the sniffer's production budgets, at
// the head budget and one byte, 32 bytes and a full ring past it.
func TestTailBody_UnderfilledRing_SupplementedFromHead(t *testing.T) {
	const head = 1 << 16 // stand-in for sniffing.DefaultBodySize; same arithmetic
	const tail = 1 << 10
	const suffix = `"metadata":{"user_id":"{\"session_id\":\"a0734688-4c4c-44c8-8310-df2579382eda\"}"},"stream":true}`

	for _, over := range []int{0, 1, 32, tail, tail + 1} {
		body := append(bytes.Repeat([]byte("x"), head+over-len(suffix)), []byte(suffix)...)
		rec := xhttp.NewBodyWithTail(io.NopCloser(bytes.NewReader(body)), head, tail)
		if _, err := io.Copy(io.Discard, rec); err != nil {
			t.Fatalf("over=%d: drain: %v", over, err)
		}
		info := infoWith(rec.Content(), rec.Tail(), "")
		got := tailBody(info, CaptureConfig{Bodies: true, MaxBodyBytes: head, TailBodyBytes: tail})
		if !bytes.HasSuffix(got, []byte(suffix)) {
			t.Errorf("over=%d: tail (%d bytes, ring %d) lost the trailing session metadata",
				over, len(got), len(rec.Tail()))
		}
		if len(got) > tail {
			t.Errorf("over=%d: tail = %d bytes, must not exceed the %d budget", over, len(got), tail)
		}
	}
}
