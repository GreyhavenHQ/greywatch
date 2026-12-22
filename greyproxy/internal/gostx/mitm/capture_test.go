package mitm

import (
	"bytes"
	"net/http"
	"testing"
)

func TestRedactedClone(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer secret")
	h.Set("Cookie", "sid=abc")
	h.Set("Content-Type", "application/json")
	h.Add("X-Custom", "a")
	h.Add("X-Custom", "b")

	out := redactedClone(h, defaultRedactHeaders)
	if out.Get("Authorization") != "" {
		t.Error("Authorization not redacted")
	}
	if out.Get("Cookie") != "" {
		t.Error("Cookie not redacted")
	}
	if out.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type lost: %q", out.Get("Content-Type"))
	}
	if got := out.Values("X-Custom"); len(got) != 2 {
		t.Errorf("multi-value header not preserved: %v", got)
	}
	// The original must be untouched (clone, not mutate).
	if h.Get("Authorization") != "Bearer secret" {
		t.Error("redactedClone mutated the input header")
	}

	// Redaction is case-insensitive on the input list (headers canonicalize).
	out2 := redactedClone(h, []string{"authorization"})
	if out2.Get("Authorization") != "" {
		t.Error("lowercase redact entry should still drop Authorization")
	}

	if redactedClone(nil, defaultRedactHeaders) != nil {
		t.Error("nil header should clone to nil, not empty map")
	}
}

func TestContentTypeAllowed(t *testing.T) {
	allow := defaultBodyContentTypes
	cases := map[string]bool{
		"application/json":                  true,
		"application/json; charset=utf-8":   true,
		"APPLICATION/JSON":                  true, // case-insensitive
		"text/plain":                        true,
		"application/x-www-form-urlencoded": true,
		"application/octet-stream":          false,
		"image/png":                         false,
		// A missing Content-Type is captured rather than dropped: some streaming
		// APIs (e.g. chatgpt.com's codex SSE reply) send no Content-Type, and
		// silently losing that body loses the conversation's response half.
		"": true,
	}
	for ct, want := range cases {
		if got := contentTypeAllowed(ct, allow); got != want {
			t.Errorf("contentTypeAllowed(%q) = %v, want %v", ct, got, want)
		}
	}
	// An empty allowlist permits anything.
	if !contentTypeAllowed("application/octet-stream", nil) {
		t.Error("empty allowlist should permit any content-type")
	}
}

func TestCapBody(t *testing.T) {
	body := []byte("hello world")

	got, trunc := capBody(body, 100)
	if trunc || !bytes.Equal(got, body) {
		t.Errorf("under cap: got %q trunc=%v", got, trunc)
	}
	// Returned slice must be a copy (mutating it must not touch the source).
	got[0] = 'X'
	if body[0] != 'h' {
		t.Error("capBody returned a slice aliasing the input")
	}

	cut, trunc := capBody(body, 5)
	if !trunc || string(cut) != "hello" {
		t.Errorf("over cap: got %q trunc=%v, want \"hello\" true", cut, trunc)
	}

	if got, trunc := capBody(nil, 10); got != nil || trunc {
		t.Errorf("nil body: got %v trunc=%v", got, trunc)
	}
}

func TestCaptureConfigDefaults(t *testing.T) {
	var z CaptureConfig
	if z.enabled() {
		t.Error("zero CaptureConfig should be disabled")
	}
	if z.maxBody() != DefaultMaxBodyBytes {
		t.Errorf("maxBody default = %d, want %d", z.maxBody(), DefaultMaxBodyBytes)
	}
	if len(z.redactList()) == 0 {
		t.Error("nil RedactHeaders should fall back to defaults")
	}
	if len(z.allowList()) == 0 {
		t.Error("nil AllowBodyContentTypes should fall back to defaults")
	}

	// Explicit empty slices are honored (not replaced by defaults).
	custom := CaptureConfig{Headers: true, RedactHeaders: []string{}, AllowBodyContentTypes: []string{}}
	if !custom.enabled() {
		t.Error("Headers=true should be enabled")
	}
	if len(custom.redactList()) != 0 {
		t.Error("explicit empty RedactHeaders should redact nothing")
	}
	if len(custom.allowList()) != 0 {
		t.Error("explicit empty AllowBodyContentTypes should allow anything")
	}
	if (CaptureConfig{MaxBodyBytes: 10}).maxBody() != 10 {
		t.Error("explicit MaxBodyBytes should be honored")
	}
}
