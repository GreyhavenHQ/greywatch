package main

import "testing"

// The reported state is what status shows; a number out of range is "off".
func TestCAEnvState(t *testing.T) {
	t.Cleanup(func() { reportCAEnv(0, "") })
	for state, want := range map[int]string{0: "", 1: "on", 2: "other", 3: "untrusted", 4: "failed", 9: "", -1: ""} {
		reportCAEnv(state, "")
		if got := caEnvState(); got != want {
			t.Fatalf("state %d: %q, want %q", state, got, want)
		}
	}
}

// A conflict that could not go to the audit log (here: no writer) is not
// marked as written, so a later report writes it.
func TestCAEnvConflictNotMarkedWithoutWriter(t *testing.T) {
	t.Cleanup(func() { reportCAEnv(0, "") })
	if currentWriter() != nil {
		t.Skip("a local writer is open")
	}
	reportCAEnv(caEnvOther, "not set, another value is there: SSL_CERT_FILE")
	caEnvMu.Lock()
	audited := caEnvAudited
	caEnvMu.Unlock()
	if audited != "" {
		t.Fatalf("marked as audited without a writer: %q", audited)
	}
	if got := caEnvState(); got != "other" {
		t.Fatalf("state %q", got)
	}
}
