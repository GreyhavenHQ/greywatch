package dissector

import (
	"testing"
)

func TestGoogleAICanHandle(t *testing.T) {
	d := &GoogleAIDissector{}

	tests := []struct {
		url, method, host string
		want              bool
	}{
		// Non-streaming generateContent
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent", "POST", "generativelanguage.googleapis.com", true},
		// Streaming streamGenerateContent
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash-preview:streamGenerateContent?alt=sse", "POST", "generativelanguage.googleapis.com", true},
		// Different model
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "POST", "generativelanguage.googleapis.com", true},
		// Wrong method
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "GET", "generativelanguage.googleapis.com", false},
		// Wrong host
		{"https://api.openai.com/v1/chat/completions", "POST", "api.openai.com", false},
		// No /v1beta/models/ path
		{"https://generativelanguage.googleapis.com/v1/something", "POST", "generativelanguage.googleapis.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			got := d.CanHandle(tt.url, tt.method, tt.host)
			if got != tt.want {
				t.Errorf("CanHandle(%q, %q, %q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
			}
		})
	}
}

func TestExtractModelFromGoogleURL(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent", "gemini-2.5-flash-lite"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash-preview:streamGenerateContent?alt=sse", "gemini-3-flash-preview"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "gemini-2.5-pro"},
		{"https://example.com/no/models/path", "unknown"},
		{"https://generativelanguage.googleapis.com/v1beta/models/", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := extractModelFromGoogleURL(tt.url)
			if got != tt.want {
				t.Errorf("extractModelFromGoogleURL(%q) = %q, want %q", tt.url, got, tt.want)
			}
		})
	}
}

func TestFindDissectorGoogleAI(t *testing.T) {
	d := FindDissector(
		"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent",
		"POST",
		"generativelanguage.googleapis.com",
	)
	if d == nil {
		t.Fatal("expected to find Google AI dissector")
	}
	if d.Name() != "google-ai" {
		t.Errorf("expected dissector name 'google-ai', got %q", d.Name())
	}
}
