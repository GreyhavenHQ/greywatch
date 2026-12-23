package convo

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

// Summarize keeps the provider's prompt-cache split.
func TestSummarizeCache(t *testing.T) {
	c := Summarize(&dissector.ExtractionResult{Provider: "anthropic", SSEResponse: &dissector.SSEResponseData{
		InputTokens: 13816, OutputTokens: 22, CacheReadTokens: 12933, CacheWriteTokens: 588,
	}})
	if c.InputTokens != 13816 || c.CacheReadTokens != 12933 || c.CacheWriteTokens != 588 {
		t.Fatalf("%+v", c)
	}
	if c := Summarize(&dissector.ExtractionResult{Provider: "x"}); c.CacheReadTokens != 0 || c.CacheWriteTokens != 0 {
		t.Fatalf("no response: %+v", c)
	}
}
