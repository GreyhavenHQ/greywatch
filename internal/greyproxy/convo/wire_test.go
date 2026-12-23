package convo

import (
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"
)

// The endpoint ships uncut turns and the renderer cuts them, so the round trip
// has to be exact: anything Fit(Uncut(t)) loses is content that used to be
// recoverable from the stored body and no longer is.
func TestFitUncutRoundTrip(t *testing.T) {
	longText := strings.Repeat("a", maxTurnChars+500)
	longResult := strings.Repeat("r", maxTurnChars+500)
	longInput := strings.Repeat("i", dissector.MaxToolInput+500)

	want := Snapshot(&dissector.ExtractionResult{
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{
				{Type: "text", Text: longText},
				{Type: "tool_use", Name: "Bash", Input: longInput},
				{Type: "tool_result", Content: longResult},
			}},
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: "short"}}},
		},
		SSEResponse: &dissector.SSEResponseData{Text: "the reply", Thinking: "pondering"},
	})

	uncut := Uncut(want)
	// Uncut must actually carry the full text in the visible field, since that is
	// all the wire serializes — the carriers are dropped in JSON.
	if uncut[0].Text != longText {
		t.Errorf("Uncut Text = %d bytes, want the uncut %d", len(uncut[0].Text), len(longText))
	}
	if uncut[0].TextFull != "" || uncut[0].Tools[0].InputFull != "" {
		t.Error("Uncut must clear the carriers; they are not serialized")
	}
	if uncut[0].Tools[0].Input != longInput || uncut[0].Tools[1].Result != longResult {
		t.Error("Uncut must carry tool input and result at full length")
	}

	got := Fit(uncut)
	if len(got) != len(want) {
		t.Fatalf("Fit returned %d turns, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Text != want[i].Text || got[i].TextFull != want[i].TextFull {
			t.Errorf("turn %d text round trip: got (%d,%d), want (%d,%d)",
				i, len(got[i].Text), len(got[i].TextFull), len(want[i].Text), len(want[i].TextFull))
		}
		if got[i].Thinking != want[i].Thinking || got[i].Role != want[i].Role || got[i].Label != want[i].Label {
			t.Errorf("turn %d metadata round trip: got %+v, want %+v", i, got[i], want[i])
		}
		for j := range want[i].Tools {
			if got[i].Tools[j] != want[i].Tools[j] {
				t.Errorf("turn %d tool %d round trip mismatch", i, j)
			}
		}
	}
}

// Content search must index the uncut text. Deriving it from the shipped
// (uncut) turns is what makes that true without re-reading the body.
func TestContentText_ReadsUncutText(t *testing.T) {
	needle := "the-needle-past-the-display-cut"
	long := strings.Repeat("a", maxTurnChars) + needle
	turns := Snapshot(&dissector.ExtractionResult{
		Messages: []dissector.Message{
			{Role: "user", Content: []dissector.ContentBlock{{Type: "text", Text: long}}},
		},
	})
	if got := ContentText(turns); !strings.Contains(got, needle) {
		t.Error("ContentText must read past the display cut via the carrier")
	}
	if got := ContentText(Uncut(turns)); !strings.Contains(got, needle) {
		t.Error("ContentText over uncut turns must find it too")
	}
}
