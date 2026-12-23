package convo

import "testing"

func TestMergeByID(t *testing.T) {
	in := []Turn{
		{ID: "u1", Role: "user", Text: "question"},
		{ID: "a1", Role: "assistant", Text: "It is clou", Tools: []ToolCall{{Name: "weather", Input: "Paris"}}},
		// the resumed stream: the same reply, grown, plus a tool already seen and a new block
		{ID: "a1", Role: "assistant", Text: "It is cloudy.", Tools: []ToolCall{{Name: "weather", Input: "Paris"}, {Name: "map", Input: "Paris"}}},
		{Role: "assistant", Text: "no id: kept"},
		{ID: "u2", Role: "user", Text: "next"},
		{ID: "a2", Role: "assistant", Text: "first part"},
		{ID: "a2", Role: "assistant", Text: "second part"}, // not a prefix: appended
	}
	got := MergeByID(in)
	if len(got) != 5 {
		t.Fatalf("got %d turns: %+v", len(got), got)
	}
	if got[1].Text != "It is cloudy." || len(got[1].Tools) != 2 || got[1].Tools[1].Name != "map" {
		t.Fatalf("merged reply %+v", got[1])
	}
	if got[2].Text != "no id: kept" || got[4].Text != "first part\nsecond part" {
		t.Fatalf("turns %+v", got)
	}
}

func TestMergeByIDLongText(t *testing.T) {
	long := make([]byte, maxTurnChars+100)
	for i := range long {
		long[i] = 'x'
	}
	a := Turn{ID: "a", Role: "assistant"}
	a.Text, a.TextFull = truncateKeep(string(long[:maxTurnChars+10]), maxTurnChars)
	b := Turn{ID: "a", Role: "assistant"}
	b.Text, b.TextFull = truncateKeep(string(long), maxTurnChars)
	got := MergeByID([]Turn{a, b})
	if len(got) != 1 || got[0].TextFull != string(long) {
		t.Fatalf("uncut text not kept: %d turns, full %d bytes", len(got), len(got[0].TextFull))
	}
}
