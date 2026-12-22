package dissector

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// Synthetic StreamTimeline traffic in the observed shape (field paths as in
// claude_ai_rpc.go). Real captures carry the user's chat, so none is stored.

type pb []byte

func (b pb) str(num protowire.Number, s string) pb {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func (b pb) msg(num protowire.Number, m pb) pb {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, m)
}

func (b pb) varint(num protowire.Number, v uint64) pb {
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

// event wraps upsert records as one live timeline message:
// 1 { 1 {...}, 10 {1 id} }.
func event(id string, records ...pb) pb { return timelineEvent(id, false, records) }

// snapshotEvent is the first event of a fresh subscription: the upsert has
// field 1 = 1 and holds the conversation's state.
func snapshotEvent(id string, records ...pb) pb { return timelineEvent(id, true, records) }

func timelineEvent(id string, snapshot bool, records []pb) pb {
	var up pb
	if snapshot {
		up = up.varint(1, 1)
	}
	for _, r := range records {
		up = append(up, r...)
	}
	return pb(nil).msg(1, pb(nil).msg(1, up).msg(10, pb(nil).str(1, id)))
}

func envelope(flags byte, m []byte) []byte {
	if flags&1 != 0 {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(m)
		_ = w.Close()
		m = z.Bytes()
	}
	out := []byte{flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(m)))
	return append(out, m...)
}

const (
	tlConv = "96541161-0000-4000-8000-000000000001"
	tlUser = "6f1220e1-0000-4000-8000-000000000002"
	tlAsst = "85537db0-0000-4000-8000-000000000003"
)

func conversation() pb {
	return pb(nil).msg(2, pb(nil).str(1, tlConv).str(2, "Weather today").msg(6, pb(nil).str(2, "claude-opus-5-5")))
}

func message(id string, user bool) pb {
	sender := uint64(2)
	if user {
		sender = 1
	}
	return pb(nil).msg(3, pb(nil).str(1, id).str(2, tlConv).varint(3, sender))
}

func group(id, msgID, label string) pb {
	return pb(nil).msg(4, pb(nil).str(1, id).str(2, msgID).str(5, label))
}

func textBlock(id, groupID, text string) pb {
	return pb(nil).msg(5, pb(nil).str(1, id).str(2, groupID).str(9, text))
}

func toolBlock(id, groupID, name, toolID, input string) pb {
	b := pb(nil).str(1, id).str(2, groupID).str(5, "Checking").str(40, name).str(41, toolID)
	if input != "" {
		b = b.str(16, input)
	}
	return pb(nil).msg(5, b)
}

func timelineTxn(t *testing.T, events ...[]byte) ExtractionInput {
	t.Helper()
	var resp []byte
	for _, e := range events {
		resp = append(resp, e...)
	}
	req := envelope(0, pb(nil).str(1, tlConv).varint(3, 1))
	return ExtractionInput{
		URL:          "https://claude.ai/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/StreamTimeline",
		Method:       "POST",
		Host:         "claude.ai",
		RequestBody:  req,
		ResponseBody: resp,
		RequestCT:    "application/connect+proto",
		ResponseCT:   "application/connect+proto",
	}
}

func TestClaudeAITimelineTurn(t *testing.T) {
	in := timelineTxn(t,
		envelope(0, snapshotEvent("1-0", conversation())), // a new chat: state is the conversation only
		envelope(1, event("2-0", message(tlUser, true), group("dgrp_u", tlUser, ""), textBlock("cblk_u", "dgrp_u", "how is the weather today"))),
		envelope(0, event("3-0", message(tlAsst, false), group("dgrp_t", tlAsst, "Using Location"),
			toolBlock("cblk_t1", "dgrp_t", "mcp__claude_ai__approximate_location", "toolu_01", ""))),
		envelope(0, event("4-0", toolBlock("cblk_t2", "dgrp_t", "weather_fetch", "toolu_02", "Paris, FR"))),
		envelope(0, event("5-0", group("dgrp_think", tlAsst, "Thinking"), pb(nil).msg(5, pb(nil).str(1, "cblk_think").str(2, "dgrp_think").str(5, "Thinking...")))),
		envelope(0, event("6-0", group("dgrp_a", tlAsst, ""), textBlock("cblk_a", "dgrp_a", "It's cloudy"))),
		envelope(1, event("7-0", textBlock("cblk_a", "dgrp_a", "It's cloudy in Paris, about 8°C."))), // the grown snapshot
		envelope(2, []byte(`{}`)), // end of stream
	)
	d := &ClaudeAIDissector{}
	if !d.CanHandle(in.URL, in.Method, in.Host) {
		t.Fatal("CanHandle")
	}
	r, err := d.Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Provider != "claude-ai" || !r.PerTurn || r.SessionID != tlConv || r.Model != "claude-opus-5-5" {
		t.Fatalf("result %+v", r)
	}
	if len(r.Messages) != 2 || r.MessageCount != 2 {
		t.Fatalf("messages %+v", r.Messages)
	}
	u, a := r.Messages[0], r.Messages[1]
	if u.ID != tlUser || a.ID != tlAsst {
		t.Fatalf("message ids %q %q", u.ID, a.ID)
	}
	if u.Role != "user" || len(u.Content) != 1 || u.Content[0].Text != "how is the weather today" {
		t.Fatalf("user %+v", u)
	}
	if a.Role != "assistant" || len(a.Content) != 3 {
		t.Fatalf("assistant %+v", a)
	}
	if c := a.Content[0]; c.Type != "tool_use" || c.Name != "mcp__claude_ai__approximate_location" || c.ID != "toolu_01" {
		t.Fatalf("tool 1 %+v", c)
	}
	if c := a.Content[1]; c.Type != "tool_use" || c.Name != "weather_fetch" || c.Input != "Paris, FR" {
		t.Fatalf("tool 2 %+v", c)
	}
	if c := a.Content[2]; c.Type != "text" || c.Text != "It's cloudy in Paris, about 8°C." {
		t.Fatalf("text %+v", c)
	}
	if r.SSEResponse == nil || r.SSEResponse.Text != "It's cloudy in Paris, about 8°C." {
		t.Fatalf("response %+v", r.SSEResponse)
	}
}

// A reload: the fresh subscription's snapshot holds both earlier turns. They
// are history (the calls that produced them were already counted), so the
// call adds no turn; the conversation and model still come through.
func TestClaudeAITimelineReloadSnapshotAddsNothing(t *testing.T) {
	const u2, a2 = "user-2", "asst-2"
	in := timelineTxn(t,
		envelope(1, snapshotEvent("9-0", conversation(),
			message(tlUser, true), message(tlAsst, false), message(u2, true), message(a2, false),
			group("g1", tlUser, ""), group("g2", tlAsst, ""), group("g3", u2, ""), group("g4", a2, ""),
			textBlock("b1", "g1", "turn one"), textBlock("b2", "g2", "reply one"),
			textBlock("b3", "g3", "turn two"), textBlock("b4", "g4", "reply two"))),
		envelope(0, pb(nil).msg(1, pb(nil).msg(6, pb(nil).varint(1, 1)))),
		envelope(2, []byte(`{}`)),
	)
	r, err := (&ClaudeAIDissector{}).Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 0 || r.SSEResponse != nil || r.SessionID != tlConv || r.Model != "claude-opus-5-5" {
		t.Fatalf("result %+v", r)
	}
}

// A reload during a reply: the snapshot has the partial reply, live events
// finish it. Only the live part is this call's: the assistant message with
// the finished block, attributed through the snapshot's group->message map.
func TestClaudeAITimelineReloadMidReply(t *testing.T) {
	in := timelineTxn(t,
		envelope(0, snapshotEvent("9-0", conversation(),
			message(tlUser, true), message(tlAsst, false),
			group("g1", tlUser, ""), group("g2", tlAsst, ""),
			textBlock("b1", "g1", "the question"), textBlock("b2", "g2", "partial"))),
		envelope(0, event("10-0", textBlock("b2", "g2", "partial, then finished"))),
	)
	r, err := (&ClaudeAIDissector{}).Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 1 || r.Messages[0].Role != "assistant" || r.Messages[0].Content[0].Text != "partial, then finished" {
		t.Fatalf("messages %+v", r.Messages)
	}
}

// A stream with no new turn (the client re-subscribing) adds nothing, and the
// conversation id still comes from the request.
func TestClaudeAITimelineNoTurn(t *testing.T) {
	in := timelineTxn(t, envelope(0, pb(nil).msg(1, pb(nil).msg(6, pb(nil)))), envelope(2, []byte(`{}`)))
	r, err := (&ClaudeAIDissector{}).Extract(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 0 || r.SSEResponse != nil || r.SessionID != tlConv {
		t.Fatalf("result %+v", r)
	}
}

// Garbage, truncated envelopes and a bad gzip frame must not panic.
func TestClaudeAITimelineMalformed(t *testing.T) {
	good := envelope(0, event("1-0", message(tlUser, true), group("g", tlUser, ""), textBlock("b", "g", "hi")))
	inputs := [][]byte{
		nil,
		{0xff},
		good[:len(good)-3],
		append([]byte{1, 0, 0, 0, 3}, 1, 2, 3),
		append(envelope(0, []byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f}), good...),
	}
	for i, body := range inputs {
		in := timelineTxn(t)
		in.ResponseBody = body
		if _, err := (&ClaudeAIDissector{}).Extract(in); err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
	}
}

func TestClaudeAIRPCCanHandle(t *testing.T) {
	d := &ClaudeAIDissector{}
	const rpc = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/"
	for _, c := range []struct {
		url, method, host string
		want              bool
	}{
		{"https://claude.ai" + rpc + "StreamTimeline", "POST", "claude.ai", true},
		{rpc + "StreamTimeline", "POST", "claude.ai:443", true},
		{rpc + "StreamTimeline?x=1", "POST", "claude.ai", true},
		{rpc + "PerformAction", "POST", "claude.ai", false},
		{rpc + "StreamTimeline", "GET", "claude.ai", false},
		{rpc + "StreamTimeline", "POST", "evilclaude.ai", false},
		{"/api/organizations/o/chat_conversations/c/completion", "POST", "claude.ai", true},
	} {
		if got := d.CanHandle(c.url, c.method, c.host); got != c.want {
			t.Errorf("CanHandle(%q, %s, %s) = %v", c.url, c.method, c.host, got)
		}
	}
}
