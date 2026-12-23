package dissector

// claude.ai chat over Connect-RPC (as observed 2026-11-23, claude.ai web in
// Chrome). The web app no longer posts to /chat_conversations/{id}/completion
// (claude_ai.go); a chat is:
//
//   POST /claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/PerformAction
//     application/proto, unary: the user's action (send message: prompt, model).
//   POST /claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/StreamTimeline
//     application/connect+proto, server streaming: the conversation's timeline
//     events while the reply is produced. Envelopes are often gzip-compressed
//     (Connect-Content-Encoding: gzip).
//
// StreamTimeline alone carries the whole turn: it echoes the new user message
// and streams the assistant's reply, so ClaudeAIDissector reads only it. The
// schema (anthropic.bard.api.v1alpha) is not public; observed field paths of
// one timeline message:
//
//   1 event
//     1 upsert
//       1 snapshot flag (1 = the conversation's state as of now, not news)
//       2 conversation: 1 id, 2 title, 6.2 model
//       3 message:      1 id, 2 conversation id, 3 sender (1 user, 2 assistant), 11 parent id
//       4 group:        1 id, 2 message id, 5 label ("Thinking", "Using Location")
//       5 block:        1 id, 2 group id, 9 text (full snapshot, repeated as it
//                       grows), 40 tool name, 41 tool_use id, 16 tool input summary
//     10.1 event id ("<unix ms>-<n>")
//
// Groups, messages and blocks are upserts: the same id comes again with more
// text. The latest text wins; order is first appearance.
//
// A fresh subscription (new chat, page reload; the request has no cursor)
// starts with one snapshot event holding the conversation's state: for a new
// chat only the conversation, after a reload every message and block so far.
// A resumed one (request field 2 = the last event id) gets only live events.
// Snapshot records are history: they give ids, sender and group->message, but
// only blocks a live event touches are rendered. So each call contributes
// just the turn produced during it (PerTurn), and a reload adds nothing.
// Verified 2026-11-23 on a two-turn conversation plus a reload: streams of
// 2, 2 and 0 messages (before this rule the reload replayed all 4).
//
// The server also ends a stream mid-reply now and then; the client resumes
// (cursor) and the rest of the same message arrives in the next call. Each
// Message carries claude.ai's message id, so the turns of one message merge
// across calls (convo.MergeByID).
//
// Known limit: PerformAction (attachments, settings) is not read.

import (
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

const claudeAIRPCService = "/claudeai-rpc/anthropic.bard.api.v1alpha.ConversationService/"

// claudeAIStreamTimeline is the RPC this dissector reads.
const claudeAIStreamTimeline = claudeAIRPCService + "StreamTimeline"

// Bounds against a hostile or broken stream: distinct ids kept per kind.
const maxClaudeAITimelineIDs = 4096

// isClaudeAIStreamTimeline reports whether url (absolute or a path) is the
// StreamTimeline RPC.
func isClaudeAIStreamTimeline(url string) bool {
	path := url
	if i := strings.Index(path, "://"); i >= 0 {
		if j := strings.IndexByte(path[i+3:], '/'); j >= 0 {
			path = path[i+3+j:]
		}
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return path == claudeAIStreamTimeline
}

type claudeAIMessage struct {
	id   string
	user bool
}

type claudeAIBlock struct {
	id, group        string
	text             string
	toolName, toolID string
	toolInput        string
	live             bool // touched by a live (non-snapshot) event
}

// claudeAITimeline accumulates one stream's upserts.
type claudeAITimeline struct {
	conversation, model string
	messages            []*claudeAIMessage
	messageByID         map[string]*claudeAIMessage
	groupMessage        map[string]string // group id -> message id
	blocks              []*claudeAIBlock
	blockByID           map[string]*claudeAIBlock
}

// extractClaudeAITimeline reads one StreamTimeline call: the turn it carries.
func extractClaudeAITimeline(provider string, input ExtractionInput) (*ExtractionResult, error) {
	result := &ExtractionResult{Provider: provider, PerTurn: true, Model: "unknown"}
	tl := &claudeAITimeline{
		messageByID: map[string]*claudeAIMessage{}, groupMessage: map[string]string{},
		blockByID: map[string]*claudeAIBlock{},
	}
	// The request names the conversation (field 1), even when the stream
	// carries no conversation record.
	for _, env := range splitConnectEnvelopes(input.RequestBody) {
		if env.flags&0x02 == 0 {
			if v, ok := protoBytes(env.msg, 1); ok && tl.conversation == "" {
				tl.conversation = string(v)
			}
		}
	}
	for _, env := range splitConnectEnvelopes(input.ResponseBody) {
		if env.flags&0x02 != 0 {
			continue // end-of-stream trailer (JSON)
		}
		event, ok := protoBytes(env.msg, 1)
		if !ok {
			continue
		}
		forEachField(event, func(num protowire.Number, v []byte) {
			if num == 1 {
				tl.upsert(v)
			}
		})
	}
	result.SessionID = tl.conversation
	if tl.model != "" {
		result.Model = tl.model
	}
	result.Messages = tl.render()
	result.MessageCount = len(result.Messages)
	for i := len(result.Messages) - 1; i >= 0; i-- {
		m := result.Messages[i]
		if m.Role != "assistant" {
			continue
		}
		var text []string
		for _, b := range m.Content {
			if b.Type == "text" {
				text = append(text, b.Text)
			}
		}
		if len(text) > 0 {
			// Joined as convo joins a message's text blocks, so the transcript
			// sees the reply as the last turn's text, not as one more turn.
			result.SSEResponse = &SSEResponseData{Text: strings.Join(text, "\n")}
		}
		break
	}
	return result, nil
}

func (tl *claudeAITimeline) upsert(b []byte) {
	snapshot := false
	if f, ok := protoVarint(b, 1); ok && f == 1 {
		snapshot = true
	}
	forEachField(b, func(num protowire.Number, v []byte) {
		switch num {
		case 2: // conversation
			if id, ok := protoBytes(v, 1); ok && tl.conversation == "" {
				tl.conversation = string(id)
			}
			if mm, ok := protoBytes(v, 6); ok {
				if m, ok := protoBytes(mm, 2); ok && len(m) > 0 {
					tl.model = string(m)
				}
			}
		case 3: // message
			id, ok := protoBytes(v, 1)
			if !ok || len(id) == 0 {
				return
			}
			m := tl.message(string(id))
			if m == nil {
				return
			}
			if s, ok := protoVarint(v, 3); ok {
				m.user = s == 1
			}
		case 4: // group
			id, ok1 := protoBytes(v, 1)
			msg, ok2 := protoBytes(v, 2)
			if ok1 && ok2 && len(id) > 0 && len(msg) > 0 && len(tl.groupMessage) < maxClaudeAITimelineIDs {
				tl.groupMessage[string(id)] = string(msg)
				tl.message(string(msg))
			}
		case 5: // content block
			id, ok := protoBytes(v, 1)
			if !ok || len(id) == 0 {
				return
			}
			blk := tl.blockByID[string(id)]
			if blk == nil {
				if len(tl.blocks) >= maxClaudeAITimelineIDs {
					return
				}
				blk = &claudeAIBlock{id: string(id)}
				tl.blockByID[blk.id] = blk
				tl.blocks = append(tl.blocks, blk)
			}
			if !snapshot {
				blk.live = true
			}
			if g, ok := protoBytes(v, 2); ok && len(g) > 0 {
				blk.group = string(g)
			}
			if t, ok := protoBytes(v, 9); ok {
				blk.text = string(t) // a snapshot: the latest wins
			}
			if t, ok := protoBytes(v, 40); ok && len(t) > 0 {
				blk.toolName = string(t)
			}
			if t, ok := protoBytes(v, 41); ok && len(t) > 0 {
				blk.toolID = string(t)
			}
			if t, ok := protoBytes(v, 16); ok && len(t) > 0 {
				blk.toolInput = capToolInput(string(t))
			}
		}
	})
}

// message returns the message for id, adding it in first-appearance order.
func (tl *claudeAITimeline) message(id string) *claudeAIMessage {
	if m := tl.messageByID[id]; m != nil {
		return m
	}
	if len(tl.messages) >= maxClaudeAITimelineIDs {
		return nil
	}
	m := &claudeAIMessage{id: id}
	tl.messageByID[id] = m
	tl.messages = append(tl.messages, m)
	return m
}

// render builds the turns: each message's live blocks in first-appearance
// order. Blocks with neither text nor a tool (a "Thinking..." placeholder)
// are left out, and so is a message left with no blocks.
func (tl *claudeAITimeline) render() []Message {
	content := map[string][]ContentBlock{}
	for _, b := range tl.blocks {
		msg := tl.groupMessage[b.group]
		if msg == "" || !b.live {
			continue // history from a snapshot
		}
		switch {
		case b.toolID != "" || b.toolName != "":
			content[msg] = append(content[msg], ContentBlock{
				Type: "tool_use", ID: b.toolID, Name: b.toolName, Input: b.toolInput,
				ToolSummary: b.toolInput,
			})
		case strings.TrimSpace(b.text) != "":
			content[msg] = append(content[msg], ContentBlock{Type: "text", Text: b.text})
		}
	}
	var out []Message
	for _, m := range tl.messages {
		c := content[m.id]
		if len(c) == 0 {
			continue
		}
		role := "assistant"
		if m.user {
			role = "user"
		}
		out = append(out, Message{ID: m.id, Role: role, Content: c})
	}
	return out
}

// --- protobuf helpers (wire format only; the schema is not public) ---

// forEachField calls fn for each length-delimited field of b, in order.
// Other wire types are skipped; a malformed tail ends the walk.
func forEachField(b []byte, fn func(protowire.Number, []byte)) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return
		}
		b = b[n:]
		if typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return
			}
			fn(num, v)
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return
		}
		b = b[m:]
	}
}

// protoBytes returns the last length-delimited field num of b.
func protoBytes(b []byte, num protowire.Number) ([]byte, bool) {
	var out []byte
	found := false
	forEachField(b, func(n protowire.Number, v []byte) {
		if n == num {
			out, found = v, true
		}
	})
	return out, found
}

// protoVarint returns the last varint field num of b.
func protoVarint(b []byte, num protowire.Number) (uint64, bool) {
	var out uint64
	found := false
	for len(b) > 0 {
		n, typ, k := protowire.ConsumeTag(b)
		if k < 0 {
			break
		}
		b = b[k:]
		if typ == protowire.VarintType && n == num {
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				break
			}
			out, found = v, true
			b = b[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(n, typ, b)
		if m < 0 {
			break
		}
		b = b[m:]
	}
	return out, found
}
