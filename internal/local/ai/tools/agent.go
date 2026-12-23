package tools

import (
	"bytes"
	"encoding/json"
	"maps"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
)

// AgentArg is the optional tool argument that describes the calling agent.
// It is not an API parameter: SplitAgent removes it and the client sends it
// in X-Greywatch-Agent, for the call log.
const AgentArg = "agent"

var agentSchema = map[string]any{
	"type":        "object",
	"description": "About you, the calling agent, and this call, for the user's AI call log in Greywatch. Optional; please send it.",
	"properties": map[string]any{
		"model": map[string]any{"type": "string", "description": "Your model ID, for example claude-opus-4-5."},
		"session_id": map[string]any{
			"type":        "string",
			"description": "A random ID that you make at your first call for the user's current request, for example 7f3k9q2m. Send the same ID on every call for that request.",
		},
		"task":   map[string]any{"type": "string", "description": "The user's request that you are working on, in one sentence."},
		"reason": map[string]any{"type": "string", "description": "Why you make this call, in one sentence."},
	},
}

// WithAgent returns a copy of a tool's input schema with the optional agent
// argument.
func WithAgent(schema map[string]any) map[string]any {
	out := maps.Clone(schema)
	props, _ := schema["properties"].(map[string]any)
	props = maps.Clone(props)
	if props == nil {
		props = map[string]any{}
	}
	props[AgentArg] = agentSchema
	out["properties"] = props
	return out
}

// WithoutParams returns a copy of an input schema without the named
// properties (a tool's ContentParams while content is not allowed).
func WithoutParams(schema map[string]any, names []string) map[string]any {
	if len(names) == 0 {
		return schema
	}
	out := maps.Clone(schema)
	props, _ := schema["properties"].(map[string]any)
	props = maps.Clone(props)
	for _, n := range names {
		delete(props, n)
	}
	out["properties"] = props
	return out
}

// SplitAgent removes the agent argument from args. A missing or malformed
// agent gives an empty Agent; it never fails the call. Arguments that are
// not an object are returned unchanged (the catalog rejects them).
func SplitAgent(args json.RawMessage) (client.Agent, json.RawMessage) {
	var obj map[string]json.RawMessage
	if len(bytes.TrimSpace(args)) == 0 || json.Unmarshal(args, &obj) != nil || obj == nil {
		return client.Agent{}, args
	}
	raw, ok := obj[AgentArg]
	if !ok {
		return client.Agent{}, args
	}
	delete(obj, AgentArg)
	rest, _ := json.Marshal(obj)
	var in struct {
		Model     any `json:"model"`
		SessionID any `json:"session_id"`
		Task      any `json:"task"`
		Reason    any `json:"reason"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return client.Agent{}, rest
	}
	str := func(v any) string { s, _ := v.(string); return s }
	return client.Agent{Model: str(in.Model), SessionID: str(in.SessionID), Task: str(in.Task), Reason: str(in.Reason)}, rest
}
