package profile

import "github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"

// AIHosts are the hosts whose traffic the default profile captures with bodies:
// the hosts the copied dissectors parse. Host pattern grammar
// as engine.HostAllowed: exact name, or "*." for subdomains (not the apex).
//
// aihosts_test.go checks that each entry is still claimed by a dissector, so
// the list cannot silently go stale when the dissectors change.
var AIHosts = []string{
	"api.anthropic.com",        // anthropic: Messages API
	"claude.ai", "*.claude.ai", // claude-ai: claude.ai web chat
	"api.openai.com",               // openai, openai-chat, openai-ws
	"chatgpt.com", "*.chatgpt.com", // openai-web, openai-codex
	"openrouter.ai",                         // openai-chat
	"generativelanguage.googleapis.com",     // google-ai: Gemini API
	"*.cursor.sh",                           // cursor: agent service
	"cli-chat-proxy.grok.com", "*.grok.com", // xai: Grok CLI
}

// IsAIHost reports whether host is one of AIHosts (the hosts
// whose connections alert when they are not post-quantum).
func IsAIHost(host string) bool {
	return host != "" && engine.HostAllowed(AIHosts, nil, host)
}
