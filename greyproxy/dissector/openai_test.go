package dissector

import (
	"testing"
)

func TestOpenAICanHandle(t *testing.T) {
	d := &OpenAIDissector{}

	tests := []struct {
		url, method, host string
		want              bool
	}{
		{"https://api.openai.com/v1/responses", "POST", "api.openai.com", true},
		{"https://api.openai.com/v1/responses?stream=true", "POST", "api.openai.com", true},
		{"https://api.openai.com/v1/responses", "GET", "api.openai.com", false},
		{"https://api.openai.com/v1/chat/completions", "POST", "api.openai.com", false},
		{"https://api.anthropic.com/v1/messages", "POST", "api.anthropic.com", false},
	}

	for _, tt := range tests {
		got := d.CanHandle(tt.url, tt.method, tt.host)
		if got != tt.want {
			t.Errorf("CanHandle(%q, %q, %q) = %v, want %v", tt.url, tt.method, tt.host, got, tt.want)
		}
	}
}

func TestOpenAIClassifyThreadDirect(t *testing.T) {
	sysBlocks := []SystemBlock{{Type: "text", Text: "You are a coding agent..."}}

	tests := []struct {
		name  string
		tools []Tool
		want  string
	}{
		{
			"main with task tool",
			[]Tool{{Name: "question"}, {Name: "bash"}, {Name: "read"}, {Name: "task"}, {Name: "webfetch"}},
			"main",
		},
		{
			"subagent without management tools",
			[]Tool{{Name: "bash"}, {Name: "read"}, {Name: "glob"}, {Name: "grep"}, {Name: "webfetch"}},
			"subagent",
		},
		{
			"utility no tools",
			nil,
			"utility",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyThread("openai", sysBlocks, tt.tools)
			if got != tt.want {
				t.Errorf("ClassifyThread(openai) = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFindDissectorOpenAI(t *testing.T) {
	d := FindDissector("https://api.openai.com/v1/responses", "POST", "api.openai.com")
	if d == nil {
		t.Fatal("expected to find OpenAI dissector")
	}
	if d.Name() != "openai" {
		t.Errorf("expected dissector name 'openai', got %q", d.Name())
	}
}

func TestOpenAIToolSummary(t *testing.T) {
	tests := []struct {
		name     string
		toolName string
		input    map[string]any
		want     string
	}{
		{"bash with command", "bash", map[string]any{"command": "ls -la"}, "ls -la"},
		{"read file", "read", map[string]any{"file_path": "/home/user/src/main.go"}, "src/main.go"},
		{"webfetch", "webfetch", map[string]any{"url": "https://example.com"}, "https://example.com"},
		{"grep", "grep", map[string]any{"pattern": "TODO", "path": "/src"}, "pattern: TODO in src"},
		{"glob", "glob", map[string]any{"pattern": "**/*.go"}, "**/*.go"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractToolSummary(tt.toolName, tt.input)
			if got != tt.want {
				t.Errorf("ExtractToolSummary(%q, ...) = %q, want %q", tt.toolName, got, tt.want)
			}
		})
	}
}
