package engine

import "testing"

func TestHostAllowed(t *testing.T) {
	cases := []struct {
		name             string
		monitor, exclude []string
		host             string
		want             bool
	}{
		{"both empty monitors all", nil, nil, "anything.example.com", true},
		{"both empty allows unknown host", nil, nil, "", true},
		{"exact match", []string{"claude.ai"}, nil, "claude.ai", true},
		{"exact case-insensitive", []string{"claude.ai"}, nil, "Claude.AI", true},
		{"exact non-match", []string{"claude.ai"}, nil, "example.com", false},
		{"wildcard one label", []string{"*.claude.ai"}, nil, "api.claude.ai", true},
		{"wildcard any depth", []string{"*.claude.ai"}, nil, "a.b.claude.ai", true},
		{"wildcard case-insensitive", []string{"*.Claude.AI"}, nil, "API.claude.ai", true},
		{"wildcard not apex", []string{"*.claude.ai"}, nil, "claude.ai", false},
		{"wildcard not suffix-in-label", []string{"*.claude.ai"}, nil, "notclaude.ai", false},
		{"wildcard not substring", []string{"*.claude.ai"}, nil, "api.claude.ai.evil.com", false},
		{"host port stripped", []string{"api.claude.ai"}, nil, "api.claude.ai:8443", true},
		{"wildcard host port stripped", []string{"*.claude.ai"}, nil, "api.claude.ai:8443", true},
		{"exclude host port stripped", []string{"*.claude.ai"}, []string{"telemetry.claude.ai"}, "telemetry.claude.ai:443", false},
		{"host trailing dot", []string{"claude.ai"}, nil, "claude.ai.", true},
		{"pattern trailing dot", []string{"claude.ai."}, nil, "claude.ai", true},
		{"allowlist rejects unknown host", []string{"claude.ai"}, nil, "", false},
		{"exclude only carves out", nil, []string{"*.internal.corp"}, "wiki.internal.corp", false},
		{"exclude only passes others", nil, []string{"*.internal.corp"}, "claude.ai", true},
		{"exclude only allows unknown host", nil, []string{"*.internal.corp"}, "", true},
		{"exclude wins over include", []string{"*.openai.com"}, []string{"status.openai.com"}, "status.openai.com", false},
		{"include hole survives around exclude", []string{"*.openai.com"}, []string{"status.openai.com"}, "chat.openai.com", true},
		{"in both lists stays excluded", []string{"status.openai.com"}, []string{"status.openai.com"}, "status.openai.com", false},
	}
	for _, c := range cases {
		if got := HostAllowed(c.monitor, c.exclude, c.host); got != c.want {
			t.Errorf("%s: HostAllowed(%q) = %v, want %v", c.name, c.host, got, c.want)
		}
	}
}

func TestValidateHostPattern(t *testing.T) {
	for _, p := range []string{"claude.ai", "*.claude.ai", "localhost", "*.xn--bcher-kva.example", "claude.ai.", "*.claude.ai."} {
		if err := ValidateHostPattern(p); err != nil {
			t.Errorf("ValidateHostPattern(%q) = %v, want nil", p, err)
		}
	}
	for _, p := range []string{
		"", "*.", "*", "api.*.claude.ai", "claude.*", "**.claude.ai",
		"claude.ai/path", "claude.ai:443", "claude .ai",
		".claude.ai", "claude..ai", "claude.ai\t", "bücher.example",
	} {
		if err := ValidateHostPattern(p); err == nil {
			t.Errorf("ValidateHostPattern(%q) = nil, want error", p)
		}
	}
}

func TestParseApplicationsRejectsBadHostPattern(t *testing.T) {
	for _, field := range []string{"monitor_hosts", "exclude_hosts"} {
		payload := `{"applications":[{"id":"x","rules":[{"signing_id":"s"}],"` + field + `":["api.*.bad"]}]}`
		if _, err := ParseApplications([]byte(payload)); err == nil {
			t.Errorf("expected error for bad pattern in %s", field)
		}
	}
}
