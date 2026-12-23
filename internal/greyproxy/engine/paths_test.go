package engine

import "testing"

func TestPathAllowed(t *testing.T) {
	cases := []struct {
		name    string
		monitor []string
		exclude []string
		path    string
		want    bool
	}{
		// Empty allowlist admits everything (pre-filter behavior).
		{"empty allowlist admits all", nil, nil, "/Users/lena/x", true},
		{"empty path never monitored under allowlist", []string{"/etc"}, nil, "", false},
		{"empty path admitted with empty allowlist", nil, nil, "", true},

		// Literal patterns are subtree prefixes.
		{"literal matches self", []string{"/etc"}, nil, "/etc", true},
		{"literal matches child", []string{"/etc"}, nil, "/etc/hosts", true},
		{"literal matches deep child", []string{"/etc"}, nil, "/etc/a/b/c", true},
		{"literal is not a string prefix", []string{"/etc"}, nil, "/etcd", false},
		{"literal outside allowlist denied", []string{"/etc"}, nil, "/var/log", false},
		{"root literal matches all", []string{"/"}, nil, "/anything/here", true},

		// Exclude always wins, even under an admitting allowlist.
		{"exclude wins over allowlist", []string{"/Users/lena"}, []string{"/Users/lena/.cache"}, "/Users/lena/.cache/x", false},
		{"exclude subtree", nil, []string{"/Users/lena/node_modules"}, "/Users/lena/node_modules/dep/i.js", false},
		{"non-excluded sibling passes", nil, []string{"/Users/lena/node_modules"}, "/Users/lena/src/main.go", true},

		// Glob patterns match the whole path (doublestar): * no cross /, ** does.
		{"star does not cross slash", []string{"/Users/*/.ssh"}, nil, "/Users/lena/.ssh", true},
		{"star does not match subpath", []string{"/Users/*/.ssh"}, nil, "/Users/lena/.ssh/id_rsa", false},
		{"globstar spans segments", []string{"/Users/*/.ssh/**"}, nil, "/Users/lena/.ssh/keys/id_rsa", true},
		{"star single-segment mismatch", []string{"/Users/*/.ssh"}, nil, "/Users/lena/team/.ssh", false},

		// Path canonicalization: // and trailing slash normalize.
		{"double slash normalized", []string{"/etc"}, nil, "/etc//hosts", true},
		{"trailing slash normalized", []string{"/etc/"}, nil, "/etc/hosts", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := PathAllowed(c.monitor, c.exclude, c.path); got != c.want {
				t.Errorf("PathAllowed(%q) with monitor=%v exclude=%v = %v, want %v", c.path, c.monitor, c.exclude, got, c.want)
			}
		})
	}
}

func TestValidateFsPathPattern(t *testing.T) {
	good := []string{"/etc", "/Users/lena/.ssh", "~/.ssh", "$HOME/.aws", "/Users/*/.ssh/**", "/a/b[0-9]"}
	for _, p := range good {
		if err := ValidateFsPathPattern(p); err != nil {
			t.Errorf("ValidateFsPathPattern(%q) = %v, want nil", p, err)
		}
	}
	bad := []string{"", "relative/path", "~", "$HOMEsuffix", "foo", "/bad/[", "/nul\x00"}
	for _, p := range bad {
		if err := ValidateFsPathPattern(p); err == nil {
			t.Errorf("ValidateFsPathPattern(%q) = nil, want error", p)
		}
	}
}

// MatchIdentity ignores host AND path scope — it answers "is this binary
// monitored at all", the ES core's pid-tree gate.
func TestMatchIdentity(t *testing.T) {
	set, err := ParseApplications([]byte(`{"version":1,"applications":[
		{"id":"claude-code","name":"Claude Code","rules":[{"signing_id":"com.anthropic.claude-code"}],
		 "monitor_paths":["/Users/lena/repo"]}
	]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Matches on identity even though the path filter would exclude "/etc".
	if id, _, ok := set.MatchIdentity(Identity{SigningID: "com.anthropic.claude-code"}); !ok || id != "claude-code" {
		t.Errorf("identity should match regardless of path scope, got ok=%v id=%q", ok, id)
	}
	if _, _, ok := set.MatchIdentity(Identity{SigningID: "com.other"}); ok {
		t.Error("non-matching identity should not match")
	}
}
