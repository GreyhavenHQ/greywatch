package profile

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

// A local profile's network rules, connection and request level.
func TestLocalRules(t *testing.T) {
	l := mustLayer(t, `{"version":1,"profiles":[
		{"id":"slack","rules":[{"signing_id":"com.tinyspeck.slackmacgap"}],"enforcement_mode":"enforce","strict":true,
		 "access_rules":[{"action":"deny","hosts":["*.pastebin.com","pastebin.com"]},
		                 {"action":"deny","hosts":["files.slack.com"],"methods":["POST"]},
		                 {"action":"allow","hosts":["slack.com"]}]},
		{"id":"safari","rules":[{"signing_id":"com.apple.Safari"}],"enforcement_mode":"shadow",
		 "access_rules":[{"action":"deny","hosts":["ads.example.com"]}]},
		{"id":"off","rules":[{"path":"/usr/bin/*"}],"access_rules":[{"action":"deny","hosts":["a.com"]}]}]}`)

	d := l.Flow(slack, "pastebin.com")
	if !d.Matched || !d.Block || d.Result != engine.ResultDeny || d.RuleIndex != 0 || !d.Enforce || !d.Strict || !d.NeedsMITM {
		t.Fatalf("enforce deny: %+v", d)
	}
	if got := RuleRef(d.ProfileID, d.RuleIndex, d.Result); got != "local:slack/0" {
		t.Fatalf("ref %q", got)
	}
	if d := l.Flow(slack, "slack.com"); d.Block || d.Result != engine.ResultAllow || d.RuleIndex != 2 {
		t.Fatalf("allow: %+v", d)
	}
	if d := l.Flow(slack, "example.org"); d.Block || d.Result != engine.ResultObserve || RuleRef("slack", d.RuleIndex, d.Result) != "" {
		t.Fatalf("no rule: %+v", d)
	}
	if d := l.Flow(safari, "ads.example.com"); d.Block || d.Result != engine.ResultWouldDeny {
		t.Fatalf("shadow: %+v", d)
	}
	curl := engine.Identity{Path: "/usr/bin/curl"}
	if d := l.Flow(curl, "a.com"); !d.Matched || d.Block || d.Result != engine.ResultObserve {
		t.Fatalf("mode off: %+v", d)
	}

	// Request level: only on an intercepted flow.
	if h := l.HTTP(slack, "files.slack.com", "POST", "/upload"); !h.Block || h.RuleIndex != 1 || h.ProfileID != "slack" {
		t.Fatalf("request deny: %+v", h)
	}
	if h := l.HTTP(slack, "files.slack.com", "GET", "/x"); h.Block {
		t.Fatalf("request GET: %+v", h)
	}
	if h := l.HTTP(curl, "a.com", "GET", "/"); h.Block || h.Result != engine.ResultObserve {
		t.Fatalf("request, mode off: %+v", h)
	}
	// The default profile has no rules.
	other := engine.Identity{SigningID: "com.example.editor"}
	if d := l.Flow(other, "pastebin.com"); !d.Matched || !d.Default || d.Block {
		t.Fatalf("default: %+v", d)
	}
}

// A local profile's fs rules, by profile id; "~" is the user's home.
func TestLocalFsRules(t *testing.T) {
	l := mustLayer(t, `{"version":1,"profiles":[
		{"id":"agent","rules":[{"path":"/usr/local/bin/agent"}],"fs_enforcement_mode":"enforce",
		 "fs_rules":[{"action":"allow","paths":["~/.ssh/known_hosts"]},
		             {"action":"deny","paths":["~/.ssh/**"]},
		             {"action":"deny","paths":["~/secrets/**"],"ops":["write"]}]},
		{"id":"watch","rules":[{"path":"/usr/bin/*"}],"fs_enforcement_mode":"shadow",
		 "fs_rules":[{"action":"deny","paths":["/etc/hosts"]}]}]}`)
	if !l.FsEnforcing("agent") || l.FsEnforcing("watch") || l.FsEnforcing(DefaultID) || !l.AnyFsEnforcing() {
		t.Fatal("FsEnforcing")
	}
	key := home + "/.ssh/id_ed25519"
	if d := l.FsOp("agent", key, "open", "read"); !d.Block || d.Result != engine.ResultDeny || d.RuleIndex != 1 {
		t.Fatalf("ssh read: %+v", d)
	}
	if got := FsRuleRef("agent", 1, engine.ResultDeny); got != "local:agent/fs/1" {
		t.Fatalf("ref %q", got)
	}
	if d := l.FsOp("agent", home+"/.ssh/known_hosts", "open", "read"); d.Block || d.Result != engine.ResultAllow {
		t.Fatalf("carve-out: %+v", d)
	}
	// O_RDWR: the write half is denied, so the open is.
	if d := l.FsOp("agent", home+"/secrets/a", "open", "readwrite"); !d.Block || d.RuleIndex != 2 {
		t.Fatalf("readwrite: %+v", d)
	}
	if d := l.FsOp("agent", home+"/secrets/a", "open", "read"); d.Block {
		t.Fatalf("secrets read: %+v", d)
	}
	if d := l.FsOp("watch", "/etc/hosts", "unlink", ""); d.Block || d.Result != engine.ResultWouldDeny {
		t.Fatalf("shadow: %+v", d)
	}
	if d := l.FsOp(DefaultID, key, "open", "read"); d.Block || d.Result != engine.ResultObserve {
		t.Fatalf("default profile: %+v", d)
	}
}

// Only a rule outcome goes on a frame's local tag.
func TestDecided(t *testing.T) {
	for _, r := range []string{engine.ResultAllow, engine.ResultWouldDeny, engine.ResultDenyUnenforceable, engine.ResultDeny} {
		if !Decided(r) {
			t.Errorf("Decided(%s) = false", r)
		}
	}
	for _, r := range []string{engine.ResultObserve, ""} {
		if Decided(r) {
			t.Errorf("Decided(%q) = true", r)
		}
	}
}
