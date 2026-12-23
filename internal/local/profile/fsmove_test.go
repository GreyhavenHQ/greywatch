package profile

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func TestChainMoved(t *testing.T) {
	c := newFsChain([]CompiledFsRule{
		{FsRule: FsRule{Action: engine.ActionAllow, Paths: []string{"~/s/public"}}},
		{FsRule: FsRule{Action: engine.ActionDeny, Paths: []string{"~/s"}, Ops: []string{"read"}}},
		{FsRule: FsRule{Action: engine.ActionDeny, Paths: []string{"~/new"}, Ops: []string{"create"}}},
		{FsRule: FsRule{
			Action: engine.ActionDeny, Paths: []string{"~/proj/**/*.pem"}, Ops: []string{"write"},
			Except: []engine.MatchRule{{Path: "/usr/bin/ok"}},
		}},
	}, "/home/me", false)
	id := engine.Identity{Path: "/usr/bin/x"}
	for _, tc := range []struct {
		name, cp, ct string
		above        bool
		want         int
	}{
		{"rule folder", "/home/me/s", "/home/me/t", true, 1},
		{"file out", "/home/me/s/k", "/tmp/k", true, 1},
		{"inside", "/home/me/s/k", "/home/me/s/k2", true, -1},
		{"allowed part out", "/home/me/s/public/a", "/tmp/a", true, -1},
		{"home is above", "/home/me", "/home/you", true, 1},
		{"above, but a link", "/home/me", "/home/you", false, -1},
		{"a create rule", "/home/me/new", "/home/me/n2", true, -1},
		{"glob file renamed", "/home/me/proj/a/k.pem", "/home/me/proj/a/k.txt", true, 3},
		{"glob file moved, same pattern", "/home/me/proj/a/k.pem", "/home/me/proj/b/k.pem", true, -1},
		{"no target", "/home/me/s", "", true, -1},
	} {
		if got := c.moved(id, tc.cp, tc.ct, tc.above); got != tc.want {
			t.Errorf("%s: rule %d, want %d", tc.name, got, tc.want)
		}
	}
	if got := c.moved(engine.Identity{Path: "/usr/bin/ok"}, "/home/me/proj/a/k.pem", "/tmp/k", true); got != -1 {
		t.Errorf("excepted program: rule %d", got)
	}
}
