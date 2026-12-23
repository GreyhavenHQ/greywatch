package profile

import (
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
)

func TestPushApply(t *testing.T) {
	var ls Layers
	uid, err := ls.Apply([]byte(`{"uid":501,"home":"/Users/me","file":null}`))
	if err != nil || uid != 501 || ls.Get(501) == nil || ls.Get(502) != nil {
		t.Fatalf("apply defaults: uid=%d err=%v", uid, err)
	}
	if !ls.Get(501).Tracks(engine.Identity{SigningID: "x"}) {
		t.Fatal("default profile should track")
	}
	// A bad push keeps the previous layer.
	before := ls.Get(501)
	if _, err := ls.Apply([]byte(`{"uid":501,"home":"/Users/me","file":{"version":9}}`)); err == nil {
		t.Fatal("bad file accepted")
	}
	if ls.Get(501) != before {
		t.Fatal("bad push replaced the layer")
	}
	if _, err := ls.Apply([]byte(`{"uid":501,"home":"relative"}`)); err == nil {
		t.Fatal("relative home accepted")
	}
	// A user file that turns the default profile off.
	if _, err := ls.Apply([]byte(`{"uid":501,"home":"/Users/me","file":{"version":1,"default_profile":{"disabled":true}}}`)); err != nil {
		t.Fatal(err)
	}
	if ls.Get(501).Tracks(engine.Identity{SigningID: "x"}) {
		t.Fatal("disabled default still tracks")
	}
}

func TestTag(t *testing.T) {
	tg := Tag("default", engine.Identity{Path: "/usr/bin/curl"})
	if tg.Exe != "/usr/bin/curl" || tg.Profile != "default" {
		t.Fatalf("%+v", tg)
	}
	tg = Tag("p", engine.Identity{SigningID: "com.x", Path: "/a"})
	if tg.Exe != "com.x" || tg.ExePath != "/a" {
		t.Fatalf("%+v", tg)
	}
}

func TestWantsReads(t *testing.T) {
	var ls Layers
	_, _ = ls.Apply([]byte(`{"uid":1,"home":"/h","file":null}`))
	if ls.AnyWantsReads() {
		t.Fatal("defaults want reads")
	}
	_, _ = ls.Apply([]byte(`{"uid":2,"home":"/h","file":{"version":1,"profiles":[{"id":"p","rules":[{"signing_id":"x"}],"fs_reads":true}]}}`))
	if !ls.AnyWantsReads() || ls.Get(1).WantsReads() {
		t.Fatal("per-layer reads")
	}
}

func TestSensitivePaths(t *testing.T) {
	var ls Layers
	if _, err := ls.Apply([]byte(`{"uid":501,"home":"/Users/me","file":{"version":1,"sensitive_paths":["~/secrets","/etc/master.passwd"]}}`)); err != nil {
		t.Fatal(err)
	}
	l := ls.Get(501)
	for p, want := range map[string]bool{
		"/Users/me/.ssh/id_ed25519": true, "/Users/me/.sshx": false, "/Users/me/.aws/credentials": true,
		"/Users/me/secrets/a": true, "/etc/master.passwd": true, "/Users/me/src/a.go": false,
		"/Users/me/.claude/.credentials.json": true,
	} {
		if l.IsSensitive(p) != want {
			t.Errorf("IsSensitive(%s) = %v", p, !want)
		}
	}
	all := ls.SensitivePaths()
	if len(all) != len(DefaultSensitivePaths)+2 {
		t.Fatalf("union = %d", len(all))
	}
	if _, err := ls.Apply([]byte(`{"uid":1,"home":"/h","file":{"version":1,"sensitive_paths":["~/**/.env"]}}`)); err == nil {
		t.Fatal("glob accepted")
	}
}
