package api

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The rules checks of a caller see only the folders the caller could reach:
// the root daemon answered for any path, so a
// preview told a user whether a folder exists in another user's home.
// Root only (the daemon's case); the Linux CI runs as root.
func TestIsDirAsCaller(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const bob, alice = 4242, 4243
	root := t.TempDir()
	for _, d := range []string{filepath.Dir(root), root} { // t.TempDir makes them 0700
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bobHome := filepath.Join(root, "bob")
	private := filepath.Join(bobHome, "private")
	open := filepath.Join(root, "shared", "proj")
	aliceHome := filepath.Join(root, "alice")
	link := filepath.Join(aliceHome, "peek")
	for _, d := range []string{private, open, aliceHome} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(bobHome, bob, bob); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bobHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(aliceHome, alice, alice); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		uid  uint32
		path string
		want bool
	}{
		{alice, private, false},                      // in bob's 0700 home
		{alice, filepath.Join(bobHome, "no"), false}, // and absent: the same answer
		{alice, link, false},                         // through a link of her own
		{alice, open, true},                          // searchable by all
		{alice, aliceHome, true},
		{bob, private, true}, // his own
		{0, private, true},   // root asks as root
	} {
		s := &Server{cfg: Config{UID: c.uid}}
		if got := s.isDir(c.path); got != c.want {
			t.Errorf("uid %d, %s: %v, want %v", c.uid, c.path, got, c.want)
		}
	}
	// Through the checks: a rename deny over bob's folder gives alice no
	// warning, and over a folder she can reach it does.
	deny := func(p string) profile.FsRule {
		return profile.FsRule{Action: engine.ActionDeny, Paths: []string{p}, Ops: []string{"rename"}}
	}
	s := &Server{cfg: Config{UID: alice}}
	warns := func(p string) bool {
		in := profile.CheckInput{Home: aliceHome, IsDir: s.isDir, Put: profile.RuleCardPut{Rules: []profile.FsRule{deny(p)}}}
		for _, c := range profile.CheckRules(in) {
			if c.Code == "subtree_changes" {
				return true
			}
		}
		return false
	}
	if warns(private) {
		t.Error("a rule over bob's private folder warns: alice learns it exists")
	}
	if !warns(open) {
		t.Error("a rule over a folder alice can reach does not warn")
	}
}

// The path is resolved as the caller would resolve it.
// A link in bob's private home to a folder alice can reach must not answer
// "folder" (that told her bob has an entry of that name), also when she
// reaches it through a link of her own; where the mode bits cannot tell
// (an ACL, groups that cannot be looked up) the answer is "not a folder".
// Root only.
func TestIsDirAsCallerWalk(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const bob, alice, nobody = 4242, 4243, 65534
	root := t.TempDir()
	for _, d := range []string{filepath.Dir(root), root} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	at := func(p ...string) string { return filepath.Join(append([]string{root}, p...)...) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{at("bob"), at("alice", "code"), at("shared", "proj"), at("acl", "in"), at("g705", "in"), at("nog705", "in")} {
		must(os.MkdirAll(d, 0o755))
	}
	must(os.Chown(at("bob"), bob, bob))
	must(os.Chmod(at("bob"), 0o700))
	must(os.Chown(at("alice"), alice, alice))
	must(os.Symlink(at("shared", "proj"), at("bob", "work")))     // bob's link out of his home
	must(os.Symlink(at("bob", "work"), at("alice", "via")))       // alice's link to bob's link
	must(os.Symlink("../shared/proj", at("alice", "rel")))        // relative, all reachable
	must(os.Symlink("code/../../shared/proj", at("alice", "up"))) // ".." after a name
	must(os.Symlink("loop", at("alice", "loop")))
	must(os.WriteFile(at("alice", "file"), nil, 0o644))
	// Group bits deny, other bits allow: the owner's group is the one
	// "nobody" is in (65534), or a group no one is in.
	must(os.Chown(at("g705"), bob, nobody))
	must(os.Chmod(at("g705"), 0o705))
	must(os.Chown(at("nog705"), bob, 4300))
	must(os.Chmod(at("nog705"), 0o705))
	// An access ACL that names alice with no rights (POSIX ACL xattr:
	// version 2, then tag, perm, id per entry).
	acl := []byte{2, 0, 0, 0}
	for _, e := range [][3]uint32{{0x01, 7, 0xffffffff}, {0x02, 0, alice}, {0x04, 5, 0xffffffff}, {0x10, 5, 0xffffffff}, {0x20, 5, 0xffffffff}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(e[1]))
		acl = binary.LittleEndian.AppendUint32(acl, e[2])
	}
	must(os.Chown(at("acl"), bob, bob))
	aclSet := true
	if err := syscall.Setxattr(at("acl"), "system.posix_acl_access", acl, 0); err != nil {
		if !errors.Is(err, syscall.EOPNOTSUPP) {
			t.Fatal(err)
		}
		aclSet = false
		t.Log("no ACLs on this file system: the ACL case is skipped")
	}
	for _, c := range []struct {
		uid  uint32
		path string
		want bool
	}{
		{alice, at("bob", "work"), false},    // the link in bob's home
		{alice, at("bob", "nothing"), false}, // the same answer as an absent name
		{alice, at("alice", "via"), false},   // through her own link to bob's
		{bob, at("bob", "work"), true},       // bob may
		{alice, at("alice", "rel"), true},
		{alice, at("alice", "up"), true},
		{alice, at("alice", "loop"), false},
		{alice, at("alice", "file"), false},
		{alice, at("alice", "file", "x"), false},
		{alice, at("shared", "proj"), true},
		// Groups of a uid with no passwd entry are unknown: group and
		// other bits must both allow.
		{alice, at("nog705", "in"), false},
		// "nobody" is in group 65534 (the group bits deny) but not in 4300.
		{nobody, at("g705", "in"), false},
		{nobody, at("nog705", "in"), true},
	} {
		s := &Server{cfg: Config{UID: c.uid}}
		if got := s.isDir(c.path); got != c.want {
			t.Errorf("uid %d, %s: %v, want %v", c.uid, c.path, got, c.want)
		}
	}
	if aclSet {
		for _, c := range []struct {
			uid  uint32
			want bool
		}{{alice, false}, {bob, true}} {
			s := &Server{cfg: Config{UID: c.uid}}
			if got := s.isDir(at("acl", "in")); got != c.want {
				t.Errorf("ACL, uid %d: %v, want %v", c.uid, got, c.want)
			}
		}
	}
}
