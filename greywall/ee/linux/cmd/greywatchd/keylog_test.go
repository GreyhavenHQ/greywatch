//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// testAccount is a user home owned by uid 4242 (the test runs as root).
func testAccount(t *testing.T) account {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (chown)")
	}
	home := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	a := account{uid: 4242, gid: 4242, name: "nobody-test", home: home}
	if err := os.Chown(home, int(a.uid), int(a.gid)); err != nil {
		t.Fatal(err)
	}
	return a
}

func owner(t *testing.T, p string) (uint32, os.FileMode) {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Sys().(*syscall.Stat_t).Uid, st.Mode().Perm()
}

func TestKeyFileCreatedForTheUser(t *testing.T) {
	a := testAccount(t)
	path, err := ensureKeyFile(a)
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(a.home, ".greywatch", "keylog.txt") {
		t.Fatalf("path %s", path)
	}
	if uid, mode := owner(t, filepath.Dir(path)); uid != a.uid || mode != 0o700 {
		t.Fatalf("folder uid %d mode %v", uid, mode)
	}
	if uid, mode := owner(t, path); uid != a.uid || mode != 0o600 {
		t.Fatalf("file uid %d mode %v", uid, mode)
	}
	f, err := openKeyFile(a)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ensureKeyFile(a); err != nil { // again: kept
		t.Fatal(err)
	}
	if err := removeKeyFile(a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if err := removeKeyFile(a); err != nil { // missing: fine
		t.Fatal(err)
	}
}

// The daemon reads and empties the key file as root: a link the user
// plants must not reach another file.
func TestKeyFileRefusesPlantedLinks(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	reset := func() {
		if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string) {
		t.Helper()
		if b, _ := os.ReadFile(victim); string(b) != "secret" {
			t.Fatalf("%s: victim changed to %q", name, b)
		}
		if uid, _ := owner(t, victim); uid != 0 {
			t.Fatalf("%s: victim chowned", name)
		}
	}

	// 1. keylog.txt is a symlink.
	a := testAccount(t)
	reset()
	dir := filepath.Join(a.home, ".greywatch")
	os.Mkdir(dir, 0o700)
	os.Chown(dir, int(a.uid), int(a.gid))
	if err := os.Symlink(victim, filepath.Join(dir, "keylog.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureKeyFile(a); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlinked key file: %v", err)
	}
	if _, err := openKeyFile(a); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("symlinked key file opened: %v", err)
	}
	check("file symlink")

	// 2. ~/.greywatch is a symlink to a folder holding a keylog.txt.
	a = testAccount(t)
	reset()
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "keylog.txt"), []byte("secret"), 0o600)
	if err := os.Symlink(other, filepath.Join(a.home, ".greywatch")); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureKeyFile(a); err == nil || !strings.Contains(err.Error(), "open .greywatch") {
		t.Fatalf("symlinked folder: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, "keylog.txt")); string(b) != "secret" {
		t.Fatal("file behind a symlinked folder changed")
	}

	// 3. keylog.txt is a hard link to a root file.
	a = testAccount(t)
	reset()
	dir = filepath.Join(a.home, ".greywatch")
	os.Mkdir(dir, 0o700)
	os.Chown(dir, int(a.uid), int(a.gid))
	if err := os.Link(victim, filepath.Join(dir, "keylog.txt")); err != nil {
		t.Skip("hard link across temp folders:", err)
	}
	if _, err := ensureKeyFile(a); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("hard-linked key file: %v", err)
	}
	if _, err := openKeyFile(a); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("hard-linked key file opened: %v", err)
	}
	check("hard link")
}

// A key file someone else owns is not opened (the daemon creates it for
// the user; one owned by root later is not ours to read).
func TestKeyFileOtherOwnerRefused(t *testing.T) {
	a := testAccount(t)
	if _, err := ensureKeyFile(a); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(a.home, ".greywatch", "keylog.txt")
	if err := os.Chown(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := openKeyFile(a); err == nil || !strings.Contains(err.Error(), "owned by uid 0") {
		t.Fatalf("root-owned key file opened: %v", err)
	}
}

func TestKeylogEnvFile(t *testing.T) {
	a := testAccount(t)
	path := filepath.Join(a.home, ".greywatch", "keylog.txt")
	if err := writeKeylogEnv(a, path); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(a.home, ".config", "environment.d", "90-greywatch-keylog.conf")
	b, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "SSLKEYLOGFILE="+path+"\n") ||
		!strings.Contains(string(b), "NODE_OPTIONS=${NODE_OPTIONS:+$NODE_OPTIONS }--tls-keylog="+path+"\n") {
		t.Fatalf("env file %q", b)
	}
	for _, p := range []string{filepath.Join(a.home, ".config"), filepath.Dir(env), env} {
		if uid, _ := owner(t, p); uid != a.uid {
			t.Fatalf("%s owned by %d", p, uid)
		}
	}
	if err := removeKeylogEnv(a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(env); !os.IsNotExist(err) {
		t.Fatal("env file not removed")
	}
	if nodeOptions("/home/a b/k") != "" {
		t.Fatal("whitespace path in NODE_OPTIONS")
	}
}

// A root-owned file or folder the user moved into place is refused, never
// given to the user; only what the daemon creates is chowned.
func TestKeyFileRootOwnedNotTaken(t *testing.T) {
	a := testAccount(t)
	dir := filepath.Join(a.home, ".greywatch")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, int(a.uid), int(a.gid)); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "keylog.txt")
	if err := os.WriteFile(f, []byte("root data"), 0o600); err != nil { // root-owned
		t.Fatal(err)
	}
	if _, err := ensureKeyFile(a); err == nil || !strings.Contains(err.Error(), "owned by uid 0") {
		t.Fatalf("root-owned file: %v", err)
	}
	if uid, _ := owner(t, f); uid != 0 {
		t.Fatal("root-owned file chowned to the user")
	}

	b := testAccount(t)
	rootDir := filepath.Join(b.home, ".greywatch")
	if err := os.Mkdir(rootDir, 0o755); err != nil { // root-owned folder
		t.Fatal(err)
	}
	if _, err := ensureKeyFile(b); err == nil {
		t.Fatal("root-owned folder accepted")
	}
	if uid, _ := owner(t, rootDir); uid != 0 {
		t.Fatal("root-owned folder chowned to the user")
	}
}

// A user that os/user cannot find (not in /etc/passwd: sssd,
// LDAP, systemd-homed) is found with getent; a bad entry is refused.
func TestLookupAccountFallsBackToGetent(t *testing.T) {
	old := getentPasswd
	t.Cleanup(func() { getentPasswd = old })
	const uid = 3999999 // not in /etc/passwd
	entry := "ldapuser:*:3999999:5000:LDAP User:/home/ldapuser:/bin/bash\n"
	getentPasswd = func(_ context.Context, id string) ([]byte, error) {
		if id != "3999999" {
			t.Fatalf("getent for %q", id)
		}
		return []byte(entry), nil
	}
	a, err := lookupAccount(uid)
	if err != nil {
		t.Fatal(err)
	}
	if a.uid != uid || a.gid != 5000 || a.name != "ldapuser" || a.home != "/home/ldapuser" {
		t.Fatalf("%+v", a)
	}
	for _, bad := range []string{
		"ldapuser:*:4000000:5000::/home/ldapuser:/bin/bash",  // another uid
		"ldapuser:*:3999999:5000::home/ldapuser:/bin/bash",   // relative home
		"ldapuser:*:3999999:x::/home/ldapuser:/bin/bash",     // bad gid
		"ldap/user:*:3999999:5000::/home/ldapuser:/bin/bash", // bad name
		"",
	} {
		entry = bad
		if a, err := lookupAccount(uid); err == nil {
			t.Fatalf("%q: accepted %+v", bad, a)
		}
	}
	getentPasswd = func(context.Context, string) ([]byte, error) { return nil, errors.New("exit status 2") }
	if _, err := lookupAccount(uid); err == nil {
		t.Fatal("a missing user was accepted")
	}
}
