package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The real macOS check: a peer not signed by the required team (this test
// binary is unsigned or ad hoc) is refused; the uid-only fallback accepts it.
func TestSignedPeerCheck(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gwsig")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	check := signedPeerCheck("ABCDE12345")
	result := make(chan error, 1)
	go func() {
		c, err := ln.AcceptUnix()
		if err != nil {
			result <- err
			return
		}
		defer func() { _ = c.Close() }()
		result <- check(c)
	}()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a peer without the team signature passed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check did not return")
	}
	if team := selfTeam(); team != "" {
		t.Logf("test binary signed by %s", team)
	}
}
